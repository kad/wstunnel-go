package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/kad/wstunnel-go/internal/tunnelspec"
	"github.com/kad/wstunnel-go/pkg/protocol"
)

// ErrServerTunnelsTemporary marks a failure to get the tunnel list that may pass:
// an unreachable or busy server.
var ErrServerTunnelsTemporary = errors.New("try again")

const (
	tunnelListTimeout = 30 * time.Second
	maxTunnelList     = 64 << 10
)

// FetchServerTunnels asks the server once for the tunnels this login adds.
func (c *Client) FetchServerTunnels(ctx context.Context) (protocol.TunnelList, error) {
	var list protocol.TunnelList
	u, err := url.Parse(c.Config.ServerURL)
	if err != nil {
		return list, fmt.Errorf("invalid server url: %w", err)
	}
	scheme := u.Scheme
	secure := scheme == "wss" || scheme == "wts" || scheme == "https"
	if u.Port() == "" {
		port := "80"
		if secure {
			port = "443"
		}
		u.Host = net.JoinHostPort(u.Hostname(), port)
	}
	u.Path = fmt.Sprintf("/%s/events", c.Config.PathPrefix)

	header := http.Header{}
	for k, v := range c.Config.Headers {
		header.Set(k, v)
	}
	for k, v := range c.loadHttpHeaders() {
		header.Set(k, v)
	}
	if c.Config.HttpUpgradeCredentials != "" {
		header.Set("Authorization", c.Config.HttpUpgradeCredentials)
	}
	header.Set(protocol.TunnelListHeader, "1")

	var transport http.RoundTripper
	switch scheme {
	case "wt", "wts":
		u.Scheme = "https"
		wt, _, err := c.wtClient.newTransport(u, u.Hostname(), secure)
		if err != nil {
			return list, err
		}
		h3 := &http3.Transport{TLSClientConfig: wt.TLSClientConfig, QUICConfig: newWebTransportQUICConfig(), Dial: wt.DialAddr}
		defer func() { _ = h3.Close() }()
		transport = h3
	case "http", "https":
		h2 := c.http2Transport(func(error) {})
		defer h2.CloseIdleConnections()
		transport = h2
	default:
		// As for a websocket upgrade: dialTransport does TLS itself.
		u.Scheme = "http"
		h1 := &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return c.dialTransport(ctx, network, addr)
			},
		}
		transport = h1
	}

	ctx, cancel := context.WithTimeout(ctx, tunnelListTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return list, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header = header
	// net/http takes the Host header from here only.
	req.Host = header.Get("Host")
	// A redirect would take the credentials elsewhere.
	httpClient := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := httpClient.Do(req)
	if err != nil {
		return list, fmt.Errorf("%w: %w", ErrServerTunnelsTemporary, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTunnelList+1))
	if err != nil {
		return list, fmt.Errorf("%w: %w", ErrServerTunnelsTemporary, err)
	}

	switch {
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return list, fmt.Errorf("%w: server replied %s", ErrServerTunnelsTemporary, resp.Status)
	case resp.StatusCode != http.StatusOK:
		reason, _, _ := strings.Cut(string(body), "\n")
		return list, fmt.Errorf("server replied %s: %.100q", resp.Status, reason)
	case resp.Header.Get(protocol.TunnelListHeader) == "":
		return list, errors.New("the server does not offer server tunnels")
	case len(body) > maxTunnelList:
		return list, errors.New("the server's tunnel list is too long")
	}
	if err := json.Unmarshal(body, &list); err != nil {
		// The text is not quoted: it may hold passwords.
		return protocol.TunnelList{}, errors.New("the server's tunnel list is unreadable")
	}
	return list, nil
}

// ServerTunnels returns the tunnels the server adds to this login, waiting for
// as long as the server is unreachable or busy. One entry that cannot be read
// fails them all. Repeated ones are returned once.
func (c *Client) ServerTunnels(ctx context.Context) (local, remote []*protocol.LocalToRemote, err error) {
	maxDelay := c.Config.ConnectionRetryMaxBackoff
	if maxDelay <= 0 {
		maxDelay = 5 * time.Minute
	}
	var list protocol.TunnelList
	for delay := time.Second; ; delay *= 2 {
		if list, err = c.FetchServerTunnels(ctx); err == nil {
			break
		}
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if !errors.Is(err, ErrServerTunnelsTemporary) {
			return nil, nil, err
		}
		delay = min(delay, maxDelay)
		slog.Warn("Cannot get the server's tunnels yet", "err", err, "retry_in", delay)
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(delay):
		}
	}

	parse := func(values []string, reverse bool) (tunnels []*protocol.LocalToRemote, err error) {
		for i, value := range values {
			t, err := tunnelspec.ParseServer(value, reverse)
			if err != nil {
				// The value may hold a password, so only its place is named.
				return nil, fmt.Errorf("server tunnel %d (reverse %t): %w", i+1, reverse, err)
			}
			if !slices.ContainsFunc(tunnels, func(o *protocol.LocalToRemote) bool { return reflect.DeepEqual(o, t) }) {
				tunnels = append(tunnels, t)
			}
		}
		return tunnels, nil
	}
	if local, err = parse(list.Local, false); err != nil {
		return nil, nil, err
	}
	if remote, err = parse(list.Remote, true); err != nil {
		return nil, nil, err
	}
	return local, remote, nil
}
