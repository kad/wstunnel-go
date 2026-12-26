package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/kad/wstunnel-go/pkg/protocol"
)

func isTunnelListRequest(r *http.Request) bool {
	return r.Method == http.MethodGet && r.Header.Get(protocol.TunnelListHeader) != ""
}

// writeLoginError answers a failed login. A list request dropped because the
// server is stopping gets 503: an empty reply would read as a server that does
// not know the request, and end the client.
func writeLoginError(w http.ResponseWriter, r *http.Request, err error) {
	if isTunnelListRequest(r) && errors.Is(err, context.Canceled) {
		http.Error(w, "Server is shutting down", http.StatusServiceUnavailable)
		return
	}
	writeAuthError(w, err)
}

// serveTunnelList tells an authenticated client which tunnels its login adds.
func serveTunnelList(w http.ResponseWriter, r *http.Request, user string, g *grant) {
	list := protocol.TunnelList{Local: []string{}, Remote: []string{}}
	if g != nil {
		list.Local = append(list.Local, g.local...)
		list.Remote = append(list.Remote, g.remote...)
	}
	slog.Info("Tunnel list sent", "user", user, "local", len(list.Local), "remote", len(list.Remote), "client", r.RemoteAddr)
	w.Header().Set(protocol.TunnelListHeader, "1")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store") // the strings may hold passwords
	if err := json.NewEncoder(w).Encode(list); err != nil {
		slog.Debug("Tunnel list not sent", "err", err)
	}
}
