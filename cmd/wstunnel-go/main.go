package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/urfave/cli/v2"
	"go.yaml.in/yaml/v3"

	"github.com/kad/wstunnel-go/internal/rlimit"
	"github.com/kad/wstunnel-go/pkg/client"
	"github.com/kad/wstunnel-go/pkg/protocol"
	"github.com/kad/wstunnel-go/pkg/server"
)

type FullConfig struct {
	Mode    string         `yaml:"mode"`
	LogLvl  string         `yaml:"log_lvl"`
	NoColor bool           `yaml:"no_color"`
	Client  *client.Config `yaml:"client"`
	Server  *server.Config `yaml:"server"`
}

func loadConfigFile(path string) (*FullConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &FullConfig{}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

func flagExplicitlySet(c *cli.Context, name string) bool {
	if c == nil {
		return false
	}
	return c.IsSet(name)
}

func applyClientFlagOverrides(c *cli.Context, config *client.Config, serverURL string, headers map[string]string) {
	if config == nil {
		return
	}
	if serverURL != "" {
		config.ServerURL = serverURL
	}
	if flagExplicitlySet(c, "jwt-secret") || config.JWTSecret == "" {
		config.JWTSecret = c.String("jwt-secret")
	}
	if flagExplicitlySet(c, "header") || len(config.Headers) == 0 {
		config.Headers = headers
	}
	if flagExplicitlySet(c, "websocket-mask-frame") {
		config.MaskFrame = c.Bool("websocket-mask-frame")
	}
	if flagExplicitlySet(c, "websocket-ping-frequency") || config.PingFrequency == 0 {
		config.PingFrequency = c.Duration("websocket-ping-frequency")
	}
	if flagExplicitlySet(c, "tls-verify-certificate") {
		config.TlsVerifyCert = c.Bool("tls-verify-certificate")
	}
	if flagExplicitlySet(c, "tls-certificate") || config.TlsClientCert == "" {
		config.TlsClientCert = c.String("tls-certificate")
	}
	if flagExplicitlySet(c, "tls-private-key") || config.TlsClientKey == "" {
		config.TlsClientKey = c.String("tls-private-key")
	}
	if flagExplicitlySet(c, "tls-sni-override") || config.TlsSniOverride == "" {
		config.TlsSniOverride = c.String("tls-sni-override")
	}
	if flagExplicitlySet(c, "tls-sni-disable") {
		config.TlsSniDisable = c.Bool("tls-sni-disable")
	}
	if flagExplicitlySet(c, "tls-ech-enable") {
		config.TlsEchEnable = c.Bool("tls-ech-enable")
	}
	if flagExplicitlySet(c, "socket-so-mark") {
		config.SocketSoMark = uint32(c.Uint("socket-so-mark"))
	}
	if flagExplicitlySet(c, "connection-min-idle") {
		config.ConnectionMinIdle = uint32(c.Uint("connection-min-idle"))
	}
	if flagExplicitlySet(c, "connection-retry-max-backoff") || config.ConnectionRetryMaxBackoff == 0 {
		config.ConnectionRetryMaxBackoff = c.Duration("connection-retry-max-backoff")
	}
	if flagExplicitlySet(c, "reverse-tunnel-connection-retry-max-backoff") || config.ReverseTunnelConnectionRetryMaxBackoff == 0 {
		config.ReverseTunnelConnectionRetryMaxBackoff = c.Duration("reverse-tunnel-connection-retry-max-backoff")
	}
	if flagExplicitlySet(c, "http-proxy") || config.HttpProxy == "" {
		config.HttpProxy = c.String("http-proxy")
	}
	if flagExplicitlySet(c, "http-proxy-login") || config.HttpProxyLogin == "" {
		config.HttpProxyLogin = c.String("http-proxy-login")
	}
	if flagExplicitlySet(c, "http-proxy-password") || config.HttpProxyPassword == "" {
		config.HttpProxyPassword = c.String("http-proxy-password")
	}
	if flagExplicitlySet(c, "http-upgrade-credentials") || config.HttpUpgradeCredentials == "" {
		config.HttpUpgradeCredentials = c.String("http-upgrade-credentials")
	}
	// The default prefix is for Basic. A Bearer credential names its user in the
	// path, so an empty prefix is left for ValidateConfig to refuse.
	if flagExplicitlySet(c, "http-upgrade-path-prefix") || (config.PathPrefix == "" && !client.IsBearerCredentials(config.HttpUpgradeCredentials)) {
		config.PathPrefix = c.String("http-upgrade-path-prefix")
	}
	if flagExplicitlySet(c, "http-headers-file") || config.HttpHeadersFile == "" {
		config.HttpHeadersFile = c.String("http-headers-file")
	}
	if flagExplicitlySet(c, "dns-resolver") || len(config.DnsResolver) == 0 {
		config.DnsResolver = c.StringSlice("dns-resolver")
	}
	if flagExplicitlySet(c, "dns-resolver-prefer-ipv4") {
		config.DnsResolverPreferIpv4 = c.Bool("dns-resolver-prefer-ipv4")
	}
	if flagExplicitlySet(c, "local-to-remote") || len(config.LocalToRemote) == 0 {
		config.LocalToRemote = c.StringSlice("local-to-remote")
	}
	if flagExplicitlySet(c, "accept-server-tunnels") {
		config.AcceptServerTunnels = c.Bool("accept-server-tunnels")
	}
	if flagExplicitlySet(c, "remote-to-local") || len(config.RemoteToLocal) == 0 {
		config.RemoteToLocal = c.StringSlice("remote-to-local")
	}
	if flagExplicitlySet(c, "mode") || config.WebsocketProtocol == "" {
		config.WebsocketProtocol = c.String("mode")
	}
}

func applyServerFlagOverrides(c *cli.Context, config *server.Config, listenAddr string) {
	if config == nil {
		return
	}
	if listenAddr != "" {
		config.ListenAddr = listenAddr
	}
	if flagExplicitlySet(c, "http-upgrade-path-prefix") || config.PathPrefix == "" {
		config.PathPrefix = c.String("http-upgrade-path-prefix")
	}
	if flagExplicitlySet(c, "jwt-secret") || config.JWTSecret == "" {
		config.JWTSecret = c.String("jwt-secret")
	}
	if flagExplicitlySet(c, "insecure-no-jwt-validation") {
		config.InsecureNoJWTValidation = c.Bool("insecure-no-jwt-validation")
	}
	if flagExplicitlySet(c, "socket-so-mark") {
		config.SocketSoMark = uint32(c.Uint("socket-so-mark"))
	}
	if flagExplicitlySet(c, "websocket-ping-frequency") || config.WebsocketPingFrequency == 0 {
		config.WebsocketPingFrequency = c.Duration("websocket-ping-frequency")
	}
	if flagExplicitlySet(c, "websocket-mask-frame") {
		config.WebsocketMaskFrame = c.Bool("websocket-mask-frame")
	}
	if flagExplicitlySet(c, "dns-resolver") || len(config.DnsResolver) == 0 {
		config.DnsResolver = c.StringSlice("dns-resolver")
	}
	if flagExplicitlySet(c, "dns-resolver-prefer-ipv4") {
		config.DnsResolverPreferIpv4 = c.Bool("dns-resolver-prefer-ipv4")
	}
	if flagExplicitlySet(c, "restrict-to") || len(config.RestrictTo) == 0 {
		config.RestrictTo = c.StringSlice("restrict-to")
	}
	if flagExplicitlySet(c, "restrict-http-upgrade-path-prefix") || len(config.RestrictHttpUpgradePathPrefix) == 0 {
		config.RestrictHttpUpgradePathPrefix = c.StringSlice("restrict-http-upgrade-path-prefix")
	}
	if flagExplicitlySet(c, "restrict-config") || config.RestrictConfig == "" {
		config.RestrictConfig = c.String("restrict-config")
	}
	if flagExplicitlySet(c, "tls-certificate") || config.TlsCertificate == "" {
		config.TlsCertificate = c.String("tls-certificate")
	}
	if flagExplicitlySet(c, "tls-private-key") || config.TlsPrivateKey == "" {
		config.TlsPrivateKey = c.String("tls-private-key")
	}
	if flagExplicitlySet(c, "tls-client-ca-certs") || config.TlsClientCaCerts == "" {
		config.TlsClientCaCerts = c.String("tls-client-ca-certs")
	}
	if flagExplicitlySet(c, "http-proxy") || config.HttpProxy == "" {
		config.HttpProxy = c.String("http-proxy")
	}
	if flagExplicitlySet(c, "http-proxy-login") || config.HttpProxyLogin == "" {
		config.HttpProxyLogin = c.String("http-proxy-login")
	}
	if flagExplicitlySet(c, "http-proxy-password") || config.HttpProxyPassword == "" {
		config.HttpProxyPassword = c.String("http-proxy-password")
	}
	if flagExplicitlySet(c, "remote-to-local-server-idle-timeout") || config.RemoteToLocalServerIdleTimeout == 0 {
		config.RemoteToLocalServerIdleTimeout = c.Duration("remote-to-local-server-idle-timeout")
	}
	if flagExplicitlySet(c, "enable-tun") {
		config.EnableTun = c.Bool("enable-tun")
	}
	if flagExplicitlySet(c, "tun-udp-timeout") || config.TunUdpTimeout == 0 {
		config.TunUdpTimeout = c.Duration("tun-udp-timeout")
	}
	if flagExplicitlySet(c, "tun-max-flows") || config.TunMaxFlows == 0 {
		config.TunMaxFlows = c.Int("tun-max-flows")
	}
	if flagExplicitlySet(c, "tun-max-sessions") || config.TunMaxSessions == 0 {
		config.TunMaxSessions = c.Int("tun-max-sessions")
	}
	if flagExplicitlySet(c, "tun-allow") || len(config.TunAllow) == 0 {
		config.TunAllow = c.StringSlice("tun-allow")
	}
	if flagExplicitlySet(c, "mode") || config.WebsocketProtocol == "" {
		config.WebsocketProtocol = c.String("mode")
	}
}

func main() {
	rlimit.RaiseFdLimit()
	app := newApp()
	if err := app.Run(os.Args); err != nil {
		slog.Error("Application error", "err", err)
		os.Exit(1)
	}
}

// newApp builds the command line application.
func newApp() *cli.App {
	return &cli.App{
		Name:                   "wstunnel-go",
		Usage:                  "A Go client/server for wstunnel",
		UseShortOptionHandling: true,
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:    "config",
				Usage:   "Path to config file (YAML)",
				EnvVars: []string{"WSTUNNEL_CONFIG"},
			},
			// A bool, so `--no-color client ...` does not take "client" as its value
			// (the bug Rust fixed in #517). Log output is never colored here, so
			// the flag is accepted for compatibility with the Rust CLI.
			&cli.BoolFlag{
				Name:  "no-color",
				Usage: "Disable color output (accepted for compatibility; output is never colored)",
			},
			&cli.IntFlag{
				Name:    "nb-worker-threads",
				Usage:   "Number of OS threads that run Go code at once (GOMAXPROCS); 0 keeps the default",
				EnvVars: []string{"TOKIO_WORKER_THREADS"},
			},
			&cli.StringFlag{
				Name:    "log-lvl",
				Value:   "INFO",
				Usage:   "Log verbosity (TRACE, DEBUG, INFO, WARN, ERROR, OFF)",
				EnvVars: []string{"WSTUNNEL_LOG_LVL", "RUST_LOG"},
			},
		},
		Before: func(c *cli.Context) error {
			setupLogging(c.String("log-lvl"))
			return applyWorkerThreads(c.Int("nb-worker-threads"))
		},
		Commands: []*cli.Command{
			{
				Name:  "client",
				Usage: "Run wstunnel client",
				Flags: []cli.Flag{
					&cli.StringSliceFlag{
						Name:    "local-to-remote",
						Aliases: []string{"L"},
						Usage:   "Local to remote tunnel {tcp,udp,socks5,http,stdio,unix}://[BIND:]PORT:HOST:PORT, or a Linux packet tunnel tun://[NAME]?addr=PREFIX&route=PREFIX|default&routing=auto|fwmark|pin&dns=ADDR&mtu=N&configure=BOOL (Go-only; needs a server started with --enable-tun)",
					},
					&cli.StringSliceFlag{
						Name:    "remote-to-local",
						Aliases: []string{"R"},
						Usage:   "Remote to local tunnel {tcp,udp,socks5,http,unix}://[BIND:]PORT:HOST:PORT",
					},
					&cli.BoolFlag{
						Name:  "accept-server-tunnels",
						Usage: "Also open the tunnels the server adds to this login (Go-only; the server decides what listens here and what of your network it reaches)",
					},
					&cli.UintFlag{
						Name:  "socket-so-mark",
						Usage: "(linux only) Mark network packet with SO_MARK",
					},
					&cli.UintFlag{
						Name:    "connection-min-idle",
						Aliases: []string{"c"},
						Value:   0,
						Usage:   "Maximum number of idle connections in the pool",
					},
					&cli.DurationFlag{
						Name:    "connection-retry-max-backoff",
						Aliases: []string{"connection-retry-max-backoff-sec"},
						Value:   5 * time.Minute,
						Usage:   "Maximum retry backoff for server connection",
					},
					&cli.DurationFlag{
						Name:    "reverse-tunnel-connection-retry-max-backoff",
						Aliases: []string{"reverse-tunnel-connection-retry-max-backoff-sec"},
						Value:   10 * time.Second,
						Usage:   "Maximum retry backoff for reverse tunnels",
					},
					&cli.StringFlag{
						Name:  "tls-sni-override",
						Usage: "Domain name for SNI during TLS handshake",
					},
					&cli.BoolFlag{
						Name:  "tls-sni-disable",
						Usage: "Disable sending SNI during TLS handshake",
					},
					&cli.BoolFlag{
						Name:  "tls-ech-enable",
						Usage: "Enable ECH (encrypted sni) during TLS handshake",
					},
					&cli.BoolFlag{
						Name:  "tls-verify-certificate",
						Usage: "Enable TLS certificate verification",
					},
					&cli.StringFlag{
						Name:    "http-proxy",
						Aliases: []string{"p"},
						Usage:   "HTTP proxy to use for server connection",
						EnvVars: []string{"HTTP_PROXY"},
					},
					&cli.StringFlag{
						Name:    "http-proxy-login",
						Usage:   "Login for http proxy",
						EnvVars: []string{"WSTUNNEL_HTTP_PROXY_LOGIN"},
					},
					&cli.StringFlag{
						Name:    "http-proxy-password",
						Usage:   "Password for http proxy",
						EnvVars: []string{"WSTUNNEL_HTTP_PROXY_PASSWORD"},
					},
					&cli.StringFlag{
						Name:    "mode",
						Value:   "rust",
						Usage:   "WebSocket protocol mode (rust, ws)",
						EnvVars: []string{"WSTUNNEL_MODE"},
					},
					&cli.StringFlag{
						Name:  "jwt-secret",
						Usage: "Shared secret used to sign tunnel JWTs",
					},
					&cli.StringFlag{
						Name:    "http-upgrade-path-prefix",
						Aliases: []string{"prefix", "P"},
						Value:   "v1",
						Usage:   "HTTP upgrade path prefix",
						EnvVars: []string{"WSTUNNEL_HTTP_UPGRADE_PATH_PREFIX"},
					},
					&cli.StringFlag{
						Name:  "http-upgrade-credentials",
						Usage: "Raw Authorization header value for upgrade request",
					},
					&cli.DurationFlag{
						Name:    "websocket-ping-frequency",
						Aliases: []string{"websocket-ping-frequency-sec"},
						Value:   30 * time.Second,
						Usage:   "Frequency of websocket pings",
					},
					&cli.BoolFlag{
						Name:  "websocket-mask-frame",
						Usage: "Enable masking of websocket frames",
					},
					&cli.StringSliceFlag{
						Name:    "header",
						Aliases: []string{"H", "http-headers"},
						Usage:   "Custom HTTP headers for upgrade request",
					},
					&cli.StringFlag{
						Name:  "http-headers-file",
						Usage: "File containing custom HTTP headers",
					},
					&cli.StringFlag{
						Name:  "tls-certificate",
						Usage: "Client certificate for mTLS",
					},
					&cli.StringFlag{
						Name:  "tls-private-key",
						Usage: "Private key for mTLS",
					},
					&cli.StringSliceFlag{
						Name:  "dns-resolver",
						Usage: "Dns resolver to use",
					},
					&cli.BoolFlag{
						Name:    "dns-resolver-prefer-ipv4",
						Usage:   "Prioritize IPv4 for DNS lookup",
						EnvVars: []string{"WSTUNNEL_DNS_PREFER_IPV4"},
					},
				},
				Action: runClient,
			},
			{
				Name:  "server",
				Usage: "Run wstunnel server",
				Flags: []cli.Flag{
					&cli.StringFlag{
						Name:    "mode",
						Value:   "rust",
						Usage:   "WebSocket protocol mode (rust, ws)",
						EnvVars: []string{"WSTUNNEL_MODE"},
					},
					&cli.StringFlag{
						Name:  "jwt-secret",
						Usage: "Shared secret used to verify tunnel JWTs",
					},
					&cli.BoolFlag{
						Name:  "insecure-no-jwt-validation",
						Usage: "Allow unverified tunnel JWTs for compatibility",
					},
					&cli.StringFlag{
						Name:    "http-upgrade-path-prefix",
						Aliases: []string{"prefix", "P"},
						Value:   "v1",
						Usage:   "HTTP upgrade path prefix",
						EnvVars: []string{"WSTUNNEL_HTTP_UPGRADE_PATH_PREFIX"},
					},
					&cli.UintFlag{
						Name:  "socket-so-mark",
						Usage: "(linux only) Mark network packet with SO_MARK",
					},
					&cli.DurationFlag{
						Name:    "websocket-ping-frequency",
						Aliases: []string{"websocket-ping-frequency-sec"},
						Value:   30 * time.Second,
						Usage:   "Frequency of websocket pings",
					},
					&cli.BoolFlag{
						Name:  "websocket-mask-frame",
						Usage: "Enable masking of websocket frames",
					},
					&cli.StringSliceFlag{
						Name:  "dns-resolver",
						Usage: "Dns resolver to use",
					},
					&cli.BoolFlag{
						Name:    "dns-resolver-prefer-ipv4",
						Usage:   "Prioritize IPv4 for DNS lookup",
						EnvVars: []string{"WSTUNNEL_DNS_PREFER_IPV4"},
					},
					&cli.StringSliceFlag{
						Name:  "restrict-to",
						Usage: "Restrict tunnels to specific destinations",
					},
					&cli.StringSliceFlag{
						Name:    "restrict-http-upgrade-path-prefix",
						Aliases: []string{"r"},
						Usage:   "Restrict tunnels to specific path prefixes",
						EnvVars: []string{"WSTUNNEL_RESTRICT_HTTP_UPGRADE_PATH_PREFIX"},
					},
					&cli.StringFlag{
						Name:  "restrict-config",
						Usage: "Path to restriction config file",
					},
					&cli.StringFlag{
						Name:  "tls-certificate",
						Usage: "Custom TLS certificate path",
					},
					&cli.StringFlag{
						Name:  "tls-private-key",
						Usage: "Custom TLS private key path",
					},
					&cli.StringFlag{
						Name:  "tls-client-ca-certs",
						Usage: "Enables mTLS with specific CA certs",
					},
					&cli.StringFlag{
						Name:    "http-proxy",
						Aliases: []string{"p"},
						Usage:   "HTTP proxy to connect to client",
						EnvVars: []string{"HTTP_PROXY"},
					},
					&cli.StringFlag{
						Name:    "http-proxy-login",
						Usage:   "Login for http proxy",
						EnvVars: []string{"WSTUNNEL_HTTP_PROXY_LOGIN"},
					},
					&cli.StringFlag{
						Name:    "http-proxy-password",
						Usage:   "Password for http proxy",
						EnvVars: []string{"WSTUNNEL_HTTP_PROXY_PASSWORD"},
					},
					&cli.DurationFlag{
						Name:    "remote-to-local-server-idle-timeout",
						Aliases: []string{"remote-to-local-server-idle-timeout-sec"},
						Value:   3 * time.Minute,
						Usage:   "Idle timeout for reverse tunnel server",
					},
					&cli.BoolFlag{
						Name:  "enable-tun",
						Usage: "Accept packet-level tun sessions (Go-only extension). Flows are still subject to restrictions",
					},
					&cli.DurationFlag{
						Name:  "tun-udp-timeout",
						Value: 30 * time.Second,
						Usage: "Close a tun UDP flow after this long without traffic",
					},
					&cli.IntFlag{
						Name:  "tun-max-flows",
						Value: server.DefaultTunMaxFlows,
						Usage: "Maximum concurrent outbound flows across all tun sessions",
					},
					&cli.IntFlag{
						Name:  "tun-max-sessions",
						Value: server.DefaultTunMaxSessions,
						Usage: "Maximum concurrent tun sessions; extra sessions are closed immediately",
					},
					&cli.StringSliceFlag{
						Name:  "tun-allow",
						Usage: "Limit tun flow destinations to this CIDR or address (repeatable). The built-in deny list still applies",
					},
				},
				Action: runServer,
			},
			{
				Name:      "basic-header",
				Usage:     "print a Basic Authorization header value for http_upgrade_credentials (prompts for the password)",
				ArgsUsage: "<user>",
				Action: func(c *cli.Context) error {
					if c.NArg() != 1 {
						return errors.New("basic-header takes exactly one user name")
					}
					return basicCredential(c.Args().First(), os.Stdin, os.Stdout, stdinIsTerminal(), readTerminalPassword)
				},
			},
			{
				Name:  "hash-password",
				Usage: "print a bcrypt hash for a user's password_hash (reads the password from the terminal or stdin)",
				Action: func(c *cli.Context) error {
					return hashPassword(os.Stdin, os.Stdout, stdinIsTerminal(), readTerminalPassword)
				},
			},
			{
				Name:      "hash-token",
				Usage:     "print the SHA-256 of a token, or generate a token and print both, for a user's token_sha256",
				ArgsUsage: "[token]",
				Action: func(c *cli.Context) error {
					return hashToken(c.Args().Slice(), os.Stdout, rand.Reader)
				},
			},
		},
		Action: func(c *cli.Context) error {
			configPath := c.String("config")
			if configPath == "" {
				return cli.ShowAppHelp(c)
			}
			cfg, err := loadConfigFile(configPath)
			if err != nil {
				return err
			}
			if cfg.Mode == "client" && cfg.Client != nil {
				return startClient(c, cfg.Client)
			}
			if cfg.Mode == "server" && cfg.Server != nil {
				return startServer(c, cfg.Server)
			}
			return fmt.Errorf("invalid config file: mode and section mismatch")
		},
	}
}

// applyWorkerThreads caps the number of OS threads running Go code at n, the
// Go counterpart of the Rust tokio worker thread count. Zero leaves the runtime
// default (every CPU, or GOMAXPROCS from the environment).
func applyWorkerThreads(n int) error {
	switch {
	case n < 0:
		return fmt.Errorf("nb-worker-threads must not be negative, got %d", n)
	case n > 0:
		runtime.GOMAXPROCS(n)
	}
	return nil
}

func setupLogging(level string) {
	var slogLevel slog.Level
	switch strings.ToUpper(level) {
	case "TRACE", "DEBUG":
		slogLevel = slog.LevelDebug
	case "INFO":
		slogLevel = slog.LevelInfo
	case "WARN":
		slogLevel = slog.LevelWarn
	case "ERROR":
		slogLevel = slog.LevelError
	case "OFF":
		slogLevel = slog.LevelError + 100
	default:
		slogLevel = slog.LevelInfo
	}

	handler := slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: slogLevel,
	})
	slog.SetDefault(slog.New(handler))
}

func runClient(c *cli.Context) error {
	if c.Args().Len() > 1 {
		return fmt.Errorf("unexpected arguments after the server URL (%q): put all flags before the server URL", c.Args().Slice()[1:])
	}
	var serverURL string
	if c.Args().Len() >= 1 {
		serverURL = c.Args().Get(c.Args().Len() - 1) // Get the last argument
	}

	headers := make(map[string]string)
	for _, h := range c.StringSlice("header") {
		parts := strings.SplitN(h, ":", 2)
		if len(parts) == 2 {
			headers[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}

	config := &client.Config{}

	if c.String("config") != "" {
		cfg, err := loadConfigFile(c.String("config"))
		if err != nil {
			return fmt.Errorf("loading config file: %w", err)
		}
		if cfg.Client != nil {
			*config = *cfg.Client
		}
	}
	applyClientFlagOverrides(c, config, serverURL, headers)

	if config.ServerURL == "" {
		return fmt.Errorf("server URL is required")
	}
	slog.Info("Starting client", "serverURL", config.ServerURL)

	return startClient(c, config)
}

func startClient(c *cli.Context, config *client.Config) error {
	if err := client.ValidateConfig(*config); err != nil {
		return err
	}
	wstClient := client.NewClient(*config)
	hasTunnels := false

	// Reject this before anything starts, so a misconfiguration does not leave a
	// half-created device behind.
	tunTunnels := 0
	for _, arg := range config.LocalToRemote {
		if client.IsTunArg(arg) {
			tunTunnels++
		}
	}
	if tunTunnels > 1 {
		return fmt.Errorf("only one tun:// tunnel is supported per client")
	}

	// A tun tunnel owns a device and routes that must be removed on exit, so it
	// needs an orderly shutdown. Other clients keep the default signal behaviour.
	sigCtx := context.Background()
	if tunTunnels > 0 {
		var stop context.CancelFunc
		sigCtx, stop = notifyShutdown(context.Background())
		defer stop()
	}
	var tunHandle *client.TunHandle
	defer func() {
		if tunHandle != nil {
			if err := tunHandle.Close(); err != nil {
				slog.Warn("Tun cleanup incomplete", "err", err)
			}
		}
	}()

	// Asked before anything starts: a refusal or a bad entry then leaves nothing
	// half open, and a full tunnel has not yet moved the routes.
	var serverLocal, serverRemote []*protocol.LocalToRemote
	if config.AcceptServerTunnels {
		var err error
		if serverLocal, serverRemote, err = wstClient.ServerTunnels(sigCtx); err != nil {
			return fmt.Errorf("server tunnels: %w", err)
		}
	}
	var ownLocal, ownRemote []*protocol.LocalToRemote

	for _, arg := range config.LocalToRemote {
		if client.IsTunArg(arg) {
			spec, err := client.ParseTunArg(arg)
			if err != nil {
				return fmt.Errorf("failed to parse local-to-remote tunnel %s: %w", arg, err)
			}
			tunHandle, err = wstClient.StartTun(sigCtx, spec)
			if err != nil {
				return fmt.Errorf("failed to start tun tunnel %s: %w", arg, err)
			}
			hasTunnels = true
			continue
		}
		ltr, err := client.ParseTunnelArg(arg, false)
		if err != nil {
			return fmt.Errorf("failed to parse local-to-remote tunnel %s: %w", arg, err)
		}
		// Listening here, ahead of the server's tunnels, gives our own the port
		// if the two clash.
		if serve, err := wstClient.OpenTunnel(ltr); err != nil {
			slog.Error("Failed to listen", "local", ltr.Local, "err", err)
		} else {
			ownLocal = append(ownLocal, ltr)
			go serve()
		}
		hasTunnels = true
	}

	for _, arg := range config.RemoteToLocal {
		rtr, err := client.ParseTunnelArg(arg, true)
		if err != nil {
			return fmt.Errorf("failed to parse remote-to-local tunnel %s: %w", arg, err)
		}
		ownRemote = append(ownRemote, rtr)
		go wstClient.StartReverseTunnel(rtr)
		hasTunnels = true
	}

	if err := checkReverseClashes(ownRemote, serverRemote); err != nil {
		return err
	}

	for _, t := range serverLocal {
		hasTunnels = true
		if containsTunnel(ownLocal, t) {
			slog.Info("Server tunnel is already one of ours", "local", t.Local)
			continue
		}
		serve, err := wstClient.OpenTunnel(t)
		if err != nil {
			return fmt.Errorf("server tunnel on %s: %w", t.Local, err)
		}
		slog.Info("Server tunnel", "listen", t.Local, "target", net.JoinHostPort(t.Remote, strconv.Itoa(int(t.Port))))
		go serve()
	}
	for _, t := range serverRemote {
		hasTunnels = true
		if containsTunnel(ownRemote, t) {
			slog.Info("Server reverse tunnel is already one of ours", "server_listen", t.Local)
			continue
		}
		slog.Info("Server reverse tunnel", "server_listen", t.Local, "target", net.JoinHostPort(t.Remote, strconv.Itoa(int(t.Port))))
		go wstClient.StartReverseTunnel(t)
	}

	if !hasTunnels {
		if config.AcceptServerTunnels {
			return fmt.Errorf("no tunnels specified, and the server adds none")
		}
		return fmt.Errorf("no tunnels specified. Use -L or -R or config file")
	}

	if tunHandle == nil {
		select {}
	}
	select {
	case <-tunHandle.Done():
		if err := tunHandle.Err(); err != nil {
			return fmt.Errorf("tun tunnel stopped: %w", err)
		}
		return nil
	case <-sigCtx.Done():
		slog.Info("Shutting down")
		return nil
	}
}

// checkReverseClashes refuses a server tunnel that listens where another
// reverse tunnel does with something else to do: the server would share the one
// listener's visitors between them. udp has a listener of its own.
func checkReverseClashes(own, server []*protocol.LocalToRemote) error {
	seen := slices.Clone(own)
	for _, t := range server {
		if containsTunnel(seen, t) {
			continue
		}
		if slices.ContainsFunc(seen, func(o *protocol.LocalToRemote) bool {
			return o.Local == t.Local && (o.Protocol.ReverseUdp != nil) == (t.Protocol.ReverseUdp != nil)
		}) {
			return fmt.Errorf("server reverse tunnel on %s: another reverse tunnel listens there", t.Local)
		}
		seen = append(seen, t)
	}
	return nil
}

// containsTunnel reports whether t is, once parsed, one of tunnels.
func containsTunnel(tunnels []*protocol.LocalToRemote, t *protocol.LocalToRemote) bool {
	return slices.ContainsFunc(tunnels, func(o *protocol.LocalToRemote) bool { return reflect.DeepEqual(o, t) })
}

// notifyShutdown returns a context that ends on the first SIGINT, SIGTERM or
// SIGHUP (a closed terminal or a service reload is treated as a stop request;
// there is no live reload). The signal handlers are released as soon as that
// first signal arrives, so a second signal terminates the process the normal
// way even when the orderly shutdown hangs.
func notifyShutdown(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(parent)
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		defer signal.Stop(sigs)
		select {
		case <-sigs:
			// Release the handlers before announcing the shutdown, so a signal
			// sent after seeing it can no longer be swallowed.
			signal.Stop(sigs)
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

func runServer(c *cli.Context) error {
	slog.Debug("runServer called", "args", c.Args().Slice())
	var listenAddr string
	if c.Args().Len() >= 1 {
		listenAddr = c.Args().Get(c.Args().Len() - 1) // Get the last argument
	}

	config := &server.Config{}

	if c.String("config") != "" {
		cfg, err := loadConfigFile(c.String("config"))
		if err != nil {
			return fmt.Errorf("loading config file: %w", err)
		}
		if cfg.Server != nil {
			*config = *cfg.Server
		}
	}
	applyServerFlagOverrides(c, config, listenAddr)
	if config.ListenAddr == "" {
		config.ListenAddr = "ws://0.0.0.0:8080"
	}
	slog.Info("Starting server", "listenAddr", config.ListenAddr)

	return startServer(c, config)
}

func startServer(c *cli.Context, config *server.Config) error {
	if err := server.ValidateConfig(*config); err != nil {
		return err
	}
	srv := server.NewServer(*config)
	if err := srv.StartError(); err != nil {
		_ = srv.Close()
		return err
	}
	if !srv.HasAccounting() {
		return srv.Start()
	}
	// Accounting has a session to close for every open tunnel, so a stop
	// request must not just end the process.
	ctx, stop := notifyShutdown(context.Background())
	defer stop()
	return serveUntil(ctx, srv.Start, srv.Shutdown)
}

// shutdownWait bounds reporting the open sessions when the server stops.
const shutdownWait = 10 * time.Second

// serveUntil runs start until it returns or ctx ends, then runs shutdown.
func serveUntil(ctx context.Context, start func() error, shutdown func(context.Context) error) error {
	served := make(chan error, 1)
	go func() { served <- start() }()

	var err error
	select {
	case err = <-served:
	case <-ctx.Done():
		slog.Info("Shutting down")
	}
	wait, cancel := context.WithTimeout(context.Background(), shutdownWait)
	defer cancel()
	// A service manager would call the stop failed for records that are lost
	// either way, so this is only logged.
	if serr := shutdown(wait); serr != nil {
		slog.Warn("Did not shut down cleanly", "err", serr)
	}
	return err
}
