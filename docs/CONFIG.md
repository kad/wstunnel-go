# Configuration Guide

`wstunnel-go` supports CLI flags and YAML config files. This guide focuses on the YAML format used by `--config`.

## File structure

Configuration files use a top-level wrapper with `mode`, plus either a `client` or `server` section:

```yaml
mode: client
log_lvl: INFO
no_color: false

client:
  remote_addr: wss://tunnel.example.com
  local_to_remote:
    - "tcp://127.0.0.1:8443:internal.service:443"
```

Top-level fields:

- `mode`: `client` or `server`. Must match the populated section.
- `log_lvl`: `TRACE`, `DEBUG`, `INFO`, `WARN`, `ERROR`, or `OFF`.
- `no_color`: currently a no-op; colored log output is not configurable yet.

Notes:

- Duration values use Go duration syntax such as `10s`, `5m`, or `1h`.
- Tunnel definitions in `local_to_remote` and `remote_to_local` use the same syntax as the CLI `-L` and `-R` flags.
- The config loader maps directly onto the current Go structs. Unknown keys are ignored by YAML parsing, so typos can silently do nothing.
- `mode` is used when invoking the binary with only `--config`. The current runtime does not yet apply `log_lvl` from YAML automatically; use the CLI flag for log level. `no_color` and the `--no-color` flag are currently no-ops.

## Client configuration

Example client config with common options:

```yaml
mode: client
log_lvl: INFO
no_color: false

client:
  remote_addr: wss://tunnel.example.com
  http_upgrade_path_prefix: v1
  mode: rust
  jwt_secret: ""

  http_headers:
    X-Env: production
    X-Cluster: edge-a
  http_headers_file: /etc/wstunnel-go/client-headers.txt
  http_upgrade_credentials: "Basic dXNlcjpwYXNzd29yZA=="

  websocket_ping_frequency: 30s
  websocket_mask_frame: false

  tls_verify_certificate: true
  tls_certificate: /etc/wstunnel-go/client.crt
  tls_private_key: /etc/wstunnel-go/client.key
  tls_sni_override: tunnel.example.com
  tls_sni_disable: false
  tls_ech_enable: false

  socket_so_mark: 0
  connection_min_idle: 2
  connection_retry_max_backoff: 5m
  reverse_tunnel_connection_retry_max_backoff: 1m

  http_proxy: http://proxy.example.net:3128
  http_proxy_login: ""
  http_proxy_password: ""

  dns_resolver:
    - dns://1.1.1.1
    - dns://8.8.8.8
  dns_resolver_prefer_ipv4: false

  local_to_remote:
    - "tcp://127.0.0.1:8443:internal.service:443"
    - "udp://127.0.0.1:1053:1.1.1.1:53?timeout_sec=10"
    - "socks5://127.0.0.1:1080?login=admin&password=secret"
    - "http://127.0.0.1:8080?login=proxy&password=secret"
    - "unix:///tmp/wstunnel.sock:/var/run/docker.sock"

  remote_to_local:
    - "tcp://9090:localhost:443"
```

### Client options

- `remote_addr`: server URL. Use `ws://` / `wss://` for websocket transport and `http://` / `https://` for HTTP/2.
- `http_upgrade_path_prefix`: path prefix used for websocket upgrade / HTTP tunnel endpoints. Default is usually `v1`.
- `mode`: transport framing mode. Use `rust` for compatibility with the original Rust implementation, or `ws` for strict RFC 6455 websocket mode.
- `jwt_secret`: optional shared secret used to sign client tunnel JWTs. If unset, the client preserves legacy Rust-compatible behavior.
- `http_headers`: map of extra request headers added to the server request.
- `http_headers_file`: file with `Header: value` lines. If set, values from the file override duplicate keys in `http_headers`.
- `http_upgrade_credentials`: raw `Authorization` header value sent to the server. For HTTP Basic auth, provide the full header payload such as `Basic dXNlcjpwYXNzd29yZA==`.
- `websocket_ping_frequency`: websocket ping interval.
- `websocket_mask_frame`: currently ignored/no-op; kept for forward compatibility and may be used by future versions.
- `tls_verify_certificate`: verify server certificates when using TLS.
- `tls_certificate`: client certificate path for mTLS.
- `tls_private_key`: private key matching `tls_certificate`.
- `tls_sni_override`: override the SNI hostname sent during TLS handshake.
- `tls_sni_disable`: currently a no-op; SNI is always enabled. Reserved for future use.
- `tls_ech_enable`: currently a no-op; ECH is not yet implemented in the client TLS stack.
- `socket_so_mark`: Linux `SO_MARK` value for outbound connections.
- `connection_min_idle`: keep that many idle client-to-server transport connections open.
- `connection_retry_max_backoff`: currently a no-op; reserved for capping regular client connection retries.
- `reverse_tunnel_connection_retry_max_backoff`: max backoff while retrying reverse-tunnel control connections.
- `http_proxy`: currently a no-op; reserved for configuring an upstream HTTP proxy URL used to reach the wstunnel server.
- `http_proxy_login`: currently a no-op; reserved for an optional proxy username override.
- `http_proxy_password`: currently a no-op; reserved for an optional proxy password override.
- `dns_resolver`: currently a no-op; reserved for configuring explicit DNS resolvers to use.
- `dns_resolver_prefer_ipv4`: currently a no-op; reserved for preferring IPv4 answers when both families are available.
- `local_to_remote`: list of forward tunnels started locally.
- `remote_to_local`: list of reverse tunnels exposed on the server and forwarded back to the client.
- `accept_server_tunnels` (`--accept-server-tunnels`): also open the tunnels the server adds to this login. Off by default, and with it `-L` and `-R` are optional. The server then decides what listens on this machine and what it reaches; see [server tunnels](RADIUS.md#server-tunnels).

### Client tunnel examples

- `tcp://127.0.0.1:8080:example.com:80`: expose local TCP port `8080`, forward to `example.com:80`.
- `udp://127.0.0.1:5353:1.1.1.1:53?timeout_sec=10`: forward UDP with a 10 second idle timeout.
- `socks5://127.0.0.1:1080`: local SOCKS5 proxy.
- `socks5://127.0.0.1:1080?login=admin&password=secret`: local SOCKS5 proxy requiring credentials.
- `http://127.0.0.1:8080`: local HTTP CONNECT proxy.
- `http://127.0.0.1:8080?login=proxy&password=secret`: local HTTP CONNECT proxy requiring credentials.
- `unix:///tmp/wstunnel.sock:/var/run/docker.sock`: local unix socket listener forwarding to a unix socket target.
- `tun://wst0?addr=198.18.0.1/32&route=10.0.0.0/8`: Linux TUN device that routes `10.0.0.0/8` through the server (Go-only; the server needs `enable_tun`). See [TUN.md](TUN.md) for the options and limits.
- `tun://wst0?route=default&routing=auto&dns=1.1.1.1`: full tunnel, all IPv4 and IPv6 traffic through the server. `route=default` must be the only `route`; `routing=auto|fwmark|pin` (default `auto`) chooses how the tunnel's own connection avoids the TUN, and `dns=ADDR` (repeatable) sets the resolver through `resolvectl`. Both are valid only with `route=default`. `configure=false` is not allowed with them, and `connection_min_idle` cannot be combined with `route=default`. See [Full tunnel in TUN.md](TUN.md#full-tunnel-routedefault).
- `tcp://9090:localhost:443` under `remote_to_local`: reverse TCP tunnel. The current Go implementation uses the target host/port as both the server-side listener address and the client-side dial target, so it does not yet support a separate server listener address mapped to a different local target.

### Current client limitations

- Reverse UDP, reverse SOCKS5, and reverse HTTP proxy are not implemented in this Go version yet. Do not place those tunnel types in `remote_to_local`.
- `tun://` works only under `local_to_remote`, only once per client, and only on Linux.
- With `route=default`, `socket_so_mark` (if set) is the firewall mark and routing table id of the tunnel's own traffic in `fwmark` mode; without it the client uses `0x7774`. It must not be `0`, `253`, `254` or `255`.
- `websocket_ping_frequency` also drives dead-peer detection for HTTP/2 tun sessions (`0` disables it).

## Server configuration

Example server config with TLS, restrictions, and compatibility options:

```yaml
mode: server
log_lvl: INFO
no_color: false

server:
  listen_addr: wss://0.0.0.0:8443
  http_upgrade_path_prefix: v1
  mode: rust

  jwt_secret: ""
  insecure_no_jwt_validation: false

  websocket_ping_frequency: 30s
  websocket_mask_frame: false

  socket_so_mark: 0
  dns_resolver:
    - dns://1.1.1.1
  dns_resolver_prefer_ipv4: false

  restrict_to:
    - "127.0.0.1:22"
    - "internal.service:443"
  restrict_http_upgrade_path_prefix_list:
    - v1
    - edge
  restrict_config: /etc/wstunnel-go/restrictions.yaml

  tls_certificate: /etc/wstunnel-go/server.crt
  tls_private_key: /etc/wstunnel-go/server.key
  tls_client_ca_certs: /etc/wstunnel-go/clients-ca.pem

  http_proxy: ""
  http_proxy_login: ""
  http_proxy_password: ""

  remote_to_local_server_idle_timeout: 3m
```

### Server options

- `listen_addr`: server bind URL. Examples: `ws://0.0.0.0:8080`, `wss://0.0.0.0:8443`, `http://0.0.0.0:8080`, `https://0.0.0.0:8443`.
- `http_upgrade_path_prefix`: path prefix used for incoming tunnel requests.
- `mode`: websocket compatibility mode. Use `rust` to match Rust framing/behavior or `ws` for RFC 6455 websocket handling.
- `jwt_secret`: optional verification secret for tunnel JWTs. In `mode: ws`, signatures are verified when this is set. In `mode: rust`, tokens are still parsed in Rust-compatible mode and are not cryptographically verified.
- `insecure_no_jwt_validation`: in `mode: ws`, allow Rust-compatible parsing of HS256 tunnel JWTs without signature verification when interoperability matters more than strict validation. It does not make `mode: rust` any stricter; that mode remains compatibility-oriented.
- `websocket_ping_frequency`: websocket ping interval sent by the server.
- `websocket_mask_frame`: currently a no-op; reserved for future use and does not affect websocket frame masking.
- `socket_so_mark`: Linux `SO_MARK` value for server listener sockets, including reverse-tunnel listeners. It is not applied to outbound target dials made by the server.
- `dns_resolver`: currently a no-op; reserved for explicit resolvers the server should use.
- `dns_resolver_prefer_ipv4`: currently a no-op; reserved for preferring IPv4 DNS results when both families are present.
- `restrict_to`: allow-list of destinations that clients may request.
- `restrict_http_upgrade_path_prefix_list`: allow-list of accepted path prefixes.
- `restrict_config`: path to restriction rules file. A file that is missing or cannot be parsed stops the server (and makes Caddy reject the configuration) instead of starting without restrictions.
- `tls_certificate`: PEM certificate used by the server.
- `tls_private_key`: PEM private key matching `tls_certificate`.
- `tls_client_ca_certs`: CA bundle for client-certificate verification (mTLS).
- `http_proxy`: currently a no-op; reserved for an upstream proxy the server should use for outbound requests when relevant.
- `http_proxy_login`: currently a no-op; reserved for an optional proxy username override.
- `http_proxy_password`: currently a no-op; reserved for an optional proxy password override.
- `remote_to_local_server_idle_timeout`: how long an idle reverse listener may stay bound without new client use.
- `enable_tun`: accept packet-level tun sessions (Go-only extension). Default `false`. Required even when restrictions allow every protocol, because an empty `protocol:` list admits all of them.
- `tun_udp_timeout`: close a tun UDP flow after this long without traffic in either direction. Default `30s`.
- `tun_max_flows`: budget of concurrent outbound flows (TCP connections plus UDP associations) shared by ALL tun sessions on the server. Default `4096`. A session is additionally capped at 4096 flows of its own. Flows over the budget are refused (TCP gets a reset). Worst-case memory is roughly 128 KiB per live UDP flow (two 64 KiB relay buffers), so it is bounded by `tun_max_flows` server-wide, plus a gVisor stack and NIC queue (up to 32 MiB at MTU 65535) per session.
- `tun_allow`: list of networks (CIDR, or a single address) that tun flows may reach, applied in addition to any restriction rule. Empty means no extra limit. It only narrows: it does not lift the built-in deny list, and it does not affect other tunnel types. An entry that does not parse makes the command line and the Caddy module refuse to start, and a server built in code from such a value refuses every tun flow. On the command line it is `--tun-allow` and can be repeated.
- `tun_max_sessions`: maximum concurrent tun sessions. Default `256`. The check runs after the connection is upgraded, so a client over the limit sees the connection closed immediately (not an HTTP 503). On WebTransport every stream is a session.

## Restriction config example

The server also supports a separate restrictions file referenced by `restrict_config`. A minimal example looks like this:

```yaml
restrictions:
  - name: allow-ssh
    match:
      - Any
    allow:
      - !Tunnel
        protocol: [tcp]
        host: "^127\\.0\\.0\\.1$"
        port: ["22"]

  - name: allow-edge-prefix
    match:
      - PathPrefix: "^/edge/events$"
    allow:
      - !Tunnel
        protocol: [tcp]
        host: ".*\\.internal\\.example\\.com"
        port: ["443"]

  - name: allow-reverse-tcp
    match:
      - Any
    allow:
      - !ReverseTunnel
        protocol: [ReverseTcp]
        port: ["20000..20100"]
```

`match` entries accept either `Any` or regex-based fields such as `PathPrefix`, `Authorization`, `ClientCommonName`, and `User`. `User` matches the name of a user authenticated by the `users` section (see [Per-user authentication](#per-user-authentication)).

`allow` entries must use tagged YAML objects:

- `!Tunnel` for regular forward tunnels (`tcp`, `udp`, `socks5`, `http`, `unix`)
- `!ReverseTunnel` for reverse listeners (`ReverseTcp`, `ReverseUnix`, and related reverse tunnel protocol names)

Use `restrict_config` when simple `restrict_to` lists are not expressive enough.

### Per-user authentication

The restrictions file can also name users in a `users` section. Each user has a password, a token, or both. Rules then match the authenticated user with `User`:

```yaml
users:
  - name: fkzl
    password_hash: "<output of hash-password>"
    token_sha256: "<output of hash-token>"

restrictions:
  - name: fkzl-ssh
    match:
      - User: "^fkzl$"
    allow:
      - !Tunnel
        protocol: [tcp]
        port: ["22"]
```

Clients send one of two `Authorization` headers:

- `Basic base64(user:password)`. The user name comes from the header. The URL path is not used to identify the user.
- `Bearer <token>`. The user name is the last path segment. A trailing `events` is ignored, because the Go client requests `/<prefix>/events`, so `/xyz/fkzl` and `/xyz/fkzl/events` both identify `fkzl`.

The Go client sends either header from `http_upgrade_credentials`. A Bearer credential needs `http_upgrade_path_prefix`, because the user name comes from the path. The client refuses to start without it.

Only a `User` match ties a rule to one user. A `PathPrefix` or other match admits any authenticated user, because Basic ignores the path. Write per-user rules with `User` alone.

A wrong or missing credential gets `401 Unauthorized` with a `WWW-Authenticate: Basic` challenge. An authenticated user that no restriction admits gets `403 Forbidden by restrictions`. A `users` section with no restrictions denies every tunnel.

Create the stored values with the `hash-password` and `hash-token` subcommands. The server rejects a `password_hash` that was not made at the cost `hash-password` uses, and a `token_sha256` that is not 64 hex characters, so a hash from another tool will not load:

```sh
wstunnel-go hash-password          # prompts for the password, prints a bcrypt hash
wstunnel-go hash-token             # generates a token, prints the token and its SHA-256
wstunnel-go hash-token MYTOKEN     # prints only the SHA-256 of an existing token
wstunnel-go basic-header fkzl      # prints the Basic header for user fkzl, prompts for the password
```

`basic-header` prints the whole `Authorization` value, so the client can use it as is. The password is read with echo off on a terminal, or from stdin when piped, for example `echo "pass" | wstunnel-go hash-password` or `cat pwfile | wstunnel-go hash-password`. Trailing whitespace is dropped on both paths, so a password cannot end in a space or tab.

Give generated tokens to the user once. Do not pass a token on the command line if shell history is a concern, and use the generate form instead.

Notes:

- This is a Go-only feature. The Rust `wstunnel` does not support these headers.
- Credentials are verified on every connection. Secrets and the `Authorization` header are never logged.
- Use TLS. Basic and Bearer credentials are sent in headers, so they must not travel over plain `http://` or `ws://` on an untrusted network.
- Users can also come from RADIUS, see [RADIUS authentication and accounting](#radius-authentication-and-accounting), or from an LDAP directory, see [LDAP.md](LDAP.md).
- Users are read from the `restrict_config` file only. The Caddy module's inline restrictions do not carry a `users` section yet.

#### Client examples

The Go client sends the credential from `http_upgrade_credentials` on every connection. Use one of the two forms that match the server's user.

Basic: the user name and password come from the header. Run `wstunnel-go basic-header fkzl` and paste its output as the value, or replace the placeholder with `base64` of `user:password` yourself:

```yaml
mode: client
client:
  remote_addr: wss://tunnel.example.com
  http_upgrade_path_prefix: v1
  http_upgrade_credentials: "Basic <base64 of user:password>"
```

Bearer: the token is sent as is. The Go client requests `/<prefix>/events`, so a prefix of `xyz/fkzl` names the user `fkzl`:

```yaml
mode: client
client:
  remote_addr: wss://tunnel.example.com
  http_upgrade_path_prefix: xyz/fkzl
  http_upgrade_credentials: "Bearer <token from hash-token>"
```

### RADIUS authentication and accounting

The server can check logins against a RADIUS server and report sessions to RADIUS accounting. This is a build-time option that release binaries do not include:

```sh
make build-radius          # or: go build -tags radius ./cmd/wstunnel-go
make build-caddy-radius    # or: xcaddy build ... --with github.com/kad/wstunnel-go/pkg/auth/radius
```

A binary built without it refuses to start with a `radius:` section. The settings go in the `restrict_config` file, next to `users` and `restrictions`:

```yaml
auth_providers: [local, radius]

radius:
  auth_server: "radius.example.com:1812"   # leave out to only send accounting
  acct_server: "radius.example.com:1813"   # leave out to only check logins
  secret: "<shared secret>"                # or secret_file: /etc/wstunnel/radius.secret
  nas_identifier: gateway-1                # default "wstunnel"
  timeout: 3s                              # for one login or accounting record, resends included
  retries: 2                               # resends within the timeout, 0 to 10
  vendor_id: 16080443                      # of the per-user rule attributes, see RADIUS.md

users:
  - name: admin
    token_sha256: "0000000000000000000000000000000000000000000000000000000000000000"

restrictions:
  - name: everyone-ssh
    match:
      - User: ".+"
    allow:
      - !Tunnel
        protocol: [tcp]
        port: ["22"]
```

#### Trying it without a RADIUS server

`radius-debug` is a small server for checking a configuration by hand, not for production. It takes its users on the command line, answers logins on port 1812 and accounting on port 1813, and prints every request with the reason for its answer:

```sh
make build-radius-debug    # or: go build ./cmd/radius-debug
./bin/radius-debug --secret testing --user alice:alice-pw
```

Point the `radius:` section at it (`auth_server: "127.0.0.1:1812"`, `acct_server: "127.0.0.1:1813"`, `secret: testing`), start wstunnel-go and connect as `alice`. `--listen` and `--acct-listen` change the addresses, `127.0.0.1:1812` and `127.0.0.1:1813` by default. Passwords are never printed, only their length. A different shared secret on the two sides shows up as a message here, while wstunnel-go just reports that the server did not answer. Keep a restriction that admits the user: without one the login is accepted, the tunnel gets `403`, and no accounting is sent.

#### Logins

`auth_providers` sets the order of the checks. The default is `[local]`, and `local` (the `users` section) always goes first. To use RADIUS logins, list `radius`. A section with only `acct_server` needs no entry there.

- A name defined in `users` is never sent to RADIUS, whatever its case (`Admin` counts as `admin`), even when its password or token is wrong.
- For any other name, the Basic password or the Bearer token is sent as the RADIUS cleartext password. With Bearer the user name is the last path segment, as for local users.
- A RADIUS reject is final and gets `401`. `Access-Challenge` counts as a reject.
- When the RADIUS server does not answer, or too many checks are already waiting, the client gets `503` with `Retry-After`.
- Anchor `User` patterns (`^alice$`). With RADIUS the server decides which names exist, and `alice` also matches `alice@other`. It may also accept variants such as a different case or a trailing space as the same person.
- Response times, and `503` while RADIUS is down, can show a caller which names are defined locally.
- RADIUS PAP carries at most 128 bytes of password, so a longer password or token is rejected.

#### Per-user rules

RADIUS can also say what each user may do, with `WST-Allow` and `WST-Deny` attributes. A user with a `WST-Allow` is not judged by the `restrictions` below. `WST-Tunnel-Local` and `WST-Tunnel-Remote` add tunnels that a client with `--accept-server-tunnels` opens. See [RADIUS.md](RADIUS.md), which includes the FreeRADIUS dictionary and setup.

#### Accounting

With `acct_server` set, every session sends `Start` and `Stop`, for local users too. A session is one authenticated tunnel connection. On reverse tunnels it starts when a visitor takes a waiting connection.

| Attribute | Value |
|-----------|-------|
| `Acct-Status-Type` | `Start` or `Stop` |
| `Event-Timestamp` | when the session started (`Start`) or ended (`Stop`) |
| `Acct-Session-Id` | random, one per session |
| `User-Name` | authenticated user; left out without authentication |
| `NAS-Identifier` | `nas_identifier` |
| `Calling-Station-Id` | wstunnel client address |
| `Called-Station-Id` | destination `host:port`, the listen address or socket of a reverse tunnel (for reverse SOCKS5 and HTTP proxy, the target the visitor chose), or `tun` |
| `Connect-Info` | visitor address (reverse tunnels only) |
| `Acct-Input-Octets`, `Acct-Input-Gigawords` | payload bytes received from the client (`Stop`) |
| `Acct-Output-Octets`, `Acct-Output-Gigawords` | payload bytes sent to the client (`Stop`) |
| `Acct-Session-Time` | seconds (`Stop`) |
| `Acct-Terminate-Cause` | `User-Request`, or `Admin-Reboot` when the server shuts down (`Stop`) |

Accounting never delays or fails a tunnel. A record is tried three times, spread over `timeout` (a third each, whatever `retries` is), and then logged and dropped, as is a record that finds the queue full. On shutdown the server refuses new tunnels, cuts the open ones so that their `Stop` carries the final counts, and waits up to 10 seconds to send the `Stop` records, and logs a warning for any it could not send. Strings longer than 253 bytes are cut.

The Go client keeps an idle forward UDP tunnel open until it exits, so the `Stop` for such a session arrives then.

PAP over UDP protects the password only with the shared secret. Keep the RADIUS traffic on a trusted network or a VPN, and use a long random secret. The server requires `Message-Authenticator` on every Access reply, so the RADIUS server must send it.

### Tun sessions

A tun session is admitted by a rule that allows protocol `Tun`. Every flow inside it is then checked as a `Tcp` or `Udp` tunnel to the flow's destination IP and port, against the **same** rule:

```yaml
restrictions:
  - name: office-vpn
    match:
      - PathPrefix: "^/vpn"
    allow:
      - !Tunnel
        protocol: [Tun]
      - !Tunnel
        protocol: [Tcp, Udp]
        cidr: [10.0.0.0/8]
      - !Tunnel
        protocol: [Tcp]
        port: ["443"]
        cidr: [0.0.0.0/0]
```

- Put `Tun` in its own `!Tunnel` entry. The session claim carries the placeholder destination `0.0.0.0:0`, so `port` or `cidr` filters on the same entry would reject the session itself.
- Loopback, link-local (including `169.254.169.254`), unspecified, multicast, broadcast, `fd00:ec2::254` and the Alibaba (`100.100.100.200`) and Azure (`168.63.129.16`) metadata addresses are denied even when a rule matches. An IPv6 address that embeds a denied IPv4 address (NAT64 `64:ff9b::/96`, the local-use NAT64 prefix `64:ff9b:1::/48` read at each possible prefix length, 6to4 `2002::/16`, ISATAP `...:0:5efe:a.b.c.d` and `...:200:5efe:a.b.c.d`, the deprecated IPv4-compatible `::/96`) is denied too, and no rule can lift that. A rule lifts this only with a CIDR that lies entirely inside a denied prefix containing the destination, for example `127.0.0.1/32` or `127.0.0.0/8` for loopback. Broad CIDRs never lift it: `0.0.0.0/0`, `::/0`, `::/1` and the routing pair `0.0.0.0/1` + `128.0.0.0/1` lift nothing, and neither does a CIDR that merely straddles a denied prefix (`126.0.0.0/7` for `127.0.0.0/8`).
- The server ignores the `r` and `rp` a client puts in a tun claim: it evaluates restrictions against the fixed placeholder `0.0.0.0:0`, so a forged destination changes nothing.
- Rules built from `--restrict-to host:port` (and `restrict_to`) also admit tun sessions, still subject to `enable_tun`. Each flow is then checked against the same `host`/`port` entries, and a flow only has an IP, so only flows whose destination IP matches a `host` that was written as an IP literal, on that port, are allowed. Use IP literals in `restrict_to` if you want tun access.
- A `!Tunnel {}` entry with no `protocol` list allows everything, including tun sessions and every flow outside the deny list.
- Without any restrictions, `enable_tun` alone admits sessions, and every flow outside the deny list is allowed.

## Caddy module

The full directive syntax, every subdirective, and how prefixes, wildcards and several clients through one site work are in [CADDY.md](CADDY.md). The Caddy module (`http.handlers.wstunnel`, built with `xcaddy build --with github.com/kad/wstunnel-go/pkg/caddy`) registers a `wstunnel` Caddyfile directive that runs before `reverse_proxy`. It serves the WebSocket and HTTP/2 transports; WebTransport is not served through Caddy.

```caddyfile
wstunnel {
    mode rust                      # or ws
    prefix wstunnel                # path prefix, without the leading slash
    jwt_secret {$WST_JWT_SECRET}  # mode ws: verify tunnel JWTs; clients need the same secret
    insecure_no_jwt_validation     # mode ws: accept unverified JWTs after a failed check
    restrict_config /etc/wstunnel/rules.yaml
    restrict_to 10.0.0.5:22        # repeatable
    ping_interval 30s
    idle_timeout 3m
    mask_frame
    enable_tun
    tun_udp_timeout 30s
    tun_max_flows 4096
    tun_max_sessions 256
    tun_allow 10.0.0.0/8 192.0.2.9   # one or more per line, repeatable
}
```

- `jwt_secret` is what `mode ws` verifies tunnel JWTs against. Read it from the environment (`{$NAME}`) so it stays out of the Caddyfile. `mode rust` never checks the signature.
- Values are validated when the configuration loads: an unknown `mode` or a `tun_allow` entry that does not parse fails the load instead of starting a handler that does something else.
- On a configuration reload Caddy discards the old handler. Its tun sessions and reverse-tunnel listeners are closed, so clients reconnect and are subject to the new rules.
- The module's JSON form (`caddy adapt` output) uses the Go field names of the server configuration under `config` (for example `EnableTun`, `TunAllow`), with durations in nanoseconds. Prefer the Caddyfile. The inline `restrictions` field cannot express host patterns or CIDRs in JSON; use `restrict_config` for rules.
- A tun session over Caddy needs a restriction rule that allows `Tun` (see [Tun sessions](#tun-sessions)), exactly as with the standalone server.
