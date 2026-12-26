# Caddy configuration

The `wstunnel` directive serves wstunnel-go tunnels from a Caddy site. It is provided by the Caddy module `http.handlers.wstunnel`, built into Caddy with `xcaddy build --with github.com/kad/wstunnel-go/pkg/caddy`.

This page covers the directive's syntax and every subdirective, how requests reach it, how `prefix` and path rules decide which requests are tunnels, and how several clients with different paths can share one Caddy site. For the same options in the standalone YAML config, see [CONFIG.md](CONFIG.md).

## Syntax

```text
wstunnel {
    mode rust|ws
    prefix <path>
    jwt_secret <secret>
    insecure_no_jwt_validation
    restrict_config <file>
    restrict_to <host:port>...
    ping_interval <duration>
    idle_timeout <duration>
    mask_frame
    enable_tun
    tun_udp_timeout <duration>
    tun_max_flows <n>
    tun_max_sessions <n>
    tun_allow <cidr|address>...
}
```

The directive takes no arguments on its own line. The block is optional: a bare `wstunnel` is a valid handler that accepts every tunnel request its path reaches, with the default settings. Each subdirective goes on its own line.

`wstunnel` is registered to run before `reverse_proxy`, so it can sit in front of a catch-all proxy without an `order` line. You can still place it explicitly:

```caddyfile
{
    order wstunnel before reverse_proxy
}
```

## Subdirectives

| Subdirective | Arguments | Default | Repeatable |
|---|---|---|---|
| [`mode`](#mode) | `rust` or `ws` | `rust` | no |
| [`prefix`](#prefix) | path | none | no |
| [`jwt_secret`](#jwt_secret) | secret string | none | no |
| [`insecure_no_jwt_validation`](#insecure_no_jwt_validation) | none | off | no |
| [`restrict_config`](#restrict_config) | file path | none | no |
| [`restrict_to`](#restrict_to) | one or more `host:port` | none | yes, one or more per line |
| [`ping_interval`](#ping_interval) | duration | `30s` | no |
| [`idle_timeout`](#idle_timeout) | duration | `3m` | no |
| [`mask_frame`](#mask_frame) | none | off | no |
| [`enable_tun`](#enable_tun) | none | off | no |
| [`tun_udp_timeout`](#tun_udp_timeout) | duration | `30s` | no |
| [`tun_max_flows`](#tun_max_flows) | positive integer | `4096` | no |
| [`tun_max_sessions`](#tun_max_sessions) | positive integer | `256` | no |
| [`tun_allow`](#tun_allow) | one or more CIDRs or addresses | no limit | yes, one or more per line |

Subdirectives that take no argument (`insecure_no_jwt_validation`, `mask_frame`, `enable_tun`) are switches. Giving them an argument is an error.

A subdirective that appears twice is not an error. The last value wins for single-value options (`mode`, `prefix`, and so on). For repeatable options the values accumulate.

### mode

```text
mode rust|ws
```

Selects the transport framing and whether tunnel JWT signatures are checked.

- `rust` (default): compatible with the original Rust `wstunnel`. Tokens are parsed but their signature is not checked.
- `ws`: strict RFC 6455 framing. Signatures are checked when `jwt_secret` is set.

Any other value (including `WS` in another case) fails when the configuration loads.

```caddyfile
wstunnel {
    mode ws
    jwt_secret {$WST_JWT_SECRET}
}
```

### prefix

```text
prefix <path>
```

Only requests whose path starts with `/<path>` are taken by wstunnel. Other requests pass to the next handler. How the match works, and why it is not segment-aware, is covered in [How prefixes match](#how-prefixes-match).

- Leading slashes are optional: `prefix /v1` and `prefix v1` are the same.
- The argument is required. `prefix` on its own fails to load.

```caddyfile
wstunnel {
    prefix tunnel/team-a
}
```

Clients connect to `/tunnel/team-a/events` for this handler.

### jwt_secret

```text
jwt_secret <secret>
```

Shared secret used to verify tunnel JWTs in `mode ws`. The client must sign with the same secret.

- Put the secret in an environment variable and reference it with `{$NAME}`. The Caddyfile reader expands `{$NAME}` when it loads the file.
- `{env.NAME}` is not expanded here. The module receives the literal text `{env.NAME}` as its secret, so do not use it.
- Has no effect in `mode rust`.

```caddyfile
wstunnel {
    mode ws
    jwt_secret {$WST_JWT_SECRET}
}
```

### insecure_no_jwt_validation

```text
insecure_no_jwt_validation
```

In `mode ws`, accept a tunnel whose JWT fails verification, instead of refusing it. Use it only for debugging or migration. It removes the protection `jwt_secret` gives.

### restrict_config

```text
restrict_config <file>
```

Path to a YAML restrictions file. The file must exist and parse when the configuration loads; a missing file fails the load with `restrict_config "<file>": open <file>: no such file or directory`.

Without `restrict_config` and without `restrict_to`, every tunnel the server admits is allowed. Rules are described in [CONFIG.md](CONFIG.md#restriction-config-example). Path rules use Go regular expressions, see [Wildcards](#wildcards).

```caddyfile
wstunnel {
    restrict_config /etc/wstunnel/rules.yaml
}
```

### restrict_to

```text
restrict_to <host:port>...
```

Shortcut for an allow-list of destinations. Each `host:port` becomes a rule that allows a forward tunnel to that exact host and port. Tun sessions are also admitted, but their flows are only allowed when the flow's destination IP matches a `host` written as an IP literal (see [TUN.md](TUN.md)).

- The port must be a number from `0` to `65535`. `host:http` fails the load, and `host` without a port fails the load.
- Give several destinations on one line or repeat the line.
- Use `restrict_config` for anything beyond exact host and port.

```caddyfile
wstunnel {
    restrict_to 10.0.0.5:22 10.0.0.6:443
    restrict_to 10.0.0.7:5432
}
```

### ping_interval

```text
ping_interval <duration>
```

How often the server pings each tunnel connection to keep it alive and notice dead clients. Durations use Caddy's syntax, so `30s`, `5m`, and `1d` are all valid.

- Absent or `0` uses the default of `30s`. `0` does not turn pings off.
- A negative value fails the load.

```caddyfile
wstunnel {
    ping_interval 30s
}
```

### idle_timeout

```text
idle_timeout <duration>
```

How long a reverse-tunnel listener may stay bound with no new use from its client. A listener that has gone idle is closed, so its port is released. Default `3m`.

- Absent or `0` uses the default. `0` does not disable the timeout.
- A negative value fails the load.

```caddyfile
wstunnel {
    idle_timeout 3m
}
```

### mask_frame

```text
mask_frame
```

Accepted, but has no effect. The server does not read `websocket_mask_frame` either, so this switch does not enable masking. It is kept for forward compatibility, as in the YAML config.

### enable_tun

```text
enable_tun
```

Accepts packet-level tun sessions, a wstunnel-go extension. Off by default. It is required even when restrictions allow everything. With `restrict_config`, a rule must also allow the `Tun` protocol; see [TUN.md](TUN.md). `restrict_to` admits tun sessions by itself.

```caddyfile
wstunnel {
    enable_tun
    restrict_config /etc/wstunnel/tun-rules.yaml
}
```

### tun_udp_timeout

```text
tun_udp_timeout <duration>
```

Closes a tun UDP flow after this long with no traffic in either direction. Default `30s`.

A negative value fails the load.

### tun_max_flows

```text
tun_max_flows <n>
```

Maximum concurrent outbound flows (TCP connections plus UDP associations) across all tun sessions on this server. Default `4096`. Flows over the limit are refused.

The argument must be a positive integer. `0`, a negative number, or a non-number fails the load.

### tun_max_sessions

```text
tun_max_sessions <n>
```

Maximum concurrent tun sessions. Default `256`. A client over the limit sees its connection closed straight after upgrade, not an HTTP 503.

The argument must be a positive integer.

```caddyfile
wstunnel {
    enable_tun
    tun_max_flows 8192
    tun_max_sessions 64
}
```

### tun_allow

```text
tun_allow <cidr|address>...
```

Limits the destinations tun flows may reach, in addition to any restriction rule. It only narrows: it cannot lift the built-in deny list (loopback, link-local, metadata addresses, and so on).

- Each entry is a CIDR (`10.0.0.0/8`, `2001:db8::/32`) or a single address (`192.0.2.9`, which is treated as `/32` or `/128`).
- An entry that does not parse fails the load, for example `tun_allow nope` reports `tun_allow "nope": want a CIDR or an address`.
- An IPv4-mapped IPv6 prefix shorter than `/96` is refused. Write the IPv4 network instead.
- Several entries can share a line or be repeated.

```caddyfile
wstunnel {
    enable_tun
    tun_allow 10.0.0.0/8 192.0.2.9
    tun_allow 2001:db8::/32
}
```

## Users and RADIUS

The module authenticates clients itself, from the `users` section of the `restrict_config` file or from RADIUS. There is no subdirective for either, and no `basic_auth` directive is needed in front of `wstunnel`.

Users can come from an LDAP directory too: build with `make build-caddy-ldap` and put an `ldap` section in the same file, as in [LDAP.md](LDAP.md).

For local users, the stock module is enough and the [per-user authentication](CONFIG.md#per-user-authentication) rules apply unchanged. RADIUS has to be built in:

```sh
xcaddy build \
    --with github.com/kad/wstunnel-go/pkg/caddy \
    --with github.com/kad/wstunnel-go/pkg/auth/radius
```

From a checkout, `make build-caddy-radius` does the same with the local sources.

The Caddyfile only points at the rules file:

```caddyfile
tunnel.example.com {
    route /v1/* {
        wstunnel {
            prefix v1
            restrict_config /etc/wstunnel/rules.yaml
        }
    }
}
```

`/etc/wstunnel/rules.yaml` holds the RADIUS settings and the rules:

```yaml
auth_providers: [local, radius]

radius:
  auth_server: "radius.example.com:1812"
  acct_server: "radius.example.com:1813"   # leave out to skip accounting
  secret: "<shared secret>"                # or secret_file: /etc/wstunnel/radius.secret

restrictions:
  - name: alice-ssh
    match:
      - User: "^alice$"
    allow:
      - !Tunnel
        protocol: [tcp]
        port: ["22"]
```

A client of this site logs in with its RADIUS password:

```sh
wstunnel-go client -L tcp://127.0.0.1:2222:127.0.0.1:22 \
    --http-upgrade-path-prefix v1 \
    --http-upgrade-credentials "Basic <base64 of alice:password>" \
    wss://tunnel.example.com
```

`wstunnel-go basic-header alice` prints that value. To try this without a RADIUS server, use [`radius-debug`](CONFIG.md#trying-it-without-a-radius-server). Keys, Bearer tokens and the accounting attributes are described in [RADIUS authentication and accounting](CONFIG.md#radius-authentication-and-accounting). What RADIUS may allow or deny each user, and the tunnels it may add for a client with `--accept-server-tunnels`, are in [RADIUS.md](RADIUS.md). The module answers the client's request for those tunnels, so a `route` in front of `wstunnel` must let a `GET` on the prefix through.

In Caddy:

- A Caddy built without RADIUS refuses a rules file with a `radius:` section, and the configuration does not load.
- On a reload, forward tunnels stay up and report their `Stop` when they close, or when Caddy exits.
- `Calling-Station-Id` is the address that connected to Caddy. Behind another proxy or load balancer, that is the proxy.

## Loading and errors

Caddy reports these errors when the configuration loads, so the site does not start:

- Unknown subdirective (`unrecognized subdirective 'foo'`).
- Missing argument, for example `prefix` with nothing after it.
- Extra argument, for example `prefix v1 extra`, `mask_frame x`, or `ping_interval 1s 2s`. The parser reports the extra token as an unrecognized subdirective, so the message names that token rather than the argument count.
- Unknown `mode`.
- Malformed `tun_allow`, `restrict_to`, duration, or number.
- A `restrict_config` file that is missing or does not parse.
- A negative `tun_udp_timeout`, `ping_interval`, or `idle_timeout`.

These are accepted silently today. They are listed so you do not rely on them:

- Arguments written on the `wstunnel` line itself (`wstunnel foo`) are ignored.
- `restrict_to` with no arguments does nothing.

## How a request reaches wstunnel

The `wstunnel` directive runs before `reverse_proxy`. For each request it does this:

1. If the request is neither a WebSocket upgrade nor an HTTP/2 `POST` with `Content-Type: application/json`, it goes to the next handler. Ordinary traffic is never touched.
2. If `prefix` is set and the path does not start with `/<prefix>`, it also goes to the next handler.
3. Otherwise wstunnel takes the request. Authentication and restriction failures are answered by wstunnel itself (401 or 403). They are not passed on, so a rejected tunnel request never reaches `reverse_proxy`.

Keep this in mind when you place a catch-all `wstunnel` block in a site: any WebSocket upgrade it sees is handled by wstunnel, even one that is not a tunnel.

## Client paths

A client always connects to `/<http_upgrade_path_prefix>/events`. The `events` part is fixed. The client's prefix is the part that Caddy and the restrictions match on.

```yaml
client:
  remote_addr: wss://tunnel.example.com
  http_upgrade_path_prefix: team-a      # connects to /team-a/events
```

The prefix may contain slashes, for example `tunnel/team-a` (connects to `/tunnel/team-a/events`). Do not leave it empty; that produces `//events`.

## How prefixes match

`prefix` is a plain string check. wstunnel prepends `/` and tests whether the request path starts with the result, so `prefix team-a` accepts `/team-a/events`, `/team-a/anything` and also `/team-ab/events`. Restriction rules (see [Wildcards](#wildcards)) are what keep such a request out.

The check runs once in the Caddy handler and again inside the server, with the same value, so it has no extra effect.

Without `prefix`, every WebSocket or HTTP/2 tunnel request in that handler's scope reaches the tunnel code, and only restriction rules decide what is allowed.

## Wildcards

There are two different wildcard syntaxes. Do not mix them.

**Caddy matchers** (`route`, `handle`, `@name path`) use Caddy's glob syntax. `*` matches the rest of the path:

```text
route /team-a/* {
	wstunnel { ... }
}
```

This matches `/team-a/events` but not `/team-a` on its own.

**Restriction rules** (`restrict_config`, `PathPrefix`) use Go regular expressions (RE2) matched against the full URL path. A pattern is not anchored, so add `^` and `$` yourself. In a regex `*` is a quantifier, not a wildcard, so `/team-a/*` there means something else entirely.

```yaml
restrictions:
  - name: team-a
    match:
      - PathPrefix: "^/team-a/events$"        # exactly this path
  - name: any-team
    match:
      - PathPrefix: "^/team-[a-z]+/events$"   # team-a, team-b, ...
```

Caddyfile has no `restrict_http_upgrade_path_prefix_list` subdirective. That list (CLI and YAML only) compiles each entry as `^/` followed by the entry, unescaped, so it is also a regex. Use `restrict_config` from Caddy.

## Several clients, several prefixes, one Caddy

Pick one of these layouts. Each client sets its own `http_upgrade_path_prefix` in every layout.

### Option 1: one `route` and one `wstunnel` per client

Recommended. Each client gets its own handler, with its own prefix, rules file and (in `mode ws`) JWT secret. A request can only ever reach the handler that matches its path.

```caddyfile
tunnel.example.com {
	route /team-a/* {
		wstunnel {
			mode ws
			prefix team-a
			jwt_secret {$TEAM_A_JWT_SECRET}
			restrict_config /etc/wstunnel/team-a.yaml
		}
	}
	route /team-b/* {
		wstunnel {
			mode ws
			prefix team-b
			jwt_secret {$TEAM_B_JWT_SECRET}
			restrict_config /etc/wstunnel/team-b.yaml
		}
	}
	reverse_proxy 127.0.0.1:8000
}
```

`/etc/wstunnel/team-a.yaml`:

```yaml
restrictions:
  - name: team-a-ssh
    match:
      - PathPrefix: "^/team-a/events$"
    allow:
      - !Tunnel
        protocol: [tcp]
        host: "^10\\.1\\.0\\.5$"
        port: ["22"]
```

Requests to other paths on the site, such as `/app`, pass through to `reverse_proxy`.

### Option 2: one `wstunnel`, prefixes told apart by rules

One handler serves every client. Leave out `prefix`, scope the handler with a `route`, and let each client's rule match its own path:

```caddyfile
tunnel.example.com {
	route /tunnel/* {
		wstunnel {
			mode ws
			jwt_secret {$WST_JWT_SECRET}
			restrict_config /etc/wstunnel/rules.yaml
		}
	}
	reverse_proxy 127.0.0.1:8000
}
```

`/etc/wstunnel/rules.yaml`:

```yaml
restrictions:
  - name: team-a
    match:
      - PathPrefix: "^/tunnel/team-a/events$"
    allow:
      - !Tunnel
        protocol: [tcp]
        host: "^10\\.1\\.0\\.5$"
        port: ["22"]
  - name: team-b
    match:
      - PathPrefix: "^/tunnel/team-b/events$"
    allow:
      - !Tunnel
        protocol: [tcp]
        host: "^10\\.2\\.0\\.7$"
        port: ["443"]
```

Clients use `http_upgrade_path_prefix: tunnel/team-a` and `tunnel/team-b`. A path that no rule matches gets a 403 from wstunnel. The route scope matters here: without `route /tunnel/*` the handler would also answer WebSocket upgrades on every other path of the site.

### Option 3: repeated `wstunnel` blocks in one site

Several `wstunnel` directives in the same site also work. A request whose path does not match one block's prefix falls through to the next block, in the order they are written:

```caddyfile
tunnel.example.com {
	wstunnel {
		prefix team-a
		restrict_config /etc/wstunnel/team-a.yaml
	}
	wstunnel {
		prefix team-b
		restrict_config /etc/wstunnel/team-b.yaml
	}
	reverse_proxy 127.0.0.1:8000
}
```

Be careful with overlapping prefixes. `prefix api` accepts `/api2/events`, so if `api2` is written after `api`, its clients are answered by the `api` block. Either pick prefixes that are not string prefixes of each other, or use Option 1, where the `route` matcher checks the full segment.

## Security notes

- In `mode rust` wstunnel never checks the token signature. The path is then only a routing and rules selector, not proof of who the client is. Anyone who knows a path can use it, up to what that path's rules allow.
- In `mode ws` use `jwt_secret` so the signature is checked. Do not set `insecure_no_jwt_validation` on a site that relies on per-client separation: it accepts unverified tokens after a failed check.
- Give each client its own rule with its own `PathPrefix`. A path that matches no rule gets a 403, so a missing rule fails closed.

## Troubleshooting

- **403 "Forbidden by restrictions"** in the log with a `path` field: the path reached wstunnel but no rule matched it. Compare the logged path with the `PathPrefix` regex. Remember the `^` and `$` anchors.
- **A tunnel request falls through to the next handler**: the path does not start with the handler's `prefix`, or the request is not a WebSocket upgrade or an HTTP/2 JSON `POST`. Check the client's `http_upgrade_path_prefix`.
- **Another app's WebSocket is rejected with 403**: a `wstunnel` block without a narrowing `route` is catching it. Wrap the block in a `route` with a path matcher.
- **After editing the Caddyfile**: a reload discards the old handler and closes its tunnels and reverse listeners, so clients reconnect under the new rules.

## Examples

### Minimal: WebSocket tunnels on a dedicated path

```caddyfile
tunnel.example.com {
	route /tunnel/* {
		wstunnel {
			mode ws
			prefix tunnel
			jwt_secret {$WST_JWT_SECRET}
		}
	}
	reverse_proxy 127.0.0.1:8000
}
```

### Restricted tun access

```caddyfile
tunnel.example.com {
	route /vpn/* {
		wstunnel {
			mode ws
			prefix vpn
			jwt_secret {$WST_JWT_SECRET}
			restrict_config /etc/wstunnel/vpn-rules.yaml
			enable_tun
			tun_max_sessions 64
			tun_allow 10.0.0.0/8
		}
	}
	reverse_proxy 127.0.0.1:8000
}
```

### Standalone form, using the module's defaults

```caddyfile
:8080 {
	wstunnel
	reverse_proxy 127.0.0.1:8000
}
```

## Caddy JSON form

`caddy adapt` turns the directive into a `wstunnel` handler whose `config` object uses the Go field names, with durations in nanoseconds. For example `tun_allow` becomes `"TunAllow": ["10.0.0.0/8"]`, and `enable_tun` becomes `"EnableTun": true`. Prefer the Caddyfile; the inline `restrictions` field cannot express host patterns or CIDRs in JSON, so use `restrict_config` for rules.
