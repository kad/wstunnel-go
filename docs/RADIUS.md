# Per-user rules from RADIUS

A RADIUS server can send, with each Access-Accept, what that login may do. This needs a server built with RADIUS; how to set one up, how logins work and what accounting sends are in [CONFIG.md](CONFIG.md#radius-authentication-and-accounting).

## The attributes

They are vendor-specific attributes under vendor ID `16080443`, which is not registered with IANA and may change.

| Number | Name | Meaning |
|--------|------|---------|
| 1 | `WST-Allow` | one thing the user may ask for |
| 2 | `WST-Deny` | one thing the user may not do |
| 3 | `WST-Tunnel-Local` | a `-L` tunnel added to the login |
| 4 | `WST-Tunnel-Remote` | a `-R` tunnel added to the login |

Each attribute holds one rule or tunnel, up to 247 bytes, and all may be repeated.

## FreeRADIUS

These steps are for FreeRADIUS 3.2. The configuration directory is `/etc/raddb` on Fedora and RHEL and `/etc/freeradius` (or `/etc/freeradius/3.0`) on Debian, Ubuntu and the official container image.

1. Copy [`radius/dictionary.wstunnel`](radius/dictionary.wstunnel) into that directory, and add this line to the `dictionary` file there, with the full path:

   ```
   $INCLUDE /etc/raddb/dictionary.wstunnel
   ```

2. Tell FreeRADIUS about the wstunnel server, in `clients.conf`:

   ```
   client wstunnel {
   	ipaddr = 192.0.2.10
   	secret = <shared secret>
   }
   ```

3. Give users their rules. With the `files` module, add to `mods-config/files/authorize`, above any `DEFAULT` entry. The first line of an entry holds the check, the indented lines the reply, and every one after the first uses `+=`:

   ```
   alice	Cleartext-Password := "alice-pw"
   	WST-Allow += "tunnel tcp 10.1.0.0/16:22,443",
   	WST-Allow += "tunnel tcp *.dev.example.com:8000-8999",
   	WST-Deny  += "tunnel tcp 10.1.9.0/24:*",
   	WST-Allow += "reverse tcp 127.0.0.1:9000"
   ```

   A second credential with its own rules is a second user: with Bearer tokens the user name is the last path segment and the token is the password.

4. Restart FreeRADIUS and check the reply before involving wstunnel:

   ```sh
   echo 'User-Name=alice,User-Password=alice-pw' | radclient -x 127.0.0.1:1812 auth testing123
   ```

   The Access-Accept lists the `WST-Allow` and `WST-Deny` values by name. If they show as `Attr-26...` or not at all, the dictionary was not loaded.

5. Point wstunnel at it (`restrict_config`):

   ```yaml
   auth_providers: [local, radius]
   radius:
     auth_server: "radius.example.com:1812"
     secret: "<shared secret>"
     acct_server: "radius.example.com:1813"   # omit to send no accounting
   ```

   The `clients.conf` entry above covers both ports. What the accounting records hold is described in [CONFIG.md](CONFIG.md#radius-authentication-and-accounting).

The reply must carry `Message-Authenticator`; FreeRADIUS 3.2 adds it.

## Rules

```
tunnel  tcp|udp  <host>:<ports>
tunnel  tun
reverse tcp|udp|socks5|http  <bind>:<ports>
reverse unix  <path>
```

- `tunnel` is about where the server connects for the client. The client's own `-L socks5://` and `http://` tunnels arrive as `tcp` or `udp` connections.
- `<host>` is `*`, an address, a network (`10.0.0.0/8`, `[2001:db8::/32]`), a name, or `*.name` for its subdomains. Address and network rules match destinations written as addresses, and name rules match names, ignoring case and a final dot.
- `reverse` is about the listener the client asks the server to open. `<bind>` is `*`, an address or a network.
- `<ports>` is `*`, or ports and ranges separated by commas.
- `reverse unix` takes an absolute path, ending in `*` to mean everything that starts so.

### What applies when

- A user with at least one `WST-Allow` may do what those allow and nothing else. The `restrictions` of the file are not consulted.
- A user with none follows the `restrictions` file, as without RADIUS rules.
- `WST-Deny` always wins, over `WST-Allow` and over the file.
- Local users (the `users` section) have no RADIUS rules.
- A rule that cannot be read refuses the whole login, and the server logs the user and the reason.
- Each tunnel connection logs in again, so a change in RADIUS applies from the next one.

`port_mapping` exists only in the restrictions file.

### What a deny catches

- An address or network deny on `tunnel` is checked against the address the server is about to connect to, so a name cannot be used to reach a denied address. For a name with several addresses the server skips the denied ones and uses the rest, and the connection fails when none is left. `0.0.0.0` and `::` count as loopback.
- A name deny is checked against the name the client asked for. Another name for the same host, or its address, gets past it.
- `127.0.0.0/8` and `[::1/128]` do not cover the server's own network addresses; deny those separately.
- On reverse tunnels only the listener is checked. Where the client sends the traffic is the client's own business. A user with an address deny cannot bind by name, and a deny on `127.0.0.1` also refuses a bind on `0.0.0.0`.

To forbid the server's loopback to a user who may go anywhere else:

```
WST-Allow += "tunnel tcp *:*",
WST-Deny  += "tunnel tcp 127.0.0.0/8:*",
WST-Deny  += "tunnel tcp [::1/128]:*"
```

Rules name one of `tcp` and `udp`, so write them for both if the user has both.

### Tun

`tunnel tun` lets the user open a tun session and nothing more: each flow inside it needs a `tunnel tcp` or `tunnel udp` rule too. Loopback, link-local, metadata and multicast destinations stay closed unless a rule names an address or network inside that range, as with the file. The server's own tun settings and `tun_allow` still apply.

## Server tunnels

RADIUS can give a login tunnels of its own, which a Go client opens when started with `--accept-server-tunnels`:

```
alice	Cleartext-Password := "alice-pw"
	WST-Tunnel-Local  += "tcp://127.0.0.1:5432:db.corp.example:5432",
	WST-Tunnel-Local  += "socks5://127.0.0.1:1080",
	WST-Tunnel-Remote += "tcp://127.0.0.1:2222:localhost:22",
	WST-Allow         += "tunnel tcp 10.1.0.0/16:*"
```

```sh
wstunnel-go client --accept-server-tunnels \
  --http-upgrade-credentials "Basic <base64 of name:password>" wss://tunnel.example.com
```

A value is what `-L` (for `WST-Tunnel-Local`) or `-R` (for `WST-Tunnel-Remote`) takes, with these differences:

- Only `tcp://`, `udp://`, `socks5://` and `http://`.
- `tcp` and `udp` are `[bind:]port:host:port`; `socks5` and `http` are `[bind:]port`. Ports are 1 to 65535.
- The options are `timeout_sec` in whole seconds (`udp`, `socks5`, `http`), `login` with `password` (`socks5`, `http`) and `proxy_protocol` (local `tcp` and `http`). Anything else, or a `login` without a `password`, is refused.
- A value that cannot be read refuses the whole login, as a rule does.

What the server permits for them:

- A local `tcp` or `udp` tunnel permits exactly its destination, and a remote tunnel exactly its listener on the server. No `WST-Allow` is needed for those, and the `restrictions` file cannot refuse them. `WST-Deny` still does.
- A local `socks5` or `http` tunnel permits **nothing**: where it goes is not known in advance. Give the user a `WST-Allow` or a rule in the file for it.
- The permission belongs to the login, whether or not the client opens the tunnel.

On the client:

- **Opting in trusts the server.** It chooses what listens on your machine, on any address, and which hosts your machine connects to for reverse tunnels.
- The list is asked for once, at start. Restart the client to pick up a change. While the server is unreachable or busy the client keeps trying.
- A server tunnel identical to one given with `-L` or `-R` is opened once. A server `-L` whose port is taken by anything else stops the client. A server `-R` that would share its listener on the server with another reverse tunnel of this client, but not its target or options, stops the client too. One whose port is held by someone else on the server is retried, as with `-R`.
- A value may hold a proxy password. Neither side logs it, but it is in the RADIUS reply and reaches the client.
- The Rust client logs in as before and never gets server tunnels.

## Changing the vendor ID

The server and the RADIUS server must use the same number.

- Server: `vendor_id: 12345` in the `radius` section, or build with `make build-radius RADIUS_VENDOR_ID=12345` (also `build-caddy-radius` and `build-radius-debug`).
- FreeRADIUS: `make radius-dictionary RADIUS_VENDOR_ID=12345` writes `bin/dictionary.wstunnel`.
- `radius-debug`: `--vendor-id 12345`.

If the two differ, the server takes the rules for another vendor's and ignores them, and the user **falls back to the restrictions file**, which may allow more than RADIUS did. Every RADIUS login is logged with what judges it: `rules=radius`, `rules=file+deny` (the file, less the `WST-Deny` rules) or `rules=file`, the last with the vendor IDs seen if the reply had vendor attributes and none was ours. The two `file` values end in `+tunnels` when RADIUS also adds server tunnels. Do not give RADIUS users broad rules in the file.

## Trying it without FreeRADIUS

```sh
make build-radius build-radius-debug
./bin/radius-debug --secret testing --user alice:alice-pw \
  --allow 'alice=tunnel tcp 127.0.0.1:22' --deny 'alice=tunnel tcp 10.0.0.0/8:*'
```
