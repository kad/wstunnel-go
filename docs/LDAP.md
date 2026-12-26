# LDAP authentication

The server can check logins against an LDAP directory, and each user's entry can carry the same rules and server tunnels as [RADIUS](RADIUS.md). The tests run against OpenLDAP and lldap. LDAP does no accounting; RADIUS accounting can be used beside it.

This is a build-time option that release binaries do not include:

```sh
make build-ldap          # or: go build -tags ldap ./cmd/wstunnel-go
make build-caddy-ldap    # or: xcaddy build ... --with github.com/kad/wstunnel-go/pkg/auth/ldap
```

## Settings

They go in the `restrict_config` file, for the standalone server and the Caddy module alike. A binary built without LDAP refuses a file with an `ldap:` section.

```yaml
auth_providers: [local, ldap]

ldap:
  url: ldaps://ldap.example.com:636
  bind_dn: uid=wstunnel,ou=people,dc=example,dc=com
  bind_password_file: /etc/wstunnel/ldap-password
  base_dn: ou=people,dc=example,dc=com
  require_group: cn=tunnel,ou=groups,dc=example,dc=com

restrictions:
  - name: everyone-ssh
    match:
      - User: ".+"
    allow:
      - !Tunnel
        protocol: [tcp]
        port: ["22"]
```

| Key | Meaning |
|-----|---------|
| `url` | `ldaps://host[:port]` or `ldap://host[:port]`. Plain `ldap://` without `start_tls` is accepted only for `localhost` and loopback addresses. |
| `start_tls` | `true` to encrypt an `ldap://` connection with StartTLS |
| `ca_file` | PEM certificates to trust instead of the system's. Certificates are always checked. |
| `bind_dn` | the account that searches for users. Anonymous search is not supported. |
| `bind_password`, `bind_password_file` | its password; set exactly one |
| `base_dn` | where users are searched, subtree included |
| `user_filter` | default `(uid={user})`; `{user}` is replaced by the escaped name |
| `name_attribute` | default `uid`; the attribute the typed name must equal |
| `require_group` | only members of this group may log in |
| `timeout` | default `3s`, for one whole login |

## Logins

`auth_providers` sets the order of the checks. `local` (the `users` section) always goes first, and a name defined there is never sent to LDAP. A name the directory does not have is passed to the next provider, so `[local, ldap, radius]` works.

- The server searches with `bind_dn`, then binds as the entry it found, with the Basic password or the Bearer token. A token is therefore the user's LDAP password, with the same rules.
- The name must be written exactly as in `name_attribute`: `Alice` does not log in as `alice`. Directories match names loosely, and each spelling would otherwise count as a separate user in `User` patterns and accounting.
- `user_filter` must not match two entries for one name.
- `require_group` compares the entry's `memberOf`. Membership through a nested group does not count.
- With the OpenLDAP password policy overlay, an account that must change its password after a reset is refused. Expiry warnings and grace logins are logged and accepted.
- A refused login gets `401`. A directory that is down, a wrong `bind_password` or a certificate that does not verify gets `503` with `Retry-After`, with the cause in the server log.
- Every tunnel connection logs in again, over a new connection with two binds and a search. A client that keeps retrying a wrong password can trip the directory's lockout.

## Rules and server tunnels

Four attributes on the user entry, each may have several values:

| Attribute | Value |
|-----------|-------|
| `wstAllow` | one thing the user may ask for |
| `wstDeny` | one thing the user may not do |
| `wstTunnelLocal` | a `-L` tunnel added to the login |
| `wstTunnelRemote` | a `-R` tunnel added to the login |

Their values and effect are those of the `WST-*` attributes in [RADIUS.md](RADIUS.md#what-applies-when). A user with a `wstAllow` is not judged by the `restrictions` of the file. Server tunnels need a client started with `--accept-server-tunnels`. A value that cannot be read refuses the login, and so does any other attribute whose name starts with `wst`.

Each login is logged with what judges it: `rules=ldap`, `rules=file+deny` or `rules=file`, the last two ending in `+tunnels` when the entry adds server tunnels.

Check three things when setting up:

- `bind_dn` must be able to read the four attributes. If it cannot, they are simply absent and the file's rules apply.
- Users must not be able to write them.
- Do not give LDAP users broad rules in the file.

## OpenLDAP

Load the schema [`ldap/wstunnel.schema.ldif`](ldap/wstunnel.schema.ldif). Its OIDs are under `1.3.6.1.4.1.16080443`, a number not registered with IANA.

```sh
ldapadd -Y EXTERNAL -H ldapi:/// -f wstunnel.schema.ldif
```

Then add the class and attributes to a user:

```ldif
dn: uid=alice,ou=people,dc=example,dc=com
changetype: modify
add: objectClass
objectClass: wstunnelUser
-
add: wstAllow
wstAllow: tunnel tcp 10.1.0.0/16:22
```

`require_group` needs the `memberof` overlay. Restrict writes in your access rules; [`tests/ldap/openldap/config.ldif`](../tests/ldap/openldap/config.ldif) has a minimal example in which only the service account reads and no user writes.

## lldap

Create four user attributes named `wstAllow`, `wstDeny`, `wstTunnelLocal` and `wstTunnelRemote`, of type string, list, and not editable by the user. Put the `bind_dn` account in the `lldap_strict_readonly` group. Group and user DNs look like `cn=tunnel,ou=groups,...` and `uid=alice,ou=people,...`.

lldap answers a search under a `base_dn` it does not have with no entries, so a typo there makes every user unknown instead of giving `503`.

## Other directories

FreeIPA and Active Directory are untested. For Active Directory, set both `user_filter: (sAMAccountName={user})` and `name_attribute: sAMAccountName`, and extend the schema with the four attributes if you want per-user rules.

## Tests

`make test-ldap-interop` starts OpenLDAP and lldap with podman or docker and runs the provider and end-to-end tests against them. It needs `xcaddy`, `openssl`, `curl` and `jq`.
