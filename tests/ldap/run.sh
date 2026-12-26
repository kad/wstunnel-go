#!/bin/sh
# Starts OpenLDAP and lldap in containers on 127.0.0.1, fills them, and runs the
# given command with their addresses in the environment. Needs podman or docker,
# openssl, curl and jq.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
engine=$(command -v podman || command -v docker) || { echo "needs podman or docker" >&2; exit 1; }
work=$(mktemp -d)
openldap=wst-openldap-$$
lldap=wst-lldap-$$
cleanup() {
	status=$?
	if [ "$status" -ne 0 ]; then
		for c in "$openldap" "$lldap"; do
			echo "--- $c" >&2
			"$engine" logs --tail 30 "$c" >&2 2>&1 || true
		done
	fi
	"$engine" rm -f "$openldap" "$lldap" >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

mkdir "$work/test"
cp "$here/openldap/config.ldif" "$here/openldap/data.ldif" "$here/../../docs/ldap/wstunnel.schema.ldif" "$work/test/"
(
	cd "$work"
	openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=wst-test-ca -keyout ca.key -out test/ca.pem
	openssl req -newkey rsa:2048 -nodes -subj /CN=127.0.0.1 -keyout test/server.key -out server.csr
	printf 'subjectAltName=IP:127.0.0.1\n' >san
	openssl x509 -req -in server.csr -CA test/ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile san -out test/server.pem
) >/dev/null 2>&1
chmod 644 "$work/test/server.key"

"$engine" build -q -t wstunnel-go-test-openldap -f "$here/openldap/Containerfile" "$here/openldap" >/dev/null
"$engine" create --name "$openldap" -p 127.0.0.1::389 -p 127.0.0.1::636 wstunnel-go-test-openldap >/dev/null
"$engine" cp "$work/test" "$openldap:/test"
"$engine" start "$openldap" >/dev/null

"$engine" run -d --name "$lldap" -p 127.0.0.1::3890 -p 127.0.0.1::17170 \
	-e LLDAP_JWT_SECRET=only-for-the-tests-of-wstunnel-go -e LLDAP_KEY_SEED=only-for-the-tests \
	-e LLDAP_LDAP_USER_PASS=admin-password1 -e LLDAP_LDAP_BASE_DN=dc=example,dc=com \
	docker.io/lldap/lldap:v0.6.4 >/dev/null

# address CONTAINER PORT prints where the port is published.
address() { "$engine" port "$1" "$2/tcp" | head -n 1; }

# wait_for COMMAND... retries it for 30 seconds.
wait_for() {
	i=0
	until "$@" >/dev/null 2>&1; do
		i=$((i + 1))
		[ "$i" -lt 60 ] || { "$@"; return 1; }
		sleep 0.5
	done
}

wait_for "$engine" exec "$openldap" ldapsearch -x -H ldap://127.0.0.1 -s base -b ''
"$engine" exec "$openldap" ldapadd -x -H ldap://127.0.0.1 -D cn=admin,dc=example,dc=com -w admin-password1 -f /test/data.ldif >/dev/null
web=http://$(address "$lldap" 17170)
wait_for curl -sf "$web/health"
"$here/seed-lldap.sh" "$engine" "$lldap" "$web"

WST_LDAP_OPENLDAP_URL=ldap://$(address "$openldap" 389)
WST_LDAP_OPENLDAPS_URL=ldaps://$(address "$openldap" 636)
WST_LDAP_LLDAP_URL=ldap://$(address "$lldap" 3890)
WST_LDAP_CA=$work/test/ca.pem
export WST_LDAP_OPENLDAP_URL WST_LDAP_OPENLDAPS_URL WST_LDAP_LLDAP_URL WST_LDAP_CA
"$@"
