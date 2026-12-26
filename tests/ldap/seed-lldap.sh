#!/bin/sh
# Fills a fresh lldap with the users of openldap/data.ldif, and "typo", who has a
# misspelt attribute. Usage: seed-lldap.sh ENGINE CONTAINER WEB_URL
set -eu
engine=$1 container=$2 web=$3

token=$(curl -sf "$web/auth/simple/login" -H 'content-type: application/json' \
	-d '{"username":"admin","password":"admin-password1"}' | jq -r .token)

# gql QUERY prints the reply and fails on a GraphQL error.
gql() {
	reply=$(curl -sf "$web/api/graphql" -H "authorization: Bearer $token" \
		-H 'content-type: application/json' -d "$(jq -nc --arg q "$1" '{query:$q}')")
	if echo "$reply" | jq -e .errors >/dev/null; then
		echo "lldap: $1: $reply" >&2
		return 1
	fi
	echo "$reply"
}

group_id() { gql '{groups{id displayName}}' | jq -r --arg n "$1" '.data.groups[] | select(.displayName == $n) | .id'; }

for a in wstAllow wstDeny wstTunnelLocal wstTunnelRemote wstAlow; do
	gql "mutation{addUserAttribute(name:\"$a\",attributeType:STRING,isList:true,isVisible:true,isEditable:false){ok}}" >/dev/null
done
for u in svc alice bob typo; do
	gql "mutation{createUser(user:{id:\"$u\",email:\"$u@example.com\"}){id}}" >/dev/null
	"$engine" exec "$container" /app/lldap_set_password --base-url http://localhost:17170 \
		--admin-username admin --admin-password admin-password1 --username "$u" --password "$u-password1" >/dev/null
done
gql 'mutation{createGroup(name:"tunnel"){id}}' >/dev/null
readonly_id=$(group_id lldap_strict_readonly)
tunnel_id=$(group_id tunnel)
gql "mutation{addUserToGroup(userId:\"svc\",groupId:$readonly_id){ok}}" >/dev/null
for u in alice typo; do
	gql "mutation{addUserToGroup(userId:\"$u\",groupId:$tunnel_id){ok}}" >/dev/null
done
gql 'mutation{updateUser(user:{id:"alice",insertAttributes:[
	{name:"wstallow",value:["tunnel tcp 127.0.0.1:18080-18089"]},
	{name:"wstdeny",value:["tunnel tcp 127.0.0.1:18082"]},
	{name:"wsttunnellocal",value:["tcp://127.0.0.1:18081:127.0.0.1:18080"]},
	{name:"wsttunnelremote",value:["tcp://127.0.0.1:18083:127.0.0.1:18080"]}]}){ok}}' >/dev/null
gql 'mutation{updateUser(user:{id:"typo",insertAttributes:[{name:"wstalow",value:["tunnel tcp *:*"]}]}){ok}}' >/dev/null
