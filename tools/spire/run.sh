#!/bin/sh
# SPIRE 1.16.1's server and agent, run on 127.0.0.1 with ML-DSA keys, for the CI job spire (checklist row 4.4h.114).
#
#   sh tools/spire/run.sh SPIRE_DIR OUT_DIR
#
# SPIRE_DIR is the unpacked release archive (its bin/spire-server and bin/spire-agent, unchanged). For each of the
# key types ml-dsa-44, ml-dsa-65 and ml-dsa-87, in OUT_DIR/<key type>/: a server for the trust domain lab.example (a
# name RFC 2606 reserves) whose CA key and JWT signing key are of that type (ca_key_type and jwt_key_type), on the
# memory KeyManager and an SQLite datastore, listening on 127.0.0.1 only; an agent attested with a join token, whose own
# X509-SVID key and its workloads' are of that type too (agent_svid_key_type and workload_x509_svid_key_type), bootstrapped
# from the bundle the server shows; one registration entry, spiffe://lab.example/workload, for this process's uid (the
# unix workload attestor). Then, through the agent's Workload API, as a workload would: the X509-SVID, its key and the
# bundle (x509/svid.0.pem, svid.0.key, bundle.0.pem) and a JWT-SVID for the audience lab (jwt.json), with the server's
# bundle in SPIFFE format (bundle.spiffe.json: its X.509 authorities and JWT keys as a JWK Set). Nothing is reached but
# 127.0.0.1 and the two sockets in OUT_DIR. SPIRE is Apache-2.0 and runs in that job only.
set -eu
[ "$#" -eq 2 ] || { echo "usage: run.sh SPIRE_DIR OUT_DIR"; exit 2; }
server=$1/bin/spire-server
agent=$1/bin/spire-agent
out=$2
"$server" --version 2>&1 | grep -qx "1.16.1" || { echo "not SPIRE 1.16.1: $("$server" --version 2>&1)"; exit 1; }
pids=
trap 'for p in $pids; do kill "$p" 2> /dev/null || true; done' EXIT

# until SECONDS COMMAND...: run COMMAND every half second until it succeeds, for at most SECONDS.
until_ok() {
  n=$(( $1 * 2 )); shift
  while ! "$@" > /dev/null 2>&1; do
    n=$(( n - 1 )); [ "$n" -gt 0 ] || { echo "gave up on: $*"; return 1; }
    sleep 0.5
  done
}

port=48081
for key_type in ml-dsa-44 ml-dsa-65 ml-dsa-87; do
  w=$out/$key_type
  mkdir -p "$w/server/data" "$w/agent/data" "$w/x509"
  cat > "$w/server.conf" <<CONF
server {
  bind_address = "127.0.0.1"
  bind_port = "$port"
  socket_path = "$w/server/api.sock"
  trust_domain = "lab.example"
  data_dir = "$w/server/data"
  log_level = "INFO"
  ca_key_type = "$key_type"
  jwt_key_type = "$key_type"
  ca_subject {
    organization = ["lab.example"]
    common_name = "SPIRE $key_type"
  }
}
plugins {
  DataStore "sql" {
    plugin_data {
      database_type = "sqlite3"
      connection_string = "$w/server/data/datastore.sqlite3"
    }
  }
  NodeAttestor "join_token" {
    plugin_data {}
  }
  KeyManager "memory" {
    plugin_data {}
  }
}
CONF
  "$server" run -config "$w/server.conf" > "$w/server.log" 2>&1 &
  pids="$pids $!"
  until_ok 60 "$server" healthcheck -socketPath "$w/server/api.sock" || { cat "$w/server.log"; exit 1; }
  "$server" bundle show -socketPath "$w/server/api.sock" > "$w/bootstrap.pem"
  token=$("$server" token generate -socketPath "$w/server/api.sock" -ttl 600 | sed -n 's/^Token: //p')
  [ -n "$token" ] || { echo "no join token"; exit 1; }
  cat > "$w/agent.conf" <<CONF
agent {
  data_dir = "$w/agent/data"
  log_level = "INFO"
  server_address = "127.0.0.1"
  server_port = "$port"
  socket_path = "$w/agent/api.sock"
  trust_domain = "lab.example"
  trust_bundle_path = "$w/bootstrap.pem"
  agent_svid_key_type = "$key_type"
  workload_x509_svid_key_type = "$key_type"
}
plugins {
  NodeAttestor "join_token" {
    plugin_data {}
  }
  KeyManager "memory" {
    plugin_data {}
  }
  WorkloadAttestor "unix" {
    plugin_data {}
  }
}
CONF
  "$agent" run -config "$w/agent.conf" -joinToken "$token" > "$w/agent.log" 2>&1 &
  pids="$pids $!"
  until_ok 60 "$agent" healthcheck -socketPath "$w/agent/api.sock" || { cat "$w/agent.log"; exit 1; }
  "$server" entry create -socketPath "$w/server/api.sock" -parentID "spiffe://lab.example/spire/agent/join_token/$token" \
    -spiffeID spiffe://lab.example/workload -selector "unix:uid:$(id -u)" > "$w/entry.txt"
  until_ok 90 "$agent" api fetch x509 -socketPath "$w/agent/api.sock" -write "$w/x509" \
    || { "$agent" api fetch x509 -socketPath "$w/agent/api.sock" || true; tail -30 "$w/agent.log"; exit 1; }
  "$agent" api fetch jwt -socketPath "$w/agent/api.sock" -audience lab -output json > "$w/jwt.json"
  "$server" bundle show -socketPath "$w/server/api.sock" -format spiffe > "$w/bundle.spiffe.json"
  for p in $pids; do kill "$p" 2> /dev/null || true; done
  pids=
  echo "$key_type: an X509-SVID and a JWT-SVID for spiffe://lab.example/workload, and the bundle"
  port=$(( port + 1 ))
done
