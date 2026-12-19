#!/bin/sh
# Has XiPKI 6.7.2's CA engine make hierarchies of /ca's shape (checklist row 4.4h.88), in the CI job enterprise-pki.
#
#   sh tools/enterprise-pki/xipki/xipki_hierarchy.sh XIPKI_SETUP_DIR OUT_DIR [ARGS...]
#
# XIPKI_SETUP_DIR is the release tarball xipki-setup-6.7.2.tar.gz unpacked (its SHA-256 checked by the CI step), read
# only. This builds the work tree the engine reads in a temporary directory -- the management CLI's jars, Bouncy
# Castle's LTS jars and the two jars of ca.war the CLI does not carry (ca-server, ca-sdk); XiPKI's own H2 properties
# with the TCP server's URL swapped for an embedded file; a ca.json with no remote management, no RA and no audit file;
# XiPKI's rootca and subca profiles as shipped, subca0 (subca with pathLen 0), and this directory's ee and kem768
# profiles, and tlskem768 (XiPKI's shipped tls profile, its key usage rule untouched, its key pair generation
# P256 -> MLKEM768) -- and runs XipkiHierarchy.java with ARGS. 6.7.2's tarball carries, beside each of XiPKI's own jars
# in the management CLI's lib, a -SNAPSHOT copy built from the commit before the release's, with the same classes (its
# manifest, Maven metadata and version text say 6.7.2-SNAPSHOT); the run loads the release jars alone, and stops if a
# -SNAPSHOT jar has no release jar beside it.
set -eu
[ "$#" -ge 2 ] || { echo "usage: xipki_hierarchy.sh XIPKI_SETUP_DIR OUT_DIR [ARGS...]"; exit 2; }
X=$1
OUT=$2
shift 2
H=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/xipki/etc/ca/database" "$W/xipki/profiles" "$W/xipki/sql" "$W/xipki/logs" "$W/lib" "$OUT"

cp "$X"/xipki-mgmt-cli/lib/*.jar "$X"/setup/jars/bouncycastle/*.jar "$W/lib/"
for s in "$W"/lib/*-SNAPSHOT.jar; do
  [ -e "$s" ] || continue
  [ -e "${s%-SNAPSHOT.jar}.jar" ] || { echo "no release jar beside $(basename "$s")"; exit 1; }
  rm "$s"
done
(cd "$W" && jar xf "$X/xipki-ca/tomcat/webapps/ca.war" WEB-INF/lib && mv WEB-INF/lib/ca-server-*.jar WEB-INF/lib/ca-sdk-*.jar lib/ && rm -rf WEB-INF)

for db in ca caconf; do
  sed "s#jdbc:h2:tcp://localhost:9092/~/.xipki/db/h2/$db#jdbc:h2:file:$W/db/$db#" \
    "$X/xipki-ca/tomcat/xipki/etc/ca/database/h2/$db-db.properties" > "$W/xipki/etc/ca/database/$db-db.properties"
  grep -q "jdbc:h2:file:$W/db/$db" "$W/xipki/etc/ca/database/$db-db.properties"
  cp "$X/xipki-mgmt-cli/xipki/sql/h2/$db-init.h2.sql" "$W/xipki/sql/"
done

cat > "$W/xipki/etc/ca/ca.json" <<'JSON'
{
  "master": true,
  "noLock": true,
  "noRA": true,
  "shardId": 0,
  "datasources": [
    {"name": "ca", "conf": {"file": "etc/ca/database/ca-db.properties"}},
    {"name": "caconf", "conf": {"file": "etc/ca/database/caconf-db.properties"}}
  ],
  "remoteMgmt": {"enabled": false},
  "security": {"keyStrongrandomEnabled": false, "signStrongrandomEnabled": false, "defaultSignerParallelism": 4},
  "audit": {"type": "noop"}
}
JSON

P="$X/xipki-mgmt-cli/xipki/ca-setup/certprofile"
cp "$P/certprofile-rootca.json" "$W/xipki/profiles/rootca.json"
cp "$P/certprofile-subca.json" "$W/xipki/profiles/subca.json"
sed 's/"pathLen": 1/"pathLen": 0/' "$P/certprofile-subca.json" > "$W/xipki/profiles/subca0.json"
grep -q '"pathLen": 0' "$W/xipki/profiles/subca0.json"
cp "$H/ee.json" "$H/kem768.json" "$W/xipki/profiles/"
sed 's/"keypairGeneration": "P256"/"keypairGeneration": "MLKEM768"/' "$P/certprofile-tls.json" > "$W/xipki/profiles/tlskem768.json"
grep -q '"keypairGeneration": "MLKEM768"' "$W/xipki/profiles/tlskem768.json"

cd "$W"
java -DXIPKI_BASE="$W/xipki" \
  -Djava.util.logging.config.file="$H/logging.properties" -cp "$W/lib/*" "$H/XipkiHierarchy.java" "$OUT" "$@"
