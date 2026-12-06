#!/bin/sh
# One node of a PPK-less IKEv2 pair shaped after ANSSI-PA-120 where strongSwan 6.1.0 can be, for the CI comparison
# beside the lane (tools/ipsec-pa120/pa120_pair.py, VERIFICATION_CHECKLIST row 2.18). It runs in the lane's own image
# with its entrypoint replaced: no PPK and no arnika, ECDSA P-256 certificates from a CA the run makes and throws away,
# fragmentation on (rule 20), the proposals and lifetimes the driver passes (rules 21, 22, 23 and 32).
#
#   node.sh initiator|responder     environment: NET, IKE_PROPOSALS, ESP_PROPOSALS, IKE_REKEY, CHILD_REKEY
#
# The certificates and keys come from /pa120/pki, mounted read-only. Nothing here is a configuration this repository
# deploys or recommends: the lane itself is the RFC 8784 PPK one in nodes/strongswan.
set -eu
ROLE="$1"
NET="${NET:?NET must be set}"
if [ "$ROLE" = initiator ]; then
    SELF=ini; PEER=res; SELF_IP="$NET.10"; PEER_IP="$NET.20"; START=start
else
    SELF=res; PEER=ini; SELF_IP="$NET.20"; PEER_IP="$NET.10"; START=none
fi
mkdir -p /etc/swanctl/x509ca /etc/swanctl/x509 /etc/swanctl/private
cp /pa120/pki/ca.crt /etc/swanctl/x509ca/ca.crt
cp "/pa120/pki/$SELF.crt" "/etc/swanctl/x509/$SELF.crt"
cp "/pa120/pki/$SELF.key" "/etc/swanctl/private/$SELF.key"
cat > /etc/swanctl/swanctl.conf <<CONF
connections {
    pa120 {
        version = 2
        proposals = ${IKE_PROPOSALS:?}
        local_addrs = $SELF_IP
        remote_addrs = $PEER_IP
        fragmentation = yes
        rekey_time = ${IKE_REKEY:?}
        unique = replace
        local {
            auth = pubkey
            certs = $SELF.crt
            id = $SELF.pa120.test
        }
        remote {
            auth = pubkey
            id = $PEER.pa120.test
        }
        children {
            net {
                local_ts = $SELF_IP/32
                remote_ts = $PEER_IP/32
                esp_proposals = ${ESP_PROPOSALS:?}
                rekey_time = ${CHILD_REKEY:?}
                start_action = $START
            }
        }
    }
}
CONF
rm -f /var/run/charon.vici /var/run/charon.pid
/usr/local/libexec/ipsec/charon &
i=0
while [ ! -S /var/run/charon.vici ]; do
    i=$((i + 1))
    [ "$i" -gt 100 ] && { echo "FATAL: charon's VICI socket did not appear" >&2; exit 1; }
    sleep 0.1
done
swanctl --load-all
echo "[pa120] $ROLE loaded"
wait
