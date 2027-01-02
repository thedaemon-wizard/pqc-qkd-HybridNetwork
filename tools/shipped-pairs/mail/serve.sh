#!/bin/sh
# usage, in a system's container: serve.sh postfix|exim|dovecot RELAY
# Installs the mail server as the system packages it and starts it with the lab's certificate. For what the package leaves to the owner: TLS is offered, and
# used for mail that leaves; mail from here goes to RELAY (host port). Prints the version, and the TLS library where it is not OpenSSL.
set -e
# By its address: Debian's Postfix looks names up in a chroot, without the container's resolv.conf.
name=$1 to=$(getent hosts "$2" | sed 's/ .*//;q') port=$3 deb=$1
case $1 in exim) deb=exim4-daemon-light;; dovecot) deb=dovecot-imapd;; esac
if command -v apt-get >/dev/null; then get="apt-get -qq update && DEBIAN_FRONTEND=noninteractive apt-get -qq install -y -o Dpkg::Options::=--force-unsafe-io $deb"
elif command -v zypper >/dev/null; then get="zypper -q -n install $name systemd"
else get="dnf -q -y install $name"; fi
for i in 1 2 3; do [ -e /lab/installed ] && break; sh -c "$get" >/lab/$name.log 2>&1 && touch /lab/installed || sleep 5; done
case $name in
postfix)
  # A container has no systemd-tmpfiles run: the spool is made here.
  systemd-tmpfiles --create postfix.conf >/dev/null 2>&1 || { mkdir -p /var/spool/postfix; postfix set-permissions >/dev/null 2>&1 </dev/null; } || :
  postconf -e smtpd_tls_cert_file=/lab/tls.crt smtpd_tls_key_file=/lab/tls.key smtpd_tls_security_level=may smtp_tls_security_level=may inet_interfaces=all inet_protocols=ipv4 maillog_file=/var/log/postfix.log "relayhost=[$to]:$port"
  newaliases 2>/dev/null || :
  postfix start >>/lab/$name.log 2>&1
  postconf -h mail_version;;
exim)
  exim=$(command -v exim4 || command -v exim)
  user=$(stat -c %U /var/spool/exim4 /var/spool/exim 2>/dev/null | head -n 1)
  cp /lab/tls.crt /lab/tls.key /var/spool/ && chown "$user" /var/spool/tls.crt /var/spool/tls.key
  for d in /etc/exim4 /etc/exim; do [ ! -d $d ] || cat >"$d/$(basename $d).conf" <<C
primary_hostname = mail.lab.example
keep_environment =
log_file_path = /tmp/exim_%s
tls_advertise_hosts = *
tls_certificate = /var/spool/tls.crt
tls_privatekey = /var/spool/tls.key
begin routers
relay:
  driver = manualroute
  route_list = * $to
  transport = smtp
begin transports
smtp:
  driver = smtp
  port = $port
C
  done
  $exim -bd >>/lab/$name.log 2>&1
  $exim -bV 2>/dev/null | sed -n '1s/^Exim version \([^ ]*\).*/\1/p' | tr '\n' ' '
  $exim -d -bV 2>&1 | sed -n 's/^Library version: GnuTLS: Compile: \([0-9.]*\).*/GnuTLS \1/p';;
dovecot)
  # Three parts of it: a fourth, as Debian 12 has, would read as an address.
  v=$(dovecot --version | sed 's/[^0-9.].*//' | cut -d. -f1-3)
  { case $v in
    2.4*) echo "dovecot_config_version = $v"; echo "dovecot_storage_version = 2.4.0"; echo "ssl_server_cert_file = /lab/tls.crt"; echo "ssl_server_key_file = /lab/tls.key";;
    *) echo "ssl_cert = </lab/tls.crt"; echo "ssl_key = </lab/tls.key";; esac
    echo "protocols = imap"; echo "ssl = yes"; echo "log_path = /var/log/dovecot.log"; } >/lab/dovecot.conf
  dovecot -c /lab/dovecot.conf >>/lab/$name.log 2>&1
  echo "$v";;
esac
