#!/bin/sh
# usage, in a system's container: read.sh install | read.sh PROGRAM HOST PORT
# The programs with which a mail is read, as the system packages them, on their way to an IMAP server with TLS from the first byte: `install` prints what it has,
# one to a line with its version and TLS library; with a name, that program connects once. The certificate is the lab's: nobody gets in, and its first message is enough.
all="fetchmail isync mutt neomutt thunderbird"
if [ "$1" = install ]; then
  if command -v apt-get >/dev/null; then get="DEBIAN_FRONTEND=noninteractive apt-get -qq install -y --no-install-recommends ncurses-base python3"; apt-get -qq update >/dev/null 2>&1
  elif command -v zypper >/dev/null; then get="zypper -q -n install --no-recommends python3"
  else get="dnf -q -y install --setopt=install_weak_deps=False python3"; fi
  for p in $all; do for i in 1 2 3; do sh -c "$get $p" >/lab/read.log 2>&1 && break; grep -qiE "unable to locate|no match for|no provider|not found in package|no installation candidate" /lab/read.log && break; sleep 5; done; done
  for p in $all; do
    c=$p; [ $p = isync ] && c=mbsync; f=$(command -v $c) || continue
    case $p in
    # Ubuntu 26.04's does not say its version; its package does.
    fetchmail) v=$(fetchmail -V 2>/dev/null | sed -n 's/^This is fetchmail release \([0-9.]*\).*/\1/p'); [ "$v" ] || v=$(dpkg-query -W -f '${Version}' fetchmail | sed 's/^[0-9]*://; s/[^0-9.].*//');;
    isync) v=$(mbsync --version | sed 's/^isync //');;
    mutt|neomutt) v=$($c -v | sed -n '1s/^[A-Za-z]* \([0-9.]*\).*/\1/p');;
    # Ubuntu has a stand-in that asks for a snap.
    thunderbird) v=$(thunderbird --version 2>/dev/null | sed -n 's/.*Thunderbird \([0-9.]*\).*/\1/p'); [ "$v" ] || continue;; esac
    l=$(ldd "$f" 2>/dev/null | sed -n 's/.*\(libgnutls\|libssl\)\.so.*/\1/p' | head -n 1)
    case $p$l in thunderbird*) l=NSS;; *libgnutls) l=GnuTLS;; *libssl) l=OpenSSL;; esac
    echo "$p ${v:-?} ${l:-?}"
  done
  exit
fi
d=$(mktemp -d); cd "$d" || exit 1; export HOME=$d TERM=xterm
case $1 in
fetchmail) printf 'poll %s protocol imap port %s user "a" password "b" ssl no sslcertck\n' "$2" "$3" >rc; chmod 600 rc; set -- fetchmail -f rc -N --nosyslog;;
isync) printf 'IMAPAccount a\nHost %s\nPort %s\nUser a\nPass b\nSSLType IMAPS\nCertificateFile /lab/tls.crt\n\nIMAPStore r\nAccount a\n\nMaildirStore l\nPath %s/\nInbox %s/I\n\nChannel x\nFar :r:\nNear :l:\n' "$2" "$3" "$d" "$d" >rc; set -- mbsync -c rc x;;
mutt|neomutt) printf 'set imap_user=a\nset imap_pass=b\nset certificate_file=/lab/tls.crt\n' >rc; set -- python3 -I /lab/mail/in_a_terminal.py "$1" -F rc -f "imaps://$2:$3/INBOX";;
thunderbird)
  p() { printf 'user_pref("%s", %s);\n' "$1" "$2"; }
  { p mail.accountmanager.accounts '"account1"'; p mail.account.account1.server '"server1"'; p mail.account.account1.identities '"id1"'; p mail.identity.id1.useremail '"a@lab.example"'
    for x in 'type "imap"' "hostname \"$2\"" "port $3" 'socketType 3' 'userName "a"' 'name "a"' 'login_at_startup true' 'check_new_mail true'; do p "mail.server.server1.${x%% *}" "${x#* }"; done
    p mail.provider.suppress_dialog_on_startup true; p datareporting.policy.dataSubmissionPolicyBypassNotification true; p app.update.enabled false; } >user.js
  set -- thunderbird --headless --profile "$d";;
esac
timeout 120 "$@" >/lab/read.log 2>&1 </dev/null
