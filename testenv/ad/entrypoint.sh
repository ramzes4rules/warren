#!/bin/sh
set -e
if [ "$1" = check ]; then
  # Healthy = a ticket from the DC works for gssapi-with-mic login.
  echo Warren-AD-Passw0rd | KRB5CCNAME=/tmp/hc.cc kinit warren@AD.WARREN.TEST >/dev/null
  KRB5CCNAME=/tmp/hc.cc ssh -q -o BatchMode=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=gssapi-with-mic \
    -o GSSAPIAuthentication=yes warren@sshd.ad.warren.test true
  exit
fi
[ -f /etc/ssh/ssh_host_ed25519_key ] || ssh-keygen -A
grep -q sshd.ad.warren.test /etc/hosts || echo "127.0.0.1 sshd.ad.warren.test" >> /etc/hosts
samba -D
exec /usr/sbin/sshd -D -e
