#!/bin/sh
set -e
if [ "$1" = check ]; then
  # Healthy = a ticket can be obtained and used for gssapi-with-mic login.
  echo warren | KRB5CCNAME=/tmp/hc.cc kinit warren@WARREN.TEST >/dev/null
  KRB5CCNAME=/tmp/hc.cc ssh -q -o BatchMode=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=gssapi-with-mic \
    -o GSSAPIAuthentication=yes warren@gss.warren.test true
  exit
fi
[ -f /etc/ssh/ssh_host_ed25519_key ] || ssh-keygen -A
krb5kdc
exec /usr/sbin/sshd -D -e
