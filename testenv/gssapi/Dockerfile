# MIT Kerberos KDC and an OpenSSH server with gssapi-with-mic in one container.
# Realm WARREN.TEST, host gss.warren.test, user warren@WARREN.TEST (password warren);
# warrenfips@WARREN.TEST (password Warren-Fips-Passw0rd, long enough for FIPS
# 140-only string-to-key) may log in as warren too (.k5login). The KDC issues
# RFC 8009 (SHA-2) enctypes as well, the only ones FIPS 140-only mode can use.
FROM docker.io/library/debian:trixie-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      krb5-kdc krb5-admin-server krb5-user openssh-server openssh-client \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd \
 && useradd -m -s /bin/sh warren \
 && echo 'warren:warren' | chpasswd
COPY krb5.conf /etc/krb5.conf
COPY kdc.conf /etc/krb5kdc/kdc.conf
COPY sshd_config /etc/ssh/sshd_config
COPY entrypoint.sh /entrypoint.sh
# Test-only realm: the master password is not a secret.
RUN kdb5_util create -s -r WARREN.TEST -P warren-master \
 && kadmin.local -q "addprinc -pw warren warren@WARREN.TEST" \
 && kadmin.local -q "addprinc -pw Warren-Fips-Passw0rd warrenfips@WARREN.TEST" \
 && printf 'warren@WARREN.TEST\nwarrenfips@WARREN.TEST\n' > /home/warren/.k5login \
 && chown warren /home/warren/.k5login \
 && kadmin.local -q "addprinc -randkey host/gss.warren.test@WARREN.TEST" \
 && kadmin.local -q "ktadd -k /etc/krb5.keytab host/gss.warren.test@WARREN.TEST" \
 && chmod +x /entrypoint.sh
EXPOSE 22 88/tcp 88/udp
CMD ["/entrypoint.sh"]
