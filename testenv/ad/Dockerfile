# Active Directory as the KDC: a Samba AD domain controller (Heimdal KDC
# with PAC, AD salts and case rules) and an OpenSSH server whose keytab is
# exported from the domain, as on a Linux host joined to AD.
# Realm AD.WARREN.TEST; user warren (password Warren-AD-Passw0rd, long
# enough for FIPS 140-only string-to-key); service account sshsvc with SPN
# host/sshd.ad.warren.test, AES only. Test-only: passwords are not secrets.
FROM docker.io/library/debian:trixie-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      samba samba-ad-dc samba-ad-provision krb5-user openssh-server openssh-client ldb-tools \
 && rm -rf /var/lib/apt/lists/* /etc/samba/smb.conf \
 && mkdir -p /run/sshd \
 && useradd -m -s /bin/sh warren \
 && usermod -p '*' warren
# Setting NT ACLs on sysvol fails in unprivileged containers (setgroups in
# a user namespace) and sysvol is irrelevant to Kerberos: skip it.
RUN sed -i 's/skip_sysvolacl=False/skip_sysvolacl=True/' \
      /usr/lib/python3/dist-packages/samba/netcmd/domain/provision.py \
 && samba-tool domain provision --realm=AD.WARREN.TEST --domain=WARRENAD \
      --server-role=dc --dns-backend=NONE --host-name=ad --adminpass='Admin-Passw0rd-Test' >/dev/null 2>&1 \
 && samba-tool user add warren 'Warren-AD-Passw0rd' >/dev/null \
 && samba-tool user setexpiry warren --noexpiry >/dev/null \
 && samba-tool user add sshsvc 'Svc-Passw0rd-For-Sshd-1' >/dev/null \
 && samba-tool user setexpiry sshsvc --noexpiry >/dev/null \
 && samba-tool spn add host/sshd.ad.warren.test sshsvc \
 && printf 'dn: CN=sshsvc,CN=Users,DC=ad,DC=warren,DC=test\nchangetype: modify\nreplace: msDS-SupportedEncryptionTypes\nmsDS-SupportedEncryptionTypes: 24\n' \
      | ldbmodify -H /var/lib/samba/private/sam.ldb >/dev/null \
 && samba-tool domain exportkeytab /etc/krb5.keytab --principal=host/sshd.ad.warren.test >/dev/null \
 && klist -ke /etc/krb5.keytab
COPY krb5.conf /etc/krb5.conf
COPY sshd_config /etc/ssh/sshd_config
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 22 88/tcp 88/udp
CMD ["/entrypoint.sh"]
