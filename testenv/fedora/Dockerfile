# OpenSSH as shipped by Fedora (the RHEL lineage): it carries the downstream
# patch adding mlkem768nistp256-sha256 and mlkem1024nistp384-sha384, the
# FIPS-approved post-quantum key exchanges. Target for the FIPS profile.
FROM registry.fedoraproject.org/fedora:44
RUN dnf -y install openssh-server openssh-clients nmap-ncat passwd && dnf clean all \
 && ssh-keygen -A \
 && useradd -m -s /bin/sh warren \
 && echo 'warren:warren' | chpasswd
COPY sshd_config /etc/ssh/sshd_config
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
