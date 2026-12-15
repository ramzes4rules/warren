# Stands in for old network equipment: an OpenSSH 7.7 restricted to SHA-1
# key exchange, ssh-rsa host keys and CBC ciphers. A client with the modern
# profile must fail here; the compat profile must succeed.
FROM docker.io/library/alpine:3.8
RUN apk add --no-cache openssh-server openssh-client \
 && ssh-keygen -q -t rsa -b 2048 -N '' -f /etc/ssh/ssh_host_rsa_key \
 && adduser -D -s /bin/sh warren \
 && echo 'warren:warren' | chpasswd
COPY sshd_config /etc/ssh/sshd_config
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
