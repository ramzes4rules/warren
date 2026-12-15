# OpenSSH on Alpine. The Alpine release selects the OpenSSH version:
# 3.21 -> 9.9, 3.23 -> 10.x.
ARG ALPINE=3.23
FROM docker.io/library/alpine:${ALPINE}
# The full-screen programs are for the TUI acceptance tests (tuitest/).
# openssh-client-common: scp, the remote side of the SCP tests;
# iproute2-tc: link shaping for the SFTP benchmark (scripts/sftp-bench.sh).
RUN apk add --no-cache openssh-server openssh-client-common iproute2-tc \
    htop mc vim tmux less nano ncurses-terminfo-base \
 && ssh-keygen -A \
 && adduser -D -s /bin/sh warren \
 && echo 'warren:warren' | chpasswd
COPY sshd_config /etc/ssh/sshd_config
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
