FROM docker.io/library/alpine:3.23
# The full-screen programs are for the TUI acceptance tests (tuitest/).
# Dropbear has no SFTP server of its own: it runs OpenSSH's sftp-server.
RUN apk add --no-cache dropbear dropbear-scp openssh-sftp-server \
    htop mc vim tmux less nano ncurses-terminfo-base \
 && mkdir -p /etc/dropbear \
 && adduser -D -s /bin/sh warren \
 && echo 'warren:warren' | chpasswd
EXPOSE 22
# -R: generate host keys on first connection, -F: foreground, -E: log to stderr
CMD ["/usr/sbin/dropbear", "-R", "-F", "-E", "-p", "22"]
