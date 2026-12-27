FROM alpine:3.21

RUN apk add --no-cache \
    bash \
    ca-certificates \
    dante-server \
    dropbear \
    iproute2 \
    iptables \
    ncurses \
    openssh-client \
    openssh-server \
    openssh-sftp-server \
    python3 \
    tinyproxy \
    tmux \
    && mkdir -p /usr/libexec /var/run/sshd /etc/dropbear /home/probe/.ssh \
    && ln -sf /usr/lib/ssh/sftp-server /usr/libexec/sftp-server \
    && adduser -D -s /bin/bash probe \
    && adduser -D -s /sbin/nologin fjordproxy \
    && chown -R probe:probe /home/probe

COPY entrypoint.sh /usr/local/bin/fjord-probe-entrypoint.sh
RUN chmod +x /usr/local/bin/fjord-probe-entrypoint.sh

ENTRYPOINT ["/usr/local/bin/fjord-probe-entrypoint.sh"]
