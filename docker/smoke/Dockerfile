FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-server \
    sudo \
    python3 \
    python3-apt \
    curl \
    ca-certificates \
    docker.io \
    docker-compose-v2 \
    iproute2 \
    iptables \
    ufw \
    fail2ban \
    && mkdir -p /var/run/sshd /root/.ssh /etc/docker /var/lib/apt/periodic \
    && touch /var/lib/apt/periodic/update-success-stamp \
    && chmod 700 /root/.ssh \
    && sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config \
    && sed -i 's/^#\?PubkeyAuthentication.*/PubkeyAuthentication yes/' /etc/ssh/sshd_config

COPY daemon.json /etc/docker/daemon.json
RUN sed -i 's/\r$//' /etc/docker/daemon.json && chmod 0644 /etc/docker/daemon.json

COPY entrypoint.sh /usr/local/bin/smoke-entrypoint.sh
RUN sed -i 's/\r$//' /usr/local/bin/smoke-entrypoint.sh && chmod 0755 /usr/local/bin/smoke-entrypoint.sh

EXPOSE 22

ENTRYPOINT ["/usr/local/bin/smoke-entrypoint.sh"]
