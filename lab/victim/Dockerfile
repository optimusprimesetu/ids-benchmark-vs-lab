FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-server apache2 ethtool iproute2 && rm -rf /var/lib/apt/lists/*
RUN useradd -m -s /bin/bash labuser && mkdir -p /run/sshd \
 && head -c 2000 /dev/urandom | base64 > /var/www/html/small.txt \
 && head -c 60000 /dev/urandom | base64 > /var/www/html/medium.txt \
 && head -c 600000 /dev/urandom | base64 > /var/www/html/large.txt
COPY start.sh /start.sh
CMD ["sh", "/start.sh"]
