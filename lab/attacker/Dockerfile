FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap hydra curl openssh-client sshpass ethtool tcpdump python3-pip \
    && pip install --break-system-packages --no-cache-dir slowloris==0.2.6 \
    && rm -rf /var/lib/apt/lists/*
COPY normal.sh /normal.sh
CMD ["sleep", "infinity"]
