FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      nikto sqlmap gobuster hydra apache2-utils curl python3 iproute2 sshpass openssh-client && rm -rf /var/lib/apt/lists/*
COPY lab/attack.sh lab/visitors.py /lab/
CMD ["sleep", "infinity"]
