FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      nginx openssh-server rsyslog nftables python3 iproute2 && rm -rf /var/lib/apt/lists/*
# One weak account, so a password guess can succeed.
RUN useradd -m deploy && echo 'deploy:sunshine' | chpasswd && mkdir -p /run/sshd \
 && printf 'PasswordAuthentication yes\nMaxStartups 100\n' > /etc/ssh/sshd_config.d/00-lab.conf \
 && printf 'server { listen 80 default_server; location / { proxy_pass http://127.0.0.1:9000; proxy_set_header Host $host; } }\n' > /etc/nginx/sites-enabled/default \
 && sed -i '/imklog/d' /etc/rsyslog.conf
COPY lab/shop.py lab/victim.sh /lab/
COPY agent/threatmapx_agent.py /lab/
CMD ["bash", "/lab/victim.sh"]
