#!/bin/bash
# Starts the shop, nginx, sshd and the agent. The token arrives through the shared folder.
touch /var/log/auth.log && chown syslog:adm /var/log/auth.log
rsyslogd
/usr/sbin/sshd
python3 /lab/shop.py &
nginx
until [ -s /shared/token ]; do sleep 0.5; done
exec python3 /lab/threatmapx_agent.py run --server http://monitor:8000 --allow-http --token "$(cat /shared/token)" \
  --web /var/log/nginx/access.log --ssh /var/log/auth.log --history ${AGENT_OPTIONS}
