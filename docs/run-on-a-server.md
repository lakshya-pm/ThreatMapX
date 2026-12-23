# Run it on a real server

This puts a website of yours on a public server, with ThreatMapX watching it and blocking attackers. It takes about 30 minutes, most of it waiting.

You need a server you own or rent with Ubuntu 22.04 or newer. The smallest size is enough: 1 CPU and 1 GB of memory.

## 1. Get a server

Prices and offers checked on 23 December 2026.

| Option | Cost | Good to know |
|---|---|---|
| [Azure for Students](https://azure.microsoft.com/en-us/free/students) | $100 credit a year, no card needed | For full-time students aged 18 or over, checked by college email or the GitHub Student Developer Pack. New customers get 750 free hours a month of a small server for 12 months. The public address costs [about $4 a month](https://blog.sayori.org/en/posts/azure-students-100-credit-guide/), which the credit covers. |
| [Oracle Cloud Always Free](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm) | Free, but a card is needed to sign up | Oracle may take back a server that does very little for 7 days, and a small website does very little. Its Ubuntu image also has its own firewall rules, so you must open the ports there as well. |
| [Hetzner Cloud](https://costgoat.com/pricing/hetzner) | About €6 a month | No student offer needed. The cheapest sizes are in Germany and Finland. |

On Azure, choose:

- **Image:** Ubuntu Server 24.04 LTS
- **Size:** B2ats v2 (or B1s)
- **Login:** SSH public key
- **Disk:** Premium SSD, 64 GiB (the free allowance covers this size, and the default can be larger)
- **Region:** the nearest one your subscription allows, such as Central India

Then open the ports 80, 443, 8443 and 2222 under *Networking*, *Add inbound port rule*.

## 2. Get a name for it

A name gives you HTTPS. Students get a free one for a year in the [GitHub Student Developer Pack](https://education.github.com/pack), from Name.com or Namecheap. In the settings of the name, add an *A record* that points to the server's public address.

You can also start without a name and add it later. The dashboard then opens only through SSH.

## 3. Install

Log in to the server with your SSH key and run one command, with your own name in place of `example.com`:

```bash
curl -fsSL https://raw.githubusercontent.com/lakshya-pm/ThreatMapX/main/deploy/install.sh | sudo bash -s -- --domain example.com
```

It prints the dashboard's address and password at the end. This is what it does:

- Installs ThreatMapX, a web server ([Caddy](https://caddyserver.com), which fetches the HTTPS certificate) and the agent.
- Turns off SSH passwords, but only if you are logged in with a key at that moment.
- Turns on automatic blocking and automatic security updates. A kernel update may restart the server at 04:00.
- Adds 2 GB of swap if the server has little memory.

## 4. Put your website on it

Copy your files to `/srv/site`. For an app instead of files, change two lines in `/etc/threatmapx/web/Caddyfile` (the comments there show how) and run `sudo threatmapx reload-web`.

## You can't lock yourself out

- SSH also answers on port 2222, and no block applies to that port. It needs your key, like the normal one.
- The address you installed from is never blocked, and neither is one that has logged in over SSH in the last 30 days, unless you block it by hand.
- Automatic blocks end after a day.

If you can't get in: `ssh -p 2222 you@example.com`, then `sudo threatmapx unblock-all`. If SSH was never set to keys only, port 2222 is not set up. Use your provider's console instead (on Azure: *Run command*).

## 5. Collect honest figures

The *Totals* tab counts days running, attacks detected, addresses blocked and false alarms, from the day you connect the server. `sudo threatmapx totals` prints the same.

- **Left out:** uploaded files, test servers, older log lines, and addresses on your never-block list. So your own tests from home don't count.
- **A block counts** only after the server's firewall has confirmed it.
- **False alarms** are only known if you look. Once a week, open the newest alerts and mark each one as handled or as a false alarm.

Most traffic to a new server is automated scanning. That is a real use of ThreatMapX, but call it that: "attacks from the internet on my own server", not "attacks on customers".

## Look after it

```bash
sudo threatmapx help        # all commands
sudo threatmapx update      # newest version, keeps your data
sudo threatmapx uninstall   # removes it, keeps your data and website
```

Only connect servers that you own or are allowed to watch.
