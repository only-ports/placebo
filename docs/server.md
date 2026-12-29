# Running a server

## As a service

Create a user and the config. The user owns the directory, because the program replaces the file when the access list changes:

```bash
useradd --system --home-dir /etc/placebo --create-home --shell /usr/sbin/nologin placebo
```

```bash
sudo -u placebo placebo init --address SERVER --config /etc/placebo/server.json
```

Save this as `/etc/systemd/system/placebo.service`:

```ini
[Unit]
Description=Placebo
After=network-online.target
Wants=network-online.target

[Service]
User=placebo
ExecStart=/usr/local/bin/placebo server --config /etc/placebo/server.json
Restart=always
RestartSec=2
LimitNOFILE=65536
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/etc/placebo
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

```bash
systemctl enable --now placebo
```

```bash
journalctl -u placebo -f
```

## Access

Give every person or device its own access. Changes work at once, without a restart:

```bash
sudo -u placebo placebo access add phone --config /etc/placebo/server.json
```

```bash
sudo -u placebo placebo access add guest --until 2027-12-31 --config /etc/placebo/server.json
```

```bash
sudo -u placebo placebo access remove guest --config /etc/placebo/server.json
```

`access list` shows all of them and `access link NAME` prints a link again. After `remove` the open connections of that access
break within a second.

## With a domain

Without a domain the server has a self-signed certificate, and the link holds its fingerprint. That is safe for the clients,
but an observer who opens the site sees a warning of the browser. A domain of your own looks better:

```bash
sudo -u placebo placebo init --domain example.com --config /etc/placebo/server.json
```

The domain has to lead to the server already, and port 443 has to be open: the certificate comes from Let's Encrypt and is
renewed by itself. It is kept next to the config.

## HTTP/3

The server listens on the same port numbers for UDP too. Clients use that for everything but big transfers: where packets are
lost, pages open sooner and calls do not break up. Open the ports for UDP in the firewall as well. Clients that can not get
through go on by TCP after a third of a second.

To do without it, use `init --http3=false`, or remove `"http3": true` from the config and give out the links again.

## The site

By default strangers see an almost empty page. Put the files of a real site into a directory and name it in the config:

```json
"site": "/etc/placebo/site"
```

Restart the server after changing anything in the config besides the access list.

## Speed on long routes

On a long route that loses packets the BBR congestion control of Linux makes a big difference. The system lets a program
without root rights use it only when it is the default, so turn it on for the whole server:

```bash
echo net.ipv4.tcp_congestion_control=bbr > /etc/sysctl.d/90-bbr.conf && sysctl --system
```

Then restart Placebo. It says at the start if BBR is off. Without it big transfers stay in HTTP/3, which has a BBR of its own,
and cost the processor several times more.
