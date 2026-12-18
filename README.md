# PIA Gateway Pilot 0.1
Isolated experimental server only. Three Gluetun containers (DE, US, AL). TCP HTTP CONNECT proxy on loopback; no UDP relay. No changes to PasarGuard production. Gemini browser checks remain external (Guardian); this pilot only auto-recovers network failures. Do not use shared production credentials if session isolation is uncertain; a separate PIA test account is safest.

Install Docker Engine and Compose v2 from https://docs.docker.com/engine/install/ubuntu/ and dependencies: `sudo apt install -y python3 curl wireguard-tools ca-certificates git`.
Clone this repository under `/opt/pia-gateway-pilot` as root: `git clone https://github.com/h-zare-dev/pia-gateway-manager.git /opt/pia-gateway-pilot`. Enter that directory. `cp .env.example .env; chmod 600 .env; nano .env`. Values are literal, no shell quotes. Do not upload `.env`, `cfg/`, `.state/`.
`sudo python3 manager.py start` initializes missing/unhealthy slots; `sudo python3 manager.py status` checks each. `sudo python3 manager.py refresh de` explicitly recreates one slot, interrupts its active connections. `sudo python3 manager.py check` checks and after three failed rounds attempts recovery, with 15 minute cooldown on failed recovery. Direct internet outage pauses changes. The selected endpoint may be virtual if no physical option is available. The manager uses the same server-list IP for API and WireGuard, following PIA's official manual flow.

Only after all three slots work: `sudo install -m 644 pia-gateway.service pia-gateway.timer /etc/systemd/system/; sudo systemctl daemon-reload; sudo systemctl enable --now pia-gateway.timer`. Check logs: `sudo journalctl -u pia-gateway.service -n 100 --no-pager`.

Stop timer: `sudo systemctl disable --now pia-gateway.timer`; stop project: `sudo docker compose --env-file /dev/null down`. These commands apply only to this Compose project. Keep test ports loopback-only. Do not point production Xray at the pilot. Xray in host networking can use localhost:18881–18883; a bridge-network container needs a different private network arrangement. No real PIA registration or Docker runtime test was done in packaging environment. Test kill switch and country/egress IP independently before use. Source architecture based on the previously provided pia-wire scripts; do not publish third-party code without permission.


## 0.2.0 isolated Shadowsocks lab

See [lab/README.md](lab/README.md). The root pilot remains independent.
