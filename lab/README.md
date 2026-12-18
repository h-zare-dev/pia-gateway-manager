# PIA SS lab 0.2.0

Independent of the original pilot. Python imports only the original PIA helpers.
Never run the root pilot installer for this lab. Do not copy production keys.
One Gluetun instance per slot, private bridge per slot, kernel WireGuard,
25s keepalive, MTU 1280, AES-128-GCM Shadowsocks TCP only. No HTTP proxy,
additional proxy containers or public proxy listeners. Local processes on
the host are trusted. Use a dedicated test PIA account if isolation is needed.

|Country|Balance|Guardian direct|SS loopback|Probe loopback|
|---|---|---|---|---|
|IT|2001|21001-21003|19011-19013|39011-39013|
|BE|2002|22001-22003|19041-19043|39041-39043|
|DK|2003|23001-23003|19001-19003|39001-39003|
|AT|2004|24001-24003|19031-19033|39031-39033|
|CH|2005|25001-25003|19021-19023|39021-39023|

These are new mappings. Austria replaces Germany in group four. Guardian
needs authenticated client links for the final VLESS profile. The direct
ports bypass balancing. Availability probes check HTTPS, not Gemini eligibility.

## Installation contract

Linux root, Python 3.10+, systemd, curl, Docker Engine with Compose v2,
wireguard-tools, nsenter, /dev/net/tun and a trusted standalone executable
at lab/xray matching the deployed Xray version. Use a fresh checkout at
/opt/pia-ss-lab on a test host only. Audit CPU, memory, node health, port
occupancy and Docker address pools before installation. Fifteen new bridges
need fifteen free subnets. Check for an existing project named pia-ss-lab,
unit names and directory conflicts. Do not reuse another installation.
The guard assumes a running container named node. No script reloads it.

From lab/, run bash install.sh. Enter PIA credentials interactively or supply
a mode 600 lab/.env with literal PIA_USER and PIA_PASS lines. Do not use
shell quotes. The timer only manages enrolled slots. Run bash stage.sh --first
to enroll dk-01, then python3 gateway.py status and verify the exit. Only
after verification run bash stage.sh to expand one at a time. Stop if peers
are missing, country checks disagree or performance degrades. The guard checks
node identity, PID, running state and restarts, CPU and RAM around each slot.
It cannot guarantee application health. Verify panel connectivity separately.

For one slot use python3 gateway.py start pia-it-01. The command is idempotent
for healthy slots. For targeted forced registration only, run python3 gateway.py
refresh pia-it-01 (interrupts the selected slot). The controller prefers the
existing endpoint and key then tries unused alternatives. No independent
candidate means a failed start. Different endpoints can share egress IPs.
Keep layout.json stable after enrollment. Each entry is [group, count, SS base].
Change replica counts before commissioning. Changing MTU via LAB_MTU affects
generated Compose only and requires deliberately recreating a lab slot.
Keep a consistent environment for both timer and CLI.

## Health, observation and rollback

The timer invokes check about 60s after the previous run. A temporary Xray
process tests SOCKS inbound → actual SS outbound → HTTPS 204. After three
consecutive failed checks with working host Internet, one due slot is restarted
and tested before attempting registration. Failed attempts have a 15 minute
cooldown. API tokens are transient. Gluetun can also self-heal. Recovery
can break existing streams. Country checks are diagnostic every 15 minutes.
They do not automatically eject a tunnel. Look for wrong or duplicate exits.

Use python3 gateway.py report for a rolling 72h sample summary. Raw hourly
runtime/metrics files include exit addresses, WG throughput estimates,
handshake age, restart count, last recovery duration, CPU, RAM and latency.
Availability is successful observations / observations, not wall-clock uptime.
No enrollment means no samples. Missing samples and resets are not zero load.
After 72h of **real traffic**, inspect CPU p95, headroom and failure history.
Do not infer peak capacity from idle containers.

bash uninstall.sh disables the lab timer and removes only the named lab
Compose project. It retains runtime secrets and credentials for recovery.
Never run global prune. If an initial deployment failed, inspect lab resources
before retrying. Back up lab/.env and lab/runtime securely before upgrades.

## Outputs and validation

python3 gateway.py render is offline. runtime/ports.csv contains no passwords.
All JSON and env files in runtime/ are private. validate checks Compose and
both standalone configs. probe.json uses independent ports. test.json binds
all twenty loopback SOCKS ports only when manually started on a free host.
Never start it if the node owns any such port. panel.json is a merge fragment.
python3 panel_profile.py /secure/template.json generates a dedicated
runtime/pasarguard.json using only the encrypted VLESS_TCP_NOTLS_WIRE
inbound from the template, empty clients for panel injection and exactly the
listed ports. It deliberately omits unrelated inbounds, DNS, old routes and
keys for old outbounds. Validate with ./xray run -test -c runtime/pasarguard.json
before separate panel review. Do not replace an existing node profile.

LeastLoad uses observation quality and can prefer two healthy candidates.
Default and fallback are BLOCK. UDP is blocked in this TCP trial. Use TCP
DNS/DoH for clients. Before any rollout, check each exit, stop a lab-only
slot and verify new connections after observation, verify recovery, and
test total country failure on an isolated test instance for direct leaks.
No active failover test is performed automatically.

Run python3 -m unittest -v in lab/. CI uses dummy secrets and never contacts PIA.
