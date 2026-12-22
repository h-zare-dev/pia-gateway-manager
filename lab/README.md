# Installation and operations · 0.3.0 candidate

[Persian overview](../README.md) · [Agent checklist](../AGENTS.md) · [Configuration](config.example.json)

The lab runs one Gluetun container per slot. Each has an independent WireGuard registration and local Shadowsocks password. New installations use a shared bridge and unpublished Shadowsocks ports. Only the lab timer and optional test process run outside those containers. All instructions assume root, Linux and the lab/ working directory.

## Three direct exits

Fresh installs select `config.direct.example.json`. Set `direct: true` only with
kernel networking and one slot per enabled country. The existing field
`balancer_port` is the production port for compatibility. It and the Guardian
test port both select the slot directly. No balancer or observatory is emitted.
For a fresh ten-slot deployment explicitly copy `config.kernel.example.json`
instead. Existing local configurations keep their behavior.

Install the `ss-local` executable (shadowsocks-libev) before staging. Check that
the package has not enabled any unrelated services. Each check starts one
temporary loopback-only client per checked slot using an anonymous config file.
Keep the probe ports free. The manager checks HTTPS through both the private
HTTP proxy and the authenticated SS route. Reported latency covers both
requests sequentially. Exit checks reject mismatched IPs or countries between
paths. Xray is still used for offline syntax validation during apply.
There is no second Xray during routine checks. An outage of a single slot
interrupts that country until recovery. The existing peer guard blocks in-place
recreation of a sole active slot during apply. Plan a separate maintenance
window for such changes.

Leave TCP tuning to the host operator. One deployment used 32 MiB maxima for
rmem_max, wmem_max, tcp_rmem and tcp_wmem and a host tcp_notsent_lowat of
131072 bytes. These runtime experiments are not installer defaults. Compare
client queues, retransmission deltas, available memory and goodput under
similar loads before adopting any of them. The installer does not set Go
memory limits or modify Ansible.

## Preflight

Requirements: Python 3.10+, Git, curl with CA certificates, Docker Engine with Compose v2, systemd, util-linux (nsenter), iproute2, wireguard-tools (wg), kernel WireGuard and /dev/net/tun. Use a disposable test host or an approved isolated path. The guarded stage script expects the existing PasarGuard container to be named node.

```bash
hostname
uname -r
python3 --version
docker compose version
docker ps --format 'table {{.Names}}\t{{.Image}}\t{{.Networks}}'
docker inspect -f '{{.Id}} {{.State.Pid}} {{.RestartCount}} {{.State.Status}} {{.StartedAt}}' node
docker network ls
ss -lntup
free -h
df -h /
vmstat 1 6
test -c /dev/net/tun
```

Record the existing node, its health, panel connectivity and listeners. Check that the project name pia-ss-lab, systemd unit names and /opt/pia-ss-lab are free for a new installation. Kernel mode needs one unused private subnet; legacy published mode needs a bridge per slot. Check subnet overlap with private routes. Never replace existing resources. Docker creates normal bridge and firewall rules. A shared host has shared CPU and network limits.

## Install

Use a fresh directory. For a PR checkout, select the reviewed branch or commit explicitly and verify git rev-parse HEAD. The root pilot is unrelated.

```bash
git clone https://github.com/h-zare-dev/pia-gateway-manager.git /opt/pia-ss-lab
cd /opt/pia-ss-lab/lab
python3 -m unittest -v
test -e config.local.json || install -m 600 config.direct.example.json config.local.json
python3 gateway.py countries
python3 gateway.py plan
bash install.sh
bash stage.sh --first
python3 gateway.py status
```

The installer validates the desired settings and checks PIA's live list. It keeps an existing executable lab/xray. Otherwise bootstrap.py fetches the latest stable XTLS/Xray-core release for Linux amd64 or arm64, checks the GitHub asset SHA-256 digest and executable version, then installs it with mode 0700. This verifies consistency with GitHub metadata, not an independent publisher signature. Missing digests or incompatible architectures stop installation. To use a reviewed binary, set XRAY_SOURCE=/absolute/trusted/xray before the initial installation. To pin an official version set XRAY_RELEASE to its stable v-prefixed release tag. The existing binary takes precedence. No running Xray binary is replaced.

Enter credentials interactively without recording the terminal. Alternatively, provision lab/.env with mode 0600, literal PIA_USER and PIA_PASS lines, no shell quoting. Do not copy the pilot credentials or keys. Treat Docker access as privileged. The installer enables pia-ss-lab.timer. It does not enroll any new slots. Stage checks the existing node identity and samples CPU and RAM around each slot. The first slot is DK if enabled, otherwise the first configured country.

Check the first exit, kernel interface and host health before expanding. Substitute the correct service name for a custom layout.

```bash
cid=$(docker ps -q --filter label=com.docker.compose.project=pia-ss-lab --filter label=com.docker.compose.service=pia-it-02)
pid=$(docker inspect -f '{{.State.Pid}}' "$cid")
nsenter -t "$pid" -n ip -d link show type wireguard
python3 gateway.py status pia-it-02
bash stage.sh
python3 gateway.py status
systemctl list-timers --all pia-ss-lab.timer
```

A country mismatch pauses stage after registration. Verify geolocation and the observed IP before resuming. Stage skips enrolled slots, including unhealthy ones. Use status to verify them. The 5-second gate is just a sample. Stop expansion if node health deteriorates.

## Changes

Edit config.local.json only. It is ignored by Git. Never run git clean -x. Keep an encrypted, access-controlled backup of this file, .env and runtime/ before changing versions or retiring slots.

| Key | Meaning |
|---|---|
| wireguard.mtu | 1280–1420, default 1280 |
| wireguard.keepalive | 1–65535 seconds, default 25 |
| shadowsocks.cipher | aes-128-gcm, aes-256-gcm or chacha20-ietf-poly1305 |
| healthcheck.interval | Minimum seconds between checks, 15–3600. The timer polls approximately every 15 seconds after completion. |
| healthcheck.failure_threshold | Consecutive failed samples, 1–100 |
| healthcheck.cooldown | Seconds before retry after an unsuccessful recovery, 0–86400 |
| country | Unique two-letter PIA country code. Use countries to discover available codes. |
| enabled | Boolean. Keep at least one country enabled. |
| replicas | 1–99, bounded by distinct eligible endpoints and host resources |
| balancer_port | One port for the country |
| test_port_start | First direct test port |
| shadowsocks_port_start | First private SS port |
| probe_port_start | First private transient checker port |

Each start port reserves replicas consecutive TCP ports. All enabled ranges must be disjoint, within 1–65535. Private SS and probe conflicts block deployment. Public port conflicts warn because the installer never binds the profile. Resolve those before running test.json or activating a profile.

Example country object to insert into the countries array after verifying availability and capacity:

```json
{
  "country": "JP",
  "enabled": true,
  "replicas": 2,
  "balancer_port": 2006,
  "test_port_start": 26001,
  "shadowsocks_port_start": 19051,
  "probe_port_start": 39051
}
```

```bash
python3 gateway.py plan
python3 gateway.py apply
bash stage.sh
python3 gateway.py status
```

- plan is read-only for Docker. It compares with the last applied manifest and queries eligible PIA endpoints. More endpoints do not guarantee distinct exit IPs.
- apply validates candidate files before activation. It preserves passwords and registrations. A changed balancer or test port only changes generated profiles. New replicas remain pending until stage. Rebuild the panel profile after applying.
- Reducing replicas retires the highest numbered slots unless explicit slot indices are provided. Disabling a country retires that country's enrolled slots. Removed slot secrets remain on disk. A changed SS port or global cipher, MTU or keepalive requires recreation. Review the printed lists and run **python3 gateway.py apply --confirm-changes** only if these interruptions are authorized. Coordinate any SS port or cipher changes with the panel separately. Changing all slots may interrupt every country.
- The manager serializes writes. It attempts rollback on failed recreation. This is not a transaction across Docker and PIA. Check status and inspect the manifest after an interrupted apply. A direct swap of occupied SS ports is rejected. Use a free intermediate range.
- The timer uses runtime/applied.json, not unfinished edits. The default 60s interval is a minimum, not a deadline. Timeouts and recovery extend the cycle.

## Profiles and Guardian

runtime/ports.csv provides the mapping. Only older profiles use runtime/probe.json. runtime/test.json is a standalone **loopback-only SOCKS test**. It is not a public VLESS profile. Only run it when every test and balancer port is free. Example in two terminals:

```bash
./xray run -c runtime/test.json
```

```bash
curl -q -fsS --noproxy '' --max-time 12 --socks5-hostname 127.0.0.1:21002 https://1.1.1.1/cdn-cgi/trace
curl -q -fsS --noproxy '' --max-time 12 --socks5-hostname 127.0.0.1:2001 https://1.1.1.1/cdn-cgi/trace
```

For pooled profiles allow time for observation before checking the balancer. Stop only the foreground test with Ctrl+C. Repeat for each slot and country. LeastLoad uses observed quality, not byte counts. BLOCK is the default and explicit fallback. Verify no direct egress in an isolated all-down test. Existing TCP sessions can break on failure.

runtime/panel.json is a sensitive fragment. To generate a **dedicated** profile from a trusted encrypted VLESS inbound, run:

```bash
python3 panel_profile.py /secure/template.json
./xray run -test -c runtime/pasarguard.json
```

The template must contain exactly one VLESS_TCP_NOTLS_WIRE VLESS inbound protected by VLESS Encryption, TLS or REALITY. Clients are cleared for panel injection. Other inbounds, old routing and DNS are omitted. An existing profile must never be overwritten automatically. The node must reach the host loopback. Review the generated profile and client settings before authorizing a separate import. Guardian requires authenticated links. UDP is blocked, use TCP DNS or DoH as appropriate.

## Recovery, reporting and rollback

- python3 gateway.py check is interval-gated. The manager tests HTTPS 204 over each real SS path, checks direct Internet before recovery, and attempts one due slot per cycle. It restarts that slot first, then tries registration and unused candidates. A single failed health check does not imply key expiry.
- python3 gateway.py refresh pia-it-02 forces one registration and can interrupt streams. Never refresh the entire fleet to fix one slot.
- python3 gateway.py report summarizes the rolling last 72 hours and lifetime recovery counts. Private hourly logs in runtime/metrics include CPU, memory, country observations, endpoint, latency, handshake age and estimated tunnel throughput. Availability is sample-based. Gaps are not uptime. No customer load means no capacity benchmark.
- Check systemctl status pia-ss-lab.timer and journalctl -u pia-ss-lab.service -n 40. Redact network details before sharing. Missing endpoints, invalid credentials and occupied ports require correcting the specific cause. Never disable TLS verification.
- Upgrade from 0.2.0: back up the old layout and runtime first. Translate any customized layout.json or LAB_MTU settings into config.local.json before installation. Stop only the lab timer and wait for its current job to finish. Review and update the checkout, rerun install.sh, review plan, then stage pending slots. If the installer stops on destructive changes, review and explicitly apply them before rerunning it. No changes to the root pilot are required.
- To revert a configuration restore the prior local settings, plan, apply and stage. To remove the lab run bash uninstall.sh. Only lab units and the named Compose project are targeted. Local secrets, metrics and Xray remain on disk. Inspect any retired, unused project bridges separately. Do not prune Docker globally.


## Kernel forwarding

For a fresh deployment use [config.direct.example.json](config.direct.example.json).
The installer selects it only when no local configuration exists. Existing
configurations without a network field retain the original published mode.
Never overwrite a production config with either example.

- network.mode: kernel (or omit the network field for legacy published mode).
- network.subnet and gateway: an unused RFC1918 IPv4 subnet and usable gateway.
  Check all local and Docker routes before installing.
- network.addresses: explicit unique private IP for every enabled slot, excluding
  the gateway and network/broadcast addresses. Keep active slot addresses stable.
- countries[].slots: optional explicit unique indices (1–99), matching replicas.
  Port starts are index 1; this permits retaining nonconsecutive slots without
  renaming them or rotating credentials.

Kernel mode creates a labeled external bridge with ICC disabled and no Docker
host port publications. A dedicated nftables table maps only local
127.0.0.1 SS destinations to the assigned container IPs and applies scoped SNAT.
The bridge-local route_localnet flag is enabled; the rules block spoofed loopback
ingress on that bridge and new forwarded access to the private subnet.
No Docker daemon or PasarGuard restart, host-wide sysctl, or global firewall
flush is required. nftables and iproute2 are prerequisites.

The persistent pia-ss-lab-forward.service restores rules on boot; the controller
checks the managed bridge and forwarding state before probing/recovery. The
bridge name is discovered from Docker, not hardcoded. Do not bind the reserved SS
ports with unrelated applications even though there are no listening proxies.
Use authenticated traffic probes rather than ss listeners to verify reachability.

Existing deployments with custom production forwarding (including a
pia_lab_forward table or an unmanaged shared bridge) require a separately
reviewed migration. This release intentionally refuses to overwrite their
network or rules and does not automate switching an active published deployment.
Do not install over a locally modified production checkout. Back up the live
implementation privately, compare it with this candidate, and use an isolated
test host before any upgrade. No live production migration or reboot was
performed to validate this repository implementation.

For fresh kernel deployments, use plan/apply and stage normally. Retain active
slot IPs, SS ports and subnet when changing desired settings. Changes requiring
recreation check a healthy peer first; existing sessions on the recreated tunnel
can still reset. Remove only project-owned resources using uninstall.sh.

PasarGuard memory tuning is a separate operator concern: the observed trial used
Xray-only GOMEMLIMIT=2304MiB with GOGC unset on an 11.4 GiB host. It is a soft
Go memory target, not a Linux RSS cap, and is not suitable as a universal default.
This project does not modify PasarGuard, Ansible, kernel buffers or GC settings.
