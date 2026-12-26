# Installation and operations

[Persian overview](../README.md) · [Architecture reference](../docs/architecture.md) · [Agent checklist](../AGENTS.md)

The lab runs one Gluetun container per slot on a single labeled shared bridge (`pia-ss-lab_shared`) with kernel `nftables` forwarding (`pia_gateway_kernel`) and unpublished Shadowsocks ports. Each slot has an independent WireGuard registration and local Shadowsocks password. Only the lab timer and ephemeral `ss-local` check processes run outside those containers. No country codes, port ranges, or subnets are hardcoded in the repository. All instructions assume root, Linux and the `lab/` working directory.

## Dual Human & AI-Agent Setup (`configure.py`)

Both humans and AI agents share the exact same validation engine in `lab/configure.py`:

- **Human (interactive TTY):** run `bash install.sh` (or `python3 configure.py`). It queries live PIA countries, prompts for routing strategy, countries, replicas, optional sparse `slots`, port starts, RFC1918 subnet/gateway, cipher, Xray Shadowsocks schema (`legacy` / `flat`), and opt-in features, checks port/subnet collisions, prints a review summary, and writes `lab/config.local.json` (`0600`).
- **AI Agent / Automation (non-interactive):** discover valid inputs and generate `config.local.json` without TTY prompts or hidden defaults:
  1. `python3 configure.py --countries --json` (live country codes & endpoint counts)
  2. `python3 configure.py --print-schema` (canonical placeholder spec)
  3. `python3 configure.py --spec /path/to/spec.json --check-only --json` (validate only)
  4. `bash install.sh --spec /path/to/spec.json` (or `PIA_CONFIG_SPEC=/path/to/spec.json bash install.sh`)
  5. Direct CLI flags are also supported: `python3 configure.py --strategy <direct|leastLoad|roundRobin> --country <CC>:<REPLICAS>:<BALANCER>:<TEST_START>:<SS_START>:<PROBE_START>[:SLOTS] --subnet <RFC1918_CIDR> --gateway <GATEWAY_IP> --json`.

If `config.local.json` is missing and `install.sh` is invoked without a TTY and without `--spec`, it exits cleanly instead of copying any hardcoded defaults.

## Direct and pooled routing modes

Set `direct: true` (default). `routing.strategy: "direct"` requires one slot per enabled country. The existing field `balancer_port` is the production port for compatibility; it and the Guardian test port both select the slot directly with no balancer or observatory emitted. For multi-slot countries, set `routing.strategy` to `"leastLoad"` or `"roundRobin"`. Existing local configurations keep their behavior.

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

## Optional pooled direct gateways and quality recovery

Keep `config.local.json` private and operator-controlled. The country codes,
replica count, sparse slot indices, addresses, ports and target throughput are
deployment inputs, never fixed by the recovery implementation. To pool multiple
slots without a permanent auxiliary Xray, keep managed kernel networking and
`direct: true`, and add these optional top-level settings to the existing config
(the numbers are examples, not capacity guarantees):

```json
{
  "routing": {
    "strategy": "roundRobin",
    "include_test_ports": false,
    "shadowsocks_format": "legacy"
  },
  "quality": {
    "enabled": true,
    "download_mbps": 150,
    "upload_mbps": 45,
    "interval": 7200,
    "retry_interval": 900,
    "failures": 3,
    "cooldown": 7200,
    "blacklist_seconds": 21600,
    "download_bytes": 20000000,
    "upload_bytes": 5000000,
    "timeout": 30,
    "min_available_mib": 2048,
    "latency_factor": 3,
    "latency_floor_ms": 200,
    "jitter_ms": 120,
    "countries": {},
    "slots": {}
  },
  "interface_names": false
}
```

All new options are opt-in. Shadowsocks format is selected independently:
legacy emits settings.servers (compatible with the existing deployment and
Xray 26.11.9); flat emits address, port, method and password directly under
settings (required by Xray 26.12.22). Use the actual target node version, and
validate the generated profile with a matching standalone executable. Existing
private Xray executables are preserved. Fresh installs default to the reviewed
matching release instead of an unbounded latest release; XRAY_RELEASE or
XRAY_SOURCE remains available as an explicit override. Existing profiles render as before when they are
absent. `routing.strategy` supports direct, roundRobin and leastLoad. The direct
flag still controls the lightweight authenticated health probes and private
HTTP proxy. RoundRobin exports one independent country pool, a 10-second
concurrent Observatory and a BLOCK fallback. Test ports stay loopback-only
in the offline test profile when include_test_ports is false. Panel imports
remain an operator action. Selection is per connection, not byte-perfect
balancing, and a live TCP connection is not migrated to another exit.

`roundRobin` exports emit `observatory.probeURL` (uppercase `URL`) for compatibility with strict panel JSON validators.

Quality recovery shares the existing serialized timer and lock. Hard failures
retain priority. Only one selected slot is evaluated for throughput per cycle;
only one slot is allowed to recover. Each direction is measured independently
using a bounded HTTPS download/upload over that slot's authenticated SS proxy.
WireGuard byte counters taken immediately before and after the probe include
the probe itself; do not add probe throughput again. A low probe with adequate
aggregate throughput is healthy. A counter reset or unmeasurable/shared direct
path is inconclusive, not an instruction to rotate. A low aggregate must be
confirmed against a direct measurement, and repeated on separate checks.
The direct comparison uses Cloudflare's speed endpoint and is not proof of
where congestion occurred; a short transfer does not prove sustained capacity.
The timer's health probes remain independent of bandwidth tests. A repeated
latency spike can prompt earlier testing and quality rotation when a verified
same-country peer is substantially better. Jitter observations use consecutive
probe timings, not raw UDP jitter or packet loss. No speed rotation is attempted
without a reachable same-country peer, good direct connectivity, sufficient free
memory and CPU headroom. Latency thresholds can be overridden by lowercase
country code in quality.countries (download_mbps, upload_mbps, latency_floor_ms,
jitter_ms); unspecified slots use the base policy.

A quality rotation excludes the current endpoint and recent failed candidates,
plus endpoints reserved by other slots in the same country. It requests a fresh
registration, verifies authenticated and HTTP routes and exit country, and
requires adequate capacity in the failed test directions before accepting a new
endpoint. If all attempts fail, the previous local configuration is restored
and its connectivity checked again. The old endpoint may still fail if remote
registration is no longer valid. The prior private env is retained in
runtime/quality-rollback/ for operator recovery after interruption; never print
or commit it. The blacklist is used for quality rotation, not as a reason to
prevent the normal availability-first restart/recovery of a dead slot.
Private state and the existing 72-hour journal record results and reasons.
`gateway.py report` reports per-slot and complete per-country RX and TX
separately. The aggregate historical Mbps field is retained for compatibility.
There are no new exporters, dashboards, public listeners, or host TCP settings.
Budget per due slot: 25 MB payload at the example transfer sizes, plus direct
control transfers and retries where needed. Actual schedules depend on health
cycles, resource guards and enrollment.

### Host interface names (experimental, explicitly opt in)

`python3 gateway.py interfaces` maps each enrolled slot to its real host veth.
For an owned shared bridge, `interface_names: true` opts into deterministic
`veth-<country>-<slot>` names. This is a real kernel interface rename, not a
Grafana alias. Existing names are left alone until explicitly requested, while
new or manager-recreated slots are named after validation. Run
`python3 gateway.py name-interfaces <tag>` for a **single** healthy canary, in a
maintenance window. The interface may briefly go down; existing connections
can be affected. Verify authenticated connectivity, country, isolation, Docker
stop/start/recreate and the existing monitoring query on the actual installed
Docker version before enabling the other slots. The project saves Docker's
original name privately, verifies link ownership by container and peer ifindex,
refuses collisions/unknown interfaces, restores the old name on failure and
before manager-controlled lifecycle operations. Use
`python3 gateway.py restore-interfaces <tag>` before independent Docker
operations or when opting out. External Docker operations and daemon restarts
are not controlled by the manager: restore the names first. If a stale
ownership record or unexplained link is found, stop naming rather than
overwriting any link. No physical NIC, bridge, eth0 or tun0 is renamed.
No Grafana or Prometheus configuration is edited; the current dashboard must
include the new device names for them to appear, and older random-name history
is not relabeled.

An existing custom forwarding implementation is still a migration blocker.
Back up local runtime/units, verify the prior table, bridge, port/IP bindings
and isolation, and review an atomic migration to the managed forwarding table
before applying any upstream update. Never silently replace an unmanaged table,
run both forwarding implementations, or let an old timer overwrite the new one.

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

Record the existing node, its health, panel connectivity and listeners. Check that the project name pia-ss-lab, systemd unit names and /opt/pia-ss-lab are free for a new installation. Kernel forwarding needs one unused RFC1918 private subnet. Check subnet overlap with private routes. Never replace existing resources. Docker creates normal bridge and firewall rules. A shared host has shared CPU and network limits.

## Install

Use a fresh directory. For a PR checkout, select the reviewed branch or commit explicitly and verify git rev-parse HEAD.

```bash
git clone https://github.com/h-zare-dev/pia-gateway-manager.git /opt/pia-ss-lab
cd /opt/pia-ss-lab/lab
python3 -m unittest -v
# Human interactive install (prompts for countries, ports, subnet & PIA credentials):
bash install.sh
# Or AI agent / automated non-interactive install (with .env pre-provisioned at mode 0600):
# bash install.sh --spec /secure/config.spec.json
bash stage.sh --first
python3 gateway.py status
```

The installer validates the desired settings via `configure.py` (when `config.local.json` is absent) and checks PIA's live list. It keeps an existing executable lab/xray. Otherwise bootstrap.py fetches the explicitly selected or schema-compatible pinned stable XTLS/Xray-core release for Linux amd64 or arm64, checks the GitHub asset SHA-256 digest and executable version, then installs it with mode 0700. This verifies consistency with GitHub metadata, not an independent publisher signature. Missing digests or incompatible architectures stop installation. To use a reviewed binary, set XRAY_SOURCE=/absolute/trusted/xray before the initial installation. To pin an official version set XRAY_RELEASE to its stable v-prefixed release tag. The existing binary takes precedence. No running Xray binary is replaced.

Enter credentials interactively without recording the terminal. Alternatively, provision lab/.env with mode 0600, literal PIA_USER and PIA_PASS lines, no shell quoting. Do not copy credentials or keys from other hosts. Treat Docker access as privileged. The installer enables pia-ss-lab.timer. It does not enroll any new slots. Stage checks the existing node identity and samples CPU and RAM around each slot. The first slot is the first configured slot in `runtime/applied.json`.

Check the first exit, kernel interface and host health before expanding. Substitute the correct service name for a custom layout.

```bash
cid=$(docker ps -q --filter label=com.docker.compose.project=pia-ss-lab --filter label=com.docker.compose.service=<slot-tag>)
pid=$(docker inspect -f '{{.State.Pid}}' "$cid")
nsenter -t "$pid" -n ip -d link show type wireguard
python3 gateway.py status <slot-tag>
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
  "country": "<ISO2_CODE>",
  "enabled": true,
  "replicas": 2,
  "balancer_port": "<PRODUCTION_TCP_PORT>",
  "test_port_start": "<TEST_PORT_START>",
  "shadowsocks_port_start": "<SS_PORT_START>",
  "probe_port_start": "<PROBE_PORT_START>"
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

runtime/ports.csv provides the mapping. runtime/test.json is a standalone **loopback-only SOCKS test**. It is not a public VLESS profile. Only run it when every test and balancer port is free. Example in two terminals:

```bash
./xray run -c runtime/test.json
```

```bash
curl -q -fsS --noproxy '' --max-time 12 --socks5-hostname 127.0.0.1:<test-port> https://1.1.1.1/cdn-cgi/trace
curl -q -fsS --noproxy '' --max-time 12 --socks5-hostname 127.0.0.1:<balancer-port> https://1.1.1.1/cdn-cgi/trace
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
- Additional management subcommands: `forward` (verify/restore managed bridge and `pia_gateway_kernel` nftables rules), `interfaces [tag...]` (list host veth names), `name-interfaces <tag...>` (apply opt-in `veth-<cc>-<nn>` naming), `restore-interfaces <tag...>` (restore original Docker veth names), and `remove` (tear down project containers and managed forwarding). See [docs/architecture.md](../docs/architecture.md#7-cli-reference-run-as-root-from-lab) for the full CLI and schema reference.
- python3 gateway.py refresh <slot-tag> forces one registration and can interrupt streams. Never refresh the entire fleet to fix one slot.
- python3 gateway.py report summarizes the rolling last 72 hours and lifetime recovery counts. Private hourly logs in runtime/metrics include CPU, memory, country observations, endpoint, latency, handshake age and estimated tunnel throughput. Availability is sample-based. Gaps are not uptime. No customer load means no capacity benchmark.
- Check systemctl status pia-ss-lab.timer and journalctl -u pia-ss-lab.service -n 40. Redact network details before sharing. Missing endpoints, invalid credentials and occupied ports require correcting the specific cause. Never disable TLS verification.
- Back up old runtime and local settings before updating. Stop only the lab timer and wait for its current job to finish. Review and update the checkout, rerun install.sh, review plan, then stage pending slots. If the installer stops on destructive changes, review and explicitly apply them before rerunning it.
- To revert a configuration restore the prior local settings, plan, apply and stage. To remove the lab run bash uninstall.sh. Only lab units and the named Compose project are targeted. Local secrets, metrics and Xray remain on disk. Inspect any retired, unused project bridges separately. Do not prune Docker globally.


## Kernel forwarding

For a fresh deployment run `python3 configure.py` interactively or pass `--spec <file>` / `--country` flags to generate `config.local.json`. Never overwrite an existing production config.

- network.mode: kernel (required).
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

## Experimental direct host kernel WireGuard (`network.mode: "host_wg"`)

`host_wg` removes Gluetun, Shadowsocks, and the Docker bridge/veth hop. Each
slot owns a host kernel interface `wg-pia-<cc>-<nn>`, a unique `fwmark`, and a
routing table with a `blackhole` fallback + `prohibit` rule protected by
`inet pia_host_wg` (`guard_output` kill-switch + IPv6 drop + masquerade + MSS
clamp). Xray routes traffic with `freedom` + `sockopt.mark` and resolves DNS
over HTTPS (`pia-dns`, `disableFallback: true`) through `balancer-pia-dns`.

Configure with `python3 configure.py --mode host_wg` (interactive or `--spec` /
`--country CC:REP:BAL:TEST:MARK:TABLE[:SLOTS]`). Docker and `ss-local` are not
required in `host_wg` mode; `wireguard-tools` (`wg`), `nftables`, `iproute2`,
`curl`, and `python3` are required. If a disposable test server does not run a
PasarGuard `node` container, enroll slots directly with
`python3 gateway.py start <tag>` instead of `bash stage.sh`.

### Test-server verification checklist

1. Confirm `sysctl net.ipv4.conf.all.rp_filter` is `0` or `2` (strict `1` drops
   asymmetric WireGuard replies).
2. Run `bash install.sh --spec <spec.json>` (or interactively), enroll slots,
   and check `python3 gateway.py status` and `python3 gateway.py interfaces`.
3. Verify exit IP/country and DNS egress (no host resolver leak): test
   `o-o.myaddr.l.google.com` TXT through the tunnel / Xray inbound (or a
   DoH check) and confirm the resolver belongs to the tunnel exit network.
4. Fail-closed test on a disposable slot: bring `wg-pia-<cc>-<nn>` down (`ip link
   set dev wg-pia-<cc>-<nn> down`) and confirm marked probes fail instead of
   falling back to the host NIC.
5. Rotation & rollback test: run `python3 gateway.py refresh <tag>` and confirm
   the endpoint updates in place without touching PasarGuard Xray, and verify
   `wg` private keys never appear in `ps`/`journalctl` or `lab/runtime/` modes
   wider than `0600`.
6. Reboot persistence: reboot the disposable host and verify
   `pia-ss-lab-forward.service` restores `inet pia_host_wg` and active
   `wg-pia-*` interfaces.

PasarGuard memory tuning is a separate operator concern: the observed trial used
Xray-only GOMEMLIMIT=2304MiB with GOGC unset on an 11.4 GiB host. It is a soft
Go memory target, not a Linux RSS cap, and is not suitable as a universal default.
This project does not modify PasarGuard, Ansible, kernel buffers or GC settings.
