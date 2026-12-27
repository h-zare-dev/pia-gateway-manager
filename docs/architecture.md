# PIA Gateway Manager Architecture Reference

Technical reference for the repository layout, zero-hardcode configuration model, dual human/agent setup flow, runtime mechanics, and PasarGuard/Xray integration of `pia-gateway-manager`.

For step-by-step installation and operational procedures, see [lab/README.md](../lab/README.md). For Persian quickstart, see [README.md](../README.md). For agent boundaries and deployment invariants, see [AGENTS.md](../AGENTS.md).

---

## 1. Repository Layout

```text
.
├── AGENTS.md                        # Agent guardrails, trust boundaries, deployment checklist
├── README.md                        # Persian overview, dual human/agent quickstart
├── .env.example                     # Sample PIA_USER / PIA_PASS template
├── docs/
│   └── architecture.md              # This technical reference
├── .github/workflows/
│   ├── lab.yml                      # Unit tests, shell syntax, configure.py & Xray validation
│   └── kernel-forward.yml           # Direct, kernel nftables, pooled roundRobin, flat SS & veth CI
└── lab/                             # Self-contained gateway manager (project: pia-ss-lab)
    ├── README.md                    # Full English install, upgrade, rollback & ops guide
    ├── configure.py                 # Dual human-interactive wizard & agent --spec / --json CLI
    ├── pia.py                       # Shared PIA API, WireGuard config, curl, atomic write & probe helpers
    ├── layout.py                    # Schema validation, slot expansion, Compose & Xray generators
    ├── host_wg.py                   # Experimental direct host kernel WireGuard (inet pia_host_wg)
    ├── kernel_forward.py            # Managed shared bridge + nftables (pia_gateway_kernel) DNAT/SNAT
    ├── direct_check.py              # Ephemeral ss-local (fd config) + :8888 HTTP dual-path prober
    ├── gateway.py                   # Main controller CLI, serialized lock, recovery & staging logic
    ├── quality.py                   # Opt-in traffic-aware throughput/latency/jitter recovery policy
    ├── interface_names.py           # Experimental opt-in host veth renaming (veth-<cc>-<nn>)
    ├── panel_profile.py             # Offline PasarGuard profile builder (VLESS_TCP_NOTLS_WIRE)
    ├── metrics.py                   # 72h rolling private hourly JSONL telemetry & report summary
    ├── preflight.py                 # Read-only port ownership/conflict checks and service diffing
    ├── bootstrap.py                 # Downloads pinned Xray-core release with SHA-256 verification
    ├── install.sh                   # Validates host, runs configure.py (TTY or --spec), enables units
    ├── stage.sh                     # Resource-guarded enrollment (checks PasarGuard `node` health)
    ├── uninstall.sh                 # Removes lab units, containers & managed nftables/bridge
    ├── pia-ss-lab-forward.service   # Boot-time restoration of pia_gateway_kernel nftables rules
    ├── pia-ss-lab.service           # Oneshot health check & recovery service (gateway.py check)
    ├── pia-ss-lab.timer             # Polls every ~15s; actual checks gated by healthcheck.interval
    ├── fixtures.py                  # Synthetic test fixtures (no personal countries/ports/subnets)
    ├── test_configure.py            # Interactive wizard, --spec, CLI flags & schema tests
    ├── test_config.py               # Config validation, port conflict, reconcile & rollback tests
    ├── test_direct.py               # Direct exit, kernel-only guard & dual-probe regression tests
    ├── test_host_wg.py              # Direct host_wg backend, kill-switch, DoH DNS & stdin key tests
    ├── test_kernel_forward.py       # Kernel forwarding rules, sparse slots & foreign-table tests
    ├── test_lab.py                  # Controller, recovery, state, metrics & panel export tests
    └── test_quality.py              # Pooled direct, roundRobin, flat SS & quality policy tests
```

`lab/` uses the Python 3.10+ standard library only (no `pip` dependencies). No personal countries, ports, or subnets exist anywhere in the repository; all deployment values are supplied at install time into git-ignored `lab/config.local.json`.

---

## 2. Dual Human & AI-Agent Design

A single validation engine (`lab/configure.py`) serves both interactive human operators and automated AI agents without hidden defaults:

| Capability | Human Operator | AI Agent / Automation |
| :--- | :--- | :--- |
| Discover available countries | Shown automatically inside the wizard | `python3 configure.py --countries --json` |
| Inspect config schema | Guided step-by-step prompts | `python3 configure.py --print-schema [--mode host_wg]` |
| Provide countries, ports & subnet/marks | Answered interactively on stdin | `--spec <file\|->` or `--country` (`--mode kernel` uses `SS:PROBE --subnet --gateway`; `--mode host_wg` uses `MARK:TABLE`) |
| Dry-run validation | Summary & `[Y/n]` confirmation before write | `--check-only --json` (non-zero exit on error) |
| Install entry point | `bash install.sh` (launches wizard on TTY) | `bash install.sh --spec <file>` or `PIA_CONFIG_SPEC=<file> bash install.sh` |
| Non-TTY safety | Prompts for `PIA_USER`/`PIA_PASS` on TTY | Fails explicitly if `config.local.json` or `.env` is missing without TTY |

---

## 3. Traffic Flow & Routing Modes

All deployments use a single managed private Docker bridge (`pia-ss-lab_shared`, `enable_icc=false`), kernel `nftables` forwarding (`pia_gateway_kernel`), unpublished container ports, and dual-path health checks (private HTTP `:8888` + temporary `ss-local` over anonymous fd) with no auxiliary Xray process.

```text
VLESS Client
   │
   ▼
PasarGuard / Xray (host network, inbound: VLESS_TCP_NOTLS_WIRE)
   │  ├── UDP on managed ports ──► BLOCK
   │  ├── Country port (balancer_port) ──► direct outbound OR roundRobin / leastLoad balancer
   │  └── Optional per-slot port (test_port) ──► direct outbound (Guardian / isolated checks)
   ▼
127.0.0.1:<ss_port>  (Shadowsocks, cipher from config.local.json)
   │
   ▼
nftables table `pia_gateway_kernel` (output DNAT + postrouting SNAT)
over labeled external bridge `pia-ss-lab_shared` (enable_icc=false, no published ports)
   │
   ▼
Gluetun container (qmcgaw/gluetun:v3.41.3, :8388 SS, :8888 HTTP proxy)
   │
   ▼
Kernel WireGuard (tun0, MTU 1280–1420, keepalive 25s, kill-switch FIREWALL=on) ──► PIA Exit
```

### Routing Strategies (`routing.strategy`)

| Strategy | Slots per Country | Xray Balancer / Observatory |
| :--- | :--- | :--- |
| **`direct`** *(default)* | Exactly `1` | None; `balancer_port` routes straight to the slot outbound |
| **`leastLoad`** | `1..99` (supports sparse `slots[]`) | `leastLoad` (`expected: min(2, len)`, `maxRTT: 2s`, `tolerance: 0.3`), `burstObservatory` (`1m`, `sampling: 4`), `fallbackTag: BLOCK` |
| **`roundRobin`** | `1..99` (supports sparse `slots[]`) | `roundRobin`, concurrent `observatory` (`10s`), `fallbackTag: BLOCK` |

`kernel_forward.py` intentionally refuses to coexist with an unmanaged shared bridge or an existing custom `pia_lab_forward` table to avoid overwriting custom production forwarding rules.

### Experimental Direct Host Kernel WireGuard (`network.mode: "host_wg"`)

To eliminate Gluetun containers, Shadowsocks encryption, and the loopback/veth hop, `network.mode: "host_wg"` binds each slot directly to a host kernel WireGuard interface (`wg-pia-<cc>-<nn>`) driven by `SO_MARK`:

```text
VLESS Client
   │
   ▼
PasarGuard / Xray (host network, CAP_NET_ADMIN, inbound: VLESS_TCP_NOTLS_WIRE)
   │  ├── Private / SSRF IPs (geoip:private + 169.254.169.254/32) ──► BLOCK
   │  ├── DNS (DoH `pia-dns`, disableFallback: true) ──► `balancer-pia-dns` (roundRobin, fallbackTag: BLOCK)
   │  ├── UDP (forwarded by default when `network.udp: true`, or BLOCK when `false`)
   │  └── Country/test port ──► `freedom` outbound (`domainStrategy: UseIPv4`, `sockopt.mark: <mark>`)
   ▼
Policy routing (table `<table_id>`: default dev `wg-pia-<cc>-<nn>` + blackhole metric 32767)
  ip rule: 10000 fwmark→table | 10010 oif→table | 11000 fwmark→prohibit
  nftables `inet pia_host_wg` (guard_output kill-switch + IPv6 drop + masquerade + MSS clamp)
   ▼
Kernel WireGuard (`wg-pia-<cc>-<nn>`, MTU 1280–1420, key passed via stdin) ──► PIA Exit
```

- **Zero key/DNS/IPv6 leak:** private keys are fed via `wg set ... private-key /dev/stdin` (never in argv), `allowed-ips` is `0.0.0.0/0,::/0`, IPv6 egress on `wg-pia-*` is dropped, marked traffic leaving any other interface is dropped, and `pia-dns` routes DoH (`https://1.1.1.1/dns-query` by default; IP-literal recommended to avoid bootstrap loops) only through `balancer-pia-dns`.
- **Fast rotation without Xray reload:** `gateway.py refresh <tag>` and `quality.py` update `wg-pia-<cc>-<nn>` in place via `wg set` + `ip addr flush/add` while keeping `mark` and `table` constant, so PasarGuard Xray does not reload when `peer_ip` or endpoints change.
- **No coexistence with custom/Docker modes:** live switching between `kernel` and `host_wg` (or coexisting with `pia_lab_forward`) is refused. Host `net.ipv4.conf.all.rp_filter` must be `0` or `2` (loose) so asymmetric WireGuard replies are not dropped.
- **Boot persistence:** `pia-ss-lab-forward.service` uses `Wants=docker.service` (not `Requires=`) and restores both `inet pia_host_wg` and active `wg-pia-*` interfaces via `gateway.py forward`.

---

## 4. Configuration Schema (`lab/config.local.json`)

Only `lab/config.local.json` is operator-managed and created via `configure.py` (mode `0600`). Duplicate JSON keys are rejected by `layout.load_config()`.

### Required Top-Level Sections

| Field | Constraints / Values | Notes |
| :--- | :--- | :--- |
| `wireguard.mtu` | Integer `1280..1420` (default `1280`) | Global; changing recreates all active containers |
| `wireguard.keepalive` | Integer `1..65535` (default `25`) | `WIREGUARD_PERSISTENT_KEEPALIVE_INTERVAL` in seconds |
| `shadowsocks.cipher` | `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305` | Global; must stay aligned with PasarGuard outbounds |
| `healthcheck.interval` | Integer `15..3600` (default `60`) | Minimum seconds between check cycles |
| `healthcheck.failure_threshold` | Integer `1..100` (default `3`) | Consecutive failures before recovery |
| `healthcheck.cooldown` | Integer `0..86400` (default `900`) | Seconds before retrying recovery after failure |
| `network` | `{mode: "kernel", subnet, gateway, addresses, udp?}` or `{mode: "host_wg", udp?, dns_servers?}` | Required. `kernel` requires strict RFC1918 `subnet`, `gateway`, and unique `addresses` (optional `udp`, default `false`). `host_wg` removes Docker/SS/bridge and uses per-country `mark_start`/`table_start` (excluding `253-255`), optional `udp` (default `true`), and optional `dns_servers` (`https://` DoH URLs, default `["https://1.1.1.1/dns-query"]`). |
| `countries[]` | Non-empty list; at least one `enabled: true` | Supplied by the operator/agent at setup time |

### `countries[]` Entry Fields

| Field | Meaning |
| :--- | :--- |
| `country` | Unique 2-letter ASCII PIA country code (case-insensitive; normalized lowercase for tags) |
| `enabled` | Boolean; setting `false` retires enrolled slots for that country on `apply --confirm-changes` |
| `replicas` | Integer `1..99`; must equal `1` when effective `routing.strategy` is `"direct"` |
| `slots` | *(Optional)* List of unique integers `1..99` of length `replicas`; allows sparse indices without renaming or rotating credentials |
| `balancer_port` | Production port for the country (`1..65535`); direct port in `direct` mode |
| `test_port_start` | Base port for per-slot direct/Guardian routes (`slot_port = start + (index - 1)`) |
| `shadowsocks_port_start` | *(kernel only)* Base private loopback Shadowsocks port (`slot_port = start + (index - 1)`) |
| `probe_port_start` | *(kernel only)* Base loopback transient `ss-local` checker port (`slot_port = start + (index - 1)`) |
| `mark_start` | *(host_wg only)* Base WireGuard `fwmark` (`mark = start + (index - 1)`, unique positive 31-bit int) |
| `table_start` | *(host_wg only)* Base routing table ID (`table = start + (index - 1)`, `100..65535`, excluding `253/254/255`) |

All enabled port ranges across `balancer_port`, `test`, `shadowsocks`, and `probe` must be disjoint and within `1..65535`.

### Optional Top-Level Fields

| Field | Values / Defaults | Behavior |
| :--- | :--- | :--- |
| `direct` | `true` (default `true`) | Kept for compatibility; `false` is rejected because auxiliary Xray probing has been removed |
| `routing.strategy` | `"direct"` (default), `"roundRobin"`, `"leastLoad"` | Selects direct per-country egress vs pooled country balancer |
| `routing.include_test_ports` | Boolean (default `true`) | When `false`, omits per-slot `test_port` rules from `panel.json` (still present in loopback `test.json`) |
| `routing.shadowsocks_format` | `"legacy"` (default) or `"flat"` | `"legacy"` emits `settings.servers[]` (Xray `26.11.9`); `"flat"` emits fields directly under `settings` (Xray `26.12.22`) |
| `interface_names` | Boolean (default `false`) | Experimental opt-in; renames host veth peers to `veth-<cc>-<nn>` |
| `quality` | Object (`enabled: false` by default) | Traffic-aware throughput, latency spike & jitter recovery; see Section 6 |

#### `quality` Keys & Limits (`lab/quality.py`)

- `enabled` (`bool`, default `false`)
- `download_mbps` / `upload_mbps` (`1..10000`, defaults `150` / `45`)
- `download_bytes` (`100_000..100_000_000`, default `20_000_000`)
- `upload_bytes` (`100_000..25_000_000`, default `5_000_000`)
- `interval` (`60..86400`, default `7200`), `retry_interval` (`30..3600`, default `900`, must be `<= interval`)
- `failures` (`2..10`, default `3`), `cooldown` (`60..86400`, default `7200`), `blacklist_seconds` (`60..604800`, default `21600`)
- `latency_factor` (`2..20`, default `3`), `latency_floor_ms` (`50..5000`, default `200`), `jitter_ms` (`10..2000`, default `120`)
- `timeout` (`5..60`, default `30`), `min_available_mib` (`256..65536`, default `2048`), `max_cpu_percent` (`10..95`, default `75` — skips speed tests whenever total host CPU exceeds this threshold)
- `countries`: optional map keyed by lowercase enabled country code overriding `download_mbps`, `upload_mbps`, `latency_floor_ms`, or `jitter_ms`
- `slots`: optional map keyed by enabled slot tag (`pia-<cc>-<nn>`) overriding the same four fields (precedence: **`slot → country → global`**)
- **Relative jitter:** triggers only when consecutive RTT delta exceeds both `jitter_ms` **and** `25%` of the slot's median baseline RTT (prevents false triggers on long-haul/high-RTT links).
- **Exponential backoff:** consecutive failed/rolled-back quality rotations double `cooldown` (capped at `24h`) and reset on a healthy probe or successful rotation.

---

## 5. Naming & Addressing Conventions

- **Compose project:** `pia-ss-lab`
- **Service / Xray outbound tag:** `pia-<cc>-<nn>` (lowercase 2-letter code + zero-padded slot index)
- **Country balancer tag:** `balancer-pia-<cc>` (uniform lowercase 2-letter code; no hardcoded country-name map)
- **Managed shared bridge:** `pia-ss-lab_shared`, labeled `io.pia-gateway-manager.kernel=1`, `enable_icc=false`, IPv6 disabled
- **Managed nftables table:** `ip pia_gateway_kernel` with a SHA-256 comment fingerprint `pia-managed-<hex64>`
  - `guard_loopback` (`prerouting -300`): drops packets from the bridge with source or destination `127.0.0.0/8`, and drops non-`lo` packets addressed to `127.0.0.1` on managed SS TCP (and UDP when `network.udp: true`) ports
  - `guard_forward` (`forward -5`): drops non-established/related traffic routed to the private subnet
  - `local_dnat` (`output -110`): translates `127.0.0.1:<ss_port>` TCP to `<slot_ip>:8388`
  - `local_snat` (`postrouting 90`): SNATs matched loopback traffic to the bridge gateway
- **Host veth name** *(when `interface_names: true`)*: `veth-<cc>-<nn>` (container-side `eth0` and `tun0` are never renamed)
- **Port formula:** for slot index `n` (1-based), `ss = shadowsocks_port_start + (n - 1)`, `test = test_port_start + (n - 1)`, `probe = probe_port_start + (n - 1)`

---

## 6. PasarGuard & Xray Integration

- **Inbound expectation (`panel_profile.py`):** expects exactly one `vless` inbound tagged `VLESS_TCP_NOTLS_WIRE` secured with TLS, REALITY, or VLESS Encryption (`decryption != "none"`). Client lists are cleared before writing `runtime/pasarguard.json`.
- **UDP blocking:** generated `panel.json` prepends a `network: "udp"` → `BLOCK` rule covering all exported `balancer_port` and (if included) `test_port` values.
- **Fallback behavior:** pooled balancers (`roundRobin` and `leastLoad`) always set `fallbackTag: "BLOCK"` (fail-closed; no silent direct egress).
- **Shadowsocks outbound schema:**
  - `legacy` (default): `settings.servers = [{address, port, method, password}]` — matches `Xray v26.11.9`.
  - `flat`: `settings = {address, port, method, password}` — required by `Xray v26.12.22`.
  - `bootstrap.py` pins the downloaded validation binary to `v26.11.9` (`legacy`) or `v26.12.22` (`flat`) unless `XRAY_RELEASE` or `XRAY_SOURCE` overrides it. Existing `lab/xray` binaries are preserved.
- **Per-slot Guardian ports:** set `routing.include_test_ports: true` to export individual `test_port` rules alongside `balancer_port` rules in `panel.json`; set `false` to expose only country pool ports externally while keeping `test_port` in loopback `runtime/test.json`.
- **Observatory key casing:** for `routing.strategy: "roundRobin"`, `layout.py` emits `observatory.probeURL` (uppercase `URL`), compatible with both Xray and strict PasarGuard JSON validators.
- **Policy-only apply & live port checks:** `preflight.py` checks real `LISTEN` sockets (via `ss -lntH`) for active kernel-DNAT `ss` ports so live `ESTAB`/`TIME_WAIT` traffic does not falsely block `plan`/`apply`, and warns if internal ports overlap `net.ipv4.ip_local_port_range`. Changes limited to `healthcheck` or `quality` update `runtime/applied.json` atomically without restarting containers.
- **Telemetry summary (`gateway.py report`):** reports real tunnel throughput (`rx_mbps`/`tx_mbps`), RTT `med`/`p95`/`peak`, deduplicated quality probe speeds (`probe_mbps`, `aggregate_mbps`, `direct_mbps`), and `rotated` vs `failed_or_rolled_back` counts per slot.
- **Manual import only:** no script in this repository edits, restarts, or imports into PasarGuard.

---

## 7. CLI Reference (Run as `root` from `lab/`)

| Command | Purpose |
| :--- | :--- |
| `python3 configure.py` | Interactive wizard for humans (writes `lab/config.local.json`, mode `0600`) |
| `python3 configure.py --print-schema` | Print placeholder JSON schema for automated `--spec` generation |
| `python3 configure.py --countries [--json]` | List live eligible PIA country codes and endpoint counts |
| `python3 configure.py --spec <file\|-> [--check-only] [--force] [--json]` | Non-interactive config generation/validation for agents & automation |
| `python3 gateway.py countries` | Query live PIA server list and print eligible endpoint counts per country |
| `python3 gateway.py plan` | Read-only diff against `runtime/applied.json` / `compose.json` + port & capacity checks |
| `python3 gateway.py apply [--confirm-changes]` | Validate candidate config and activate it; `--confirm-changes` required for retirements/recreations |
| `python3 gateway.py render` / `validate` | Fresh-install-only rendering and Compose/Xray syntax validation (blocked once active) |
| `python3 gateway.py start <tag...>` | Enroll pending slots (prefer `bash stage.sh --first` / `bash stage.sh` for host resource guards) |
| `python3 gateway.py status [tag...]` | Check latency, exit IP, and country for active slots |
| `python3 gateway.py check` | Interval-gated health check, metrics snapshot, recovery & optional quality check (used by timer) |
| `python3 gateway.py refresh <tag>` | Force WireGuard re-registration for one slot (interrupts active streams on that slot) |
| `python3 gateway.py report` | Summarize last 72h availability, CPU/RAM, RX/TX Mbps & lifetime recoveries |
| `python3 gateway.py forward` | Verify/restore the managed shared bridge and `pia_gateway_kernel` nftables table |
| `python3 gateway.py interfaces [tag...]` | Show real host veth peer name for each active slot |
| `python3 gateway.py name-interfaces <tag...>` | Apply opt-in `veth-<cc>-<nn>` rename to healthy slot(s) and verify connectivity |
| `python3 gateway.py restore-interfaces <tag...>` | Restore Docker's original veth name before external Docker ops or opt-out |
| `python3 gateway.py remove` | Stop/remove project containers and managed `nftables`/bridge (keeps secrets & metrics) |
| `python3 panel_profile.py /path/to/template.json` | Generate offline `runtime/pasarguard.json` from a trusted encrypted VLESS template |
| `python3 bootstrap.py` | Install pinned standalone `lab/xray` matching `shadowsocks_format` (`XRAY_SOURCE` / `XRAY_RELEASE` overrides) |
| `bash install.sh [--spec <file>]` / `stage.sh [--first]` / `uninstall.sh` | Installer (interactive or spec-driven), resource-guarded enrollment, and clean lab removal |

---

## 8. Host Boundaries, Secrets & CI

### Managed by the Operator / Host Provisioning (Not This Repository)
- Host TCP buffer sizing (`rmem_max`, `wmem_max`, `tcp_rmem`, `tcp_wmem`) and `tcp_notsent_lowat`
- PasarGuard container configuration, Xray runtime flags / Go memory settings (`GOMEMLIMIT` / `GOGC`)
- External monitoring/dashboards (Grafana/Prometheus queries must include `veth-<cc>-<nn>` names if `interface_names: true` is enabled)
- System package installation (`shadowsocks-libev`, `nftables`, `iproute2`, `wireguard-tools`, Docker Compose v2)

### Sensitive Local Files (Never Commit or Share)
- `lab/.env` — literal `PIA_USER` and `PIA_PASS` (mode `0600`)
- `lab/config.local.json` — active operator layout, private subnet and slot IPs
- `lab/runtime/pia-<cc>-<nn>.env` — per-slot WireGuard private key, peer IP/endpoint & Shadowsocks password
- `lab/runtime/panel.json`, `lab/runtime/pasarguard.json`, `lab/runtime/test.json` — contain Shadowsocks passwords (and template keys in `pasarguard.json`)
- `lab/runtime/quality-rollback/`, `lab/runtime/metrics/`, `lab/runtime/interfaces/` — private rollback backups, telemetry, and host veth ownership records

### Offline Verification & CI
```bash
cd lab
python3 -m unittest -v
for script in *.sh; do bash -n "$script"; done
```
- **`.github/workflows/lab.yml`**: unit tests, shell syntax, `configure.py` synthetic direct render, `docker compose config -q`, pinned Xray download/verification, and `xray run -test` on `test.json`.
- **`.github/workflows/kernel-forward.yml`**: synthetic direct & pooled renders via `configure.py`, `ss-local` smoke test, `nft -c` / apply / idempotency inside `unshare --net`, pooled `roundRobin` validation, explicit `flat` Shadowsocks validation on `Xray v26.12.22`, direct `host_wg` validation (`inet pia_host_wg` in `unshare --net` + Xray `direct`/`roundRobin`), and a disposable Docker `interface_names` canary.
