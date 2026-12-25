# PIA Gateway Manager Architecture Reference

Technical reference for the repository layout, configuration schema, runtime mechanics, and PasarGuard/Xray integration of `pia-gateway-manager` (`v0.3.0 candidate`).

For step-by-step installation and operational procedures, see [lab/README.md](../lab/README.md). For Persian quickstart, see [README.md](../README.md). For agent boundaries and deployment invariants, see [AGENTS.md](../AGENTS.md). For the original root pilot, see [docs/legacy-pilot.md](legacy-pilot.md).

---

## 1. Repository Layout

```text
.
├── AGENTS.md                        # Agent guardrails, trust boundaries, deployment checklist
├── README.md                        # Persian overview, quickstart, config mode summary
├── docs/
│   ├── architecture.md              # This technical reference
│   └── legacy-pilot.md              # Standalone v0.1 pilot documentation (DE/US/AL HTTP proxy)
├── compose.yaml                     # Legacy v0.1 Docker Compose (pia-gateway-pilot)
├── manager.py                       # Legacy v0.1 CLI + shared PIA API/key/probe helpers imported by lab/
├── pia-gateway.service              # Legacy v0.1 systemd oneshot service
├── pia-gateway.timer                # Legacy v0.1 systemd timer
├── .env.example                     # Sample PIA_USER / PIA_PASS template
├── .github/workflows/
│   ├── lab.yml                      # Unit tests, shell syntax, published Compose/Xray validation
│   └── kernel-forward.yml           # Direct, kernel nftables, pooled roundRobin, flat SS & veth CI
└── lab/                             # Active v0.3.0 candidate (project: pia-ss-lab)
    ├── README.md                    # Full English install, upgrade, rollback & ops guide
    ├── config.direct.example.json   # Default fresh install: kernel bridge, 3 direct exits (IT/AT/CH)
    ├── config.kernel.example.json   # Opt-in kernel bridge: 10 slots (5×2), leastLoad balancers
    ├── config.example.json          # Legacy published mode: 15 slots (5×3), per-slot bridges
    ├── layout.py                    # Schema validation, slot expansion, Compose & Xray generators
    ├── kernel_forward.py            # Managed shared bridge + nftables (pia_gateway_kernel) DNAT/SNAT
    ├── direct_check.py              # Ephemeral ss-local (fd config) + :8888 HTTP dual-path prober
    ├── gateway.py                   # Main controller CLI, serialized lock, recovery & staging logic
    ├── quality.py                   # Opt-in traffic-aware throughput/latency/jitter recovery policy
    ├── interface_names.py           # Experimental opt-in host veth renaming (veth-<cc>-<nn>)
    ├── panel_profile.py             # Offline PasarGuard profile builder (VLESS_TCP_NOTLS_WIRE)
    ├── metrics.py                   # 72h rolling private hourly JSONL telemetry & report summary
    ├── preflight.py                 # Read-only port ownership/conflict checks and service diffing
    ├── bootstrap.py                 # Downloads pinned Xray-core release with SHA-256 verification
    ├── install.sh                   # Validates host, installs Xray, applies config, enables units
    ├── stage.sh                     # Resource-guarded enrollment (checks PasarGuard `node` health)
    ├── uninstall.sh                 # Removes lab units, containers & managed nftables/bridge
    ├── pia-ss-lab-forward.service   # Boot-time restoration of pia_gateway_kernel nftables rules
    ├── pia-ss-lab.service           # Oneshot health check & recovery service (gateway.py check)
    ├── pia-ss-lab.timer             # Polls every ~15s; actual checks gated by healthcheck.interval
    ├── test_config.py               # Config validation, port conflict & sparse-slot tests
    ├── test_direct.py               # Direct 3-exit & dual-probe regression tests
    ├── test_kernel_forward.py       # Kernel forwarding rules & migration-guard tests
    ├── test_lab.py                  # Controller, recovery, state & panel export tests
    └── test_quality.py              # Pooled direct, roundRobin, flat SS & quality policy tests
```

`lab/` uses the Python 3.10+ standard library only (no `pip` dependencies). All runtime state and generated secrets stay under `lab/runtime/` and `lab/.env` (git-ignored).

---

## 2. Traffic Flow & Deployment Modes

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
   ├── [kernel mode]    nftables table `pia_gateway_kernel` (output DNAT + postrouting SNAT)
   │                    over labeled external bridge `pia-ss-lab_shared` (enable_icc=false)
   └── [published mode] Docker port publish 127.0.0.1:<ss_port>:8388/tcp on per-slot bridge
   ▼
Gluetun container (qmcgaw/gluetun:v3.41.3, :8388 SS, optional :8888 HTTP proxy when direct=true)
   │
   ▼
Kernel WireGuard (tun0, MTU 1280–1420, keepalive 25s, kill-switch FIREWALL=on) ──► PIA Exit
```

### Mode Comparison

| Mode | Template | Network & Forwarding | Health Probe Path | Xray Routing | Auxiliary Xray |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Kernel Direct** *(default fresh install)* | `config.direct.example.json` | Single shared bridge `pia-ss-lab_shared`, `enable_icc=false`, no published ports, `nftables` DNAT/SNAT | Dual check via private HTTP `:8888` + temporary `ss-local` (anonymous fd) | `routing.strategy: "direct"` (1 slot per country) | None |
| **Kernel Pooled** *(opt-in)* | `config.kernel.example.json` or custom with `routing` | Same shared bridge + `nftables` (`pia_gateway_kernel`) | Temporary `ss-local` + HTTP `:8888` when `direct: true`; else `probe.json` | `leastLoad` (`burstObservatory`, 1m) or `roundRobin` (`observatory`, 10s concurrent) | None if `direct: true` |
| **Legacy Published** | `config.example.json` | One Docker bridge and `docker-proxy` per slot (`127.0.0.1:<ss>:8388/tcp`) | Ephemeral Xray `probe.json` on `probe_port_start` | `leastLoad` (`burstObservatory`, 1m) | Ephemeral during checks |

`kernel_forward.py` intentionally refuses to coexist with an unmanaged shared bridge or an existing custom `pia_lab_forward` table to avoid overwriting custom production forwarding rules.

---

## 3. Configuration Schema (`lab/config.local.json`)

Only `lab/config.local.json` is operator-managed; repository example files are never applied automatically over an existing local file. Duplicate JSON keys are rejected by `layout.load_config()`.

### Required Top-Level Sections

| Field | Constraints / Values | Notes |
| :--- | :--- | :--- |
| `wireguard.mtu` | Integer `1280..1420` (default `1280`) | Global; changing recreates all active containers |
| `wireguard.keepalive` | Integer `1..65535` (default `25`) | `WIREGUARD_PERSISTENT_KEEPALIVE_INTERVAL` in seconds |
| `shadowsocks.cipher` | `aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305` | Global; must stay aligned with PasarGuard outbounds |
| `healthcheck.interval` | Integer `15..3600` (default `60`) | Minimum seconds between check cycles |
| `healthcheck.failure_threshold` | Integer `1..100` (default `3`) | Consecutive failures before recovery |
| `healthcheck.cooldown` | Integer `0..86400` (default `900`) | Seconds before retrying recovery after failure |
| `countries[]` | Non-empty list; at least one `enabled: true` | See below |

### `countries[]` Entry Fields

| Field | Meaning |
| :--- | :--- |
| `country` | Unique 2-letter ASCII PIA country code (case-insensitive; normalized lowercase for tags) |
| `enabled` | Boolean; setting `false` retires enrolled slots for that country on `apply --confirm-changes` |
| `replicas` | Integer `1..99`; must equal `1` when effective `routing.strategy` is `"direct"` |
| `slots` | *(Optional)* List of unique integers `1..99` of length `replicas`; allows sparse indices without renaming or rotating credentials (e.g. `[2, 3]`) |
| `balancer_port` | Production port for the country (`1..65535`); direct port in `direct` mode |
| `test_port_start` | Base port for per-slot direct/Guardian routes (`slot_port = start + (index - 1)`) |
| `shadowsocks_port_start` | Base private loopback Shadowsocks port (`slot_port = start + (index - 1)`) |
| `probe_port_start` | Base loopback transient probe port (`slot_port = start + (index - 1)`) |

All enabled port ranges across `balancer_port`, `test`, `shadowsocks`, and `probe` must be disjoint and within `1..65535`.

### Optional Top-Level Fields

| Field | Values / Defaults | Behavior |
| :--- | :--- | :--- |
| `network` | Omit (legacy `published`) or `{mode: "kernel", subnet, gateway, addresses}` | `subnet` must be strict RFC1918 IPv4; `addresses` must map every enabled `pia-<cc>-<nn>` tag to a unique usable IP (excluding network, broadcast, and gateway) |
| `direct` | Boolean (default `false`) | Requires `network.mode: "kernel"`; enables Gluetun HTTP proxy `:8888` and replaces auxiliary Xray checks with `ss-local` + HTTP dual probing |
| `routing.strategy` | `"direct"`, `"roundRobin"`, `"leastLoad"` | Defaults to `"direct"` when `direct: true`, else `"leastLoad"` |
| `routing.include_test_ports` | Boolean (default `true`) | When `false`, omits per-slot `test_port` rules from `panel.json` (still present in loopback `test.json`) |
| `routing.shadowsocks_format` | `"legacy"` (default) or `"flat"` | `"legacy"` emits `settings.servers[]` (Xray `26.11.9`); `"flat"` emits fields directly under `settings` (Xray `26.12.22`) |
| `interface_names` | Boolean (default `false`) | Experimental opt-in; requires `network.mode: "kernel"`. Renames host veth peers to `veth-<cc>-<nn>` |
| `quality` | Object (`enabled: false` by default) | Traffic-aware throughput, latency spike & jitter recovery; see Section 6 |

#### `quality` Keys & Limits (`lab/quality.py`)

- `enabled` (`bool`, default `false`)
- `download_mbps` / `upload_mbps` (`1..10000`, defaults `150` / `30`)
- `download_bytes` (`100_000..100_000_000`, default `20_000_000`)
- `upload_bytes` (`100_000..25_000_000`, default `5_000_000`)
- `interval` (`60..86400`, default `3600`), `retry_interval` (`30..3600`, default `120`, must be `<= interval`)
- `failures` (`2..10`, default `2`), `cooldown` (`60..86400`, default `1800`), `blacklist_seconds` (`60..604800`, default `21600`)
- `latency_factor` (`2..20`, default `3`), `latency_floor_ms` (`50..5000`, default `200`), `jitter_ms` (`10..2000`, default `60`)
- `timeout` (`5..60`, default `30`), `min_available_mib` (`256..65536`, default `2048`)
- `countries`: optional map keyed by lowercase enabled country code overriding `download_mbps`, `upload_mbps`, `latency_floor_ms`, or `jitter_ms`

---

## 4. Naming & Addressing Conventions

- **Compose project:** `pia-ss-lab`
- **Service / Xray outbound tag:** `pia-<cc>-<nn>` (two-digit zero-padded slot index, e.g. `pia-it-02`)
- **Country balancer tag:** `balancer-pia-<country_name>` (`it→italy`, `be→belgium`, `dk→denmark`, `at→austria`, `ch→switzerland`; other codes use the lowercase code)
- **Managed shared bridge:** `pia-ss-lab_shared`, labeled `io.pia-gateway-manager.kernel=1`, `enable_icc=false`, IPv6 disabled
- **Managed nftables table:** `ip pia_gateway_kernel` with a SHA-256 comment fingerprint `pia-managed-<hex64>`
  - `guard_loopback` (`prerouting -300`): drops packets from the bridge claiming source `127.0.0.0/8`
  - `guard_forward` (`forward -5`): drops non-established/related traffic routed to the private subnet
  - `local_dnat` (`output -110`): translates `127.0.0.1:<ss_port>` TCP to `<slot_ip>:8388`
  - `local_snat` (`postrouting 90`): SNATs matched loopback traffic to the bridge gateway
- **Host veth name** *(when `interface_names: true`)*: `veth-<cc>-<nn>` (container-side `eth0` and `tun0` are never renamed)
- **Port formula:** for slot index `n` (1-based), `ss = shadowsocks_port_start + (n - 1)`, `test = test_port_start + (n - 1)`, `probe = probe_port_start + (n - 1)`

---

## 5. PasarGuard & Xray Integration

- **Inbound expectation (`panel_profile.py`):** expects exactly one `vless` inbound tagged `VLESS_TCP_NOTLS_WIRE` secured with TLS, REALITY, or VLESS Encryption (`decryption != "none"`). Client lists are cleared before writing `runtime/pasarguard.json`.
- **UDP blocking:** generated `panel.json` prepends a `network: "udp"` → `BLOCK` rule covering all exported `balancer_port` and (if included) `test_port` values.
- **Fallback behavior:** pooled balancers (`roundRobin` and `leastLoad`) always set `fallbackTag: "BLOCK"` (fail-closed; no silent direct egress).
- **Shadowsocks outbound schema:**
  - `legacy` (default): `settings.servers = [{address, port, method, password}]` — matches `Xray v26.11.9`.
  - `flat`: `settings = {address, port, method, password}` — required by `Xray v26.12.22`.
  - `bootstrap.py` pins the downloaded validation binary to `v26.11.9` (`legacy`) or `v26.12.22` (`flat`) unless `XRAY_RELEASE` or `XRAY_SOURCE` overrides it. Existing `lab/xray` binaries are preserved.
- **Per-slot Guardian ports:** set `routing.include_test_ports: true` to export individual `test_port` rules alongside `balancer_port` rules in `panel.json`; set `false` to expose only country pool ports externally while keeping `test_port` in loopback `runtime/test.json`.
- **Observatory key casing note:** for `routing.strategy: "roundRobin"`, `layout.py` currently emits `observatory.probeUrl` (lowercase `rl`). Go's JSON decoder in Xray accepts it case-insensitively during `xray run -test`, but strict JSON validators or panel UIs (such as PasarGuard imports) may require `"probeURL"`. Verify generated `roundRobin` fragments before importing.
- **Manual import only:** no script in this repository edits, restarts, or imports into PasarGuard.

---

## 6. Runtime Mechanics

- **Concurrency & state:** all mutating `gateway.py` commands hold an exclusive `fcntl.flock` on `lab/runtime/lock`. The timer invokes `gateway.py check` (~15s polling); non-blocking lock acquisition prevents overlapping runs, and `runtime/last-check` enforces `healthcheck.interval`.
- **Hard-failure recovery priority:** at most one due slot is recovered per check cycle (only after verifying direct Internet connectivity). Recovery order: restart container → wait for Docker `healthy` + probe → if still failing, register a new WireGuard key/endpoint on unused same-country candidates → roll back local `.env` if all candidates fail.
- **Direct dual-path probing (`direct_check.py`):** for each checked slot, spawns a loopback-only `ss-local` reading JSON from an anonymous temp fd (`/proc/self/fd/<fd>`, never placing keys in argv or named files), tests HTTPS via both `http://<slot_ip>:8888` and `socks5h://127.0.0.1:<probe_port>`, and rejects status, IP, or country mismatches between the two paths.
- **Quality recovery (`quality.py`):** runs only when no hard failure is due and the resource guard (`MemAvailable >= min_available_mib`, idle CPU `>= 25%`) passes. Evaluates at most one oldest-due slot per cycle independently for RX and TX using `wg show tun0 transfer` counters (which already include the probe traffic) plus a Cloudflare direct control transfer only when counters look low. Rotation requires a verified healthy same-country peer, skips blacklisted endpoints, verifies candidate throughput/latency/country, and keeps a private rollback copy in `runtime/quality-rollback/`.
- **Host veth naming (`interface_names.py`):** verifies container ID, PID, bridge ID, label, and peer `ifindex` before renaming. Saves Docker's original veth name under `runtime/interfaces/<tag>.json`, restores automatically on failure or before manager-controlled `up`/`restart`/`rm`/`down`, and refuses to adopt unmanaged links.
- **Telemetry (`metrics.py`):** appends hourly JSONL files under `runtime/metrics/` with 72-hour retention covering host CPU/RAM, per-container CPU/RAM, WG RX/TX Mbps, handshake age, restart count, exit IP/country, endpoint, latency, recovery counts, and quality results. Nothing is sent off-host.

---

## 7. CLI Reference (Run as `root` from `lab/`)

| Command | Purpose |
| :--- | :--- |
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
| `bash install.sh` / `stage.sh [--first]` / `uninstall.sh` | Installer, resource-guarded enrollment, and clean lab removal |

---

## 8. Host Boundaries & Secrets Layout

### Managed by the Operator / Host Provisioning (Not This Repository)
- Host TCP buffer sizing (`rmem_max`, `wmem_max`, `tcp_rmem`, `tcp_wmem`) and `tcp_notsent_lowat`
- PasarGuard container configuration, Xray runtime flags / Go memory settings (`GOMEMLIMIT` / `GOGC`)
- External monitoring/dashboards (Grafana/Prometheus queries must include `veth-<cc>-<nn>` names if `interface_names: true` is enabled)
- System package installation (`shadowsocks-libev`, `nftables`, `iproute2`, `wireguard-tools`, Docker Compose v2)

### Sensitive Local Files (Never Commit or Share)
- `lab/.env` — literal `PIA_USER` and `PIA_PASS` (mode `0600`)
- `lab/config.local.json` — active operator layout, private subnet and slot IPs
- `lab/runtime/pia-<cc>-<nn>.env` — per-slot WireGuard private key, peer IP/endpoint & Shadowsocks password
- `lab/runtime/panel.json`, `lab/runtime/pasarguard.json`, `lab/runtime/test.json`, `lab/runtime/probe.json` — contain Shadowsocks passwords (and template keys in `pasarguard.json`)
- `lab/runtime/quality-rollback/` — pre-rotation `.env` backups
- `lab/runtime/metrics/` & `lab/runtime/interfaces/` — private telemetry and host veth ownership records

---

## 9. Offline Verification & CI

Run locally from `lab/` without PIA credentials:

```bash
python3 -m unittest -v
for script in *.sh; do bash -n "$script"; done
```

GitHub Actions covers:
- **`.github/workflows/lab.yml`**: unit tests, shell syntax, `gateway.py render`, `docker compose config -q`, pinned Xray download/verification, and `xray run -test` on `probe.json` and `test.json`.
- **`.github/workflows/kernel-forward.yml`**: direct 3-slot render & `ss-local` startup smoke test, `nft -c` / apply / idempotency inside an isolated `unshare --net` namespace, pooled `roundRobin` render & Xray validation, explicit `flat` Shadowsocks schema validation on `Xray v26.12.22`, and a disposable Docker `interface_names` rename/restart/restore canary.
