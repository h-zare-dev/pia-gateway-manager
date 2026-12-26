# Agent guide for PIA Gateway Manager

## Scope and trust boundary

Use lab/ as the self-contained gateway manager (project: pia-ss-lab). Legacy pilot files and the old published / auxiliary-Xray modes have been removed. Supported network modes are the default managed shared-bridge `kernel` mode (Gluetun + Shadowsocks + dual HTTP/ephemeral `ss-local` probing) and the experimental `host_wg` mode (direct host kernel WireGuard `wg-pia-<cc>-<nn>` + `inet pia_host_wg` + DoH `balancer-pia-dns`, no Docker/Shadowsocks). Do not switch modes live on an active deployment. Do not edit the checkout to fix an installation problem unless the operator explicitly asks for development work. Report the failing stage and sanitized evidence.

The operator supplies the target host, SSH identity and deployment authorization separately. This repository grants no access. Check the SSH host key, hostname, address and approved Git revision. Do not copy SSH keys or use another host as a fallback. Never change PasarGuard, its Xray process or its published profile. A lab deployment ends before any panel import. Never reboot, restart Docker, flush firewall rules, change host routing or use global prune.

## Files and state

- Full module map, configuration schema, naming/port conventions, Xray schema compatibility and CLI reference live in docs/architecture.md.
- lab/configure.py generates lab/config.local.json (mode 0600) interactively for humans or non-interactively for agents via `--spec <file|->` / `--country` flags (`--print-schema`, `--countries --json`, `--check-only --json`). Never hardcode operator countries, ports, or subnets in the repository.
- lab/config.local.json is the operator's desired state. Keep it across upgrades. Do not overwrite or auto-commit it.
- lab/pia.py holds shared PIA API, WireGuard config, atomic write, and direct probe helpers.
- lab/layout.py validates settings and generates the Compose and Xray models. lab/preflight.py checks ports and computes service differences.
- lab/gateway.py runs from lab/. The timer uses runtime/applied.json. runtime/active.json lists enrolled tags. A pending slot has configuration but no guaranteed connection. Never hand-edit runtime state.
- lab/bootstrap.py installs a private executable. Prefer a trusted version matching the node. Never execute commands in the node container to change it.
- lab/metrics.py reads telemetry. lab/panel_profile.py produces a sensitive offline profile. No code imports a panel profile.
- `roundRobin` exports emit `observatory.probeURL` (uppercase `URL`). Policy-only changes (`healthcheck`/`quality`) update `runtime/applied.json` without restarting containers; `quality` supports per-country (`quality.countries`) and per-slot (`quality.slots`) overrides with exponential backoff on failed rotations.
- Never print .env, full Docker inspect or compose config output, runtime JSON, private keys, passwords, tokens or subscription links. Use docker compose config -q. Do not use shell tracing. Let the operator supply credentials in a private terminal or a protected file.

## Deployment checklist

1. Read lab/README.md. Verify dependencies, project isolation, ports, subnet capacity and node baseline. Stop on unidentified workloads, an unhealthy node, missing credentials or inadequate resources. Do not upgrade system packages on an active node just to complete deployment.
2. Run offline tests and gateway.py plan. A warning about public profile ports forbids binding those ports. Internal conflicts block rollout. Do not free ports by stopping services.
3. For a fresh install, humans run `bash install.sh` (interactive wizard); agents run `python3 configure.py --countries --json`, build a spec matching `python3 configure.py --print-schema`, validate with `--check-only --json`, pre-provision `lab/.env` (0600), and run `bash install.sh --spec <file>`. Then run `bash stage.sh --first`. Wait for a verified country, kernel WireGuard and successful end-to-end status. Compare the node's ID, PID, restart count, health, listeners and panel connectivity with baseline.
4. Proceed with bash stage.sh only after the canary passes. Stop on failed checks, country mismatch, sustained CPU above 75%, available RAM below 2 GiB or any node deterioration. Check each group. A successful registration alone does not demonstrate a healthy tunnel.
5. For updates compare plan with the requested scope. Do not pass --confirm-changes unless the specific retirements/recreations are authorized. Do not refresh healthy slots. Changes in cipher or SS ports require synchronized panel work by the operator.
6. Verify timer, port bindings, individual exits and independent endpoints. If authorized and ports are free, use the isolated test profile to check balancers. Test failover only on disposable lab slots with separate authorization. Do not claim existing TCP sessions survive a failed tunnel.
7. Report commit, active and healthy counts, country mapping, duplicates, CPU/RAM, node before/after, monitoring start and outstanding checks. Report only elapsed monitoring time. Do not export secrets. For rollback follow lab/README.md.

## Development verification

Use Python standard library only. Run python3 -m unittest -v from lab/ and bash -n on every script. Use a disposable checkout for render/validate, never an installed runtime. Validate Compose and Xray syntax in CI. Include regression coverage for configuration changes, port allocation, retirement, recovery and secret handling.


## Kernel forwarding fresh installs

Use `lab/configure.py` (never copy personal defaults). Verify ss-local is
available and that both HTTP and authenticated Shadowsocks checks pass.
Preserve local settings and secrets on upgrade. Verify no published SS ports, no project docker-proxy,
one labeled shared bridge, stable IPs, actual authenticated exits, peer isolation,
fail-closed behavior and the persistent forwarding unit. An existing custom
forwarding table or unmanaged shared bridge is a blocker for automatic rollout.
Do not overwrite it. Do not change global Docker settings or PasarGuard memory
policy. The new implementation has offline regression coverage; real kernel
forwarding must be tested in a disposable host before production adoption.
