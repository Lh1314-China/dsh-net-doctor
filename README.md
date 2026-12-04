# dsh-net-doctor

Windows network diagnostics for DeepSeek Harness — measure first, then change one thing.

[GitHub](https://github.com/Lh1314-China/dsh-net-doctor) · [npm](https://www.npmjs.com/package/dsh-net-doctor)

## What it does

### Agent tools

- **`net_check`** — read-only health check: gateway RTT/loss, public DNS server RTT/loss, cold DNS resolution time (with a control domain), TCP 443 handshake, Wi-Fi state.
- **`net_dns_benchmark`** — resolves one domain against several DNS servers and reports average / min / max latency.
- **`net_apply_dns`** — switches a NIC to static DNS servers, or `rollback: true` back to DHCP. **Requires elevation** (UAC).
- **`net_profile`** — identifies the current network (campus / home / hotspot / public) and saves a DNS profile per network; `action=apply` restores a saved profile (UAC).
- **`net_speed`** — measures real download throughput (2 MB from Cloudflare by default); consumes traffic, manual trigger.
- **`net_security`** — surface security check: TLS certificate, DNS answers across multiple resolvers (private-address hijack detection), system proxy, VPN adapters, open Wi-Fi.
- **`net_tune`** — reads adapter advanced settings (MIMO power save, roaming aggressiveness, throughput booster) and gives stability advice.

### Sidebar panel

Status light and last-check time, gateway/DNS/TCP/Wi-Fi cards, DNS timing with a control domain, plus:

- **Network profile**: current network type, "save this network", per-profile DNS restore
- **Speed**: manual 2 MB download test (Mbps)
- **Security**: TLS issuer/expiry, DNS verdict, proxy/VPN, risks
- **Stability**: adapter settings and suggestions
- Optional auto-check (read-only, only while the panel is open)
- Optional auto-switch (only when both the target and control domain fail, 5-minute cooldown, UAC each time)

## Requirements

- Windows 10/11 (the plugin registers nothing on other platforms)
- DeepSeek Harness `>=0.2.0 <0.3.0` (declared in `engines.dsh`)
- Administrator approval for any DNS change; everything else is read-only
- The NIC defaults to the interface that owns the default route (no longer assumes `WLAN`); override with `interfaceName` when needed

## Install

```sh
dsh plugin --profile <name> add dsh-net-doctor
```

Or from a tarball:

```sh
pnpm pack            # produces dsh-net-doctor-0.3.4.tgz
dsh plugin --profile <name> add ./dsh-net-doctor-0.3.4.tgz
```

## Security notes

- Every HTTP route is guarded by `isTrusted`: loopback source, loopback `Host`, same-origin `Origin` when present, and `Sec-Fetch-Site: same-origin` when present. Other requests get `403`.
- DNS changes go through an elevated PowerShell child process with a one-shot script; the script only writes ASCII `key=value` results back.
- `net_apply_dns` validates IPv4 addresses and NIC names before building any command.
- `net_security` is a surface check, not a penetration test. It detects private-address DNS answers, certificate problems, proxies/VPN adapters and open Wi-Fi; it does not audit hosts or inspect traffic.
- Rollback is always one command: `netsh interface ip set dns name="<iface>" source=dhcp`.
- Profile files (`networks.json`) keep the SSIDs you have saved and the DNS for each, under `<DSH_HOME>/net-doctor/`. They never leave the machine; delete that directory to forget them.
- When you supply DNS explicitly to a profile, only public addresses are accepted (private/reserved are rejected). Applying a saved profile that contains a private DNS returns a warning instead of blocking, because campus intranet DNS legitimately uses private ranges.

## Limitations

- Windows only.
- Changing DNS needs elevation; the plugin cannot do it silently.
- Static DNS overrides DHCP. Save a profile per network, then restore it after switching.
- Auto-switch triggers only when **both** the target and control domain fail, so it will not break working intranet resolution; it is off by default.
- Speed test measures the route to Cloudflare, not every possible egress; it consumes traffic.
- No "magic acceleration": physical link, access authentication and carrier routing are out of scope. Windows' default TCP settings are usually already optimal.

## Development

The plugin is a plain ESM package. `index.js` is the Host half (agent tools + panel HTTP routes); `client.js` is the Web Client half (sidebar panel). No build step, no third-party runtime dependencies.

## License

MIT — see [LICENSE](./LICENSE).
