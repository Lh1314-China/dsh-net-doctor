# dsh-net-doctor

Windows network diagnostics for DeepSeek Harness — measure first, then change one thing.

## What it does

Three agent tools:

- **`net_check`** — read-only health check: gateway RTT/loss, public DNS server RTT/loss, DNS resolution time (cold, bypassing the OS cache, with a control domain), TCP 443 handshake, and Wi-Fi state. Returns a short verdict.
- **`net_dns_benchmark`** — resolves one domain against several DNS servers and reports average / min / max latency.
- **`net_apply_dns`** — switches a NIC to static DNS servers, or `rollback: true` to return to DHCP. **Requires administrator rights**; Windows shows a UAC prompt.

A sidebar panel ("网络") adds the same checks plus:

- status light and last-check time
- per-domain DNS timing (target + control domain)
- one-click **Apply DNS** / **Roll back to DHCP** / **DNS benchmark**
- optional auto-check (read-only, only while the panel is open)
- optional auto-switch (only when both the target and control domain fail to resolve, 5-minute cooldown, UAC each time)

## Requirements

- Windows 10/11 (the plugin registers nothing on other platforms)
- DeepSeek Harness `>=0.2.0 <0.3.0` (declared in `engines.dsh`)
- Administrator approval for any DNS change; everything else is read-only

## Install

```sh
dsh plugin --profile <name> add dsh-net-doctor
```

Or from a tarball:

```sh
pnpm pack            # produces dsh-net-doctor-0.2.0.tgz
dsh plugin --profile <name> add ./dsh-net-doctor-0.2.0.tgz
```

## Security notes

- Every HTTP route is guarded by `isTrusted`: loopback source, loopback `Host`, same-origin `Origin` when present, and `Sec-Fetch-Site: same-origin` when present. Other requests get `403`.
- DNS changes go through an elevated PowerShell child process with a one-shot script; the script only writes ASCII `key=value` results back.
- `net_apply_dns` validates IPv4 addresses and NIC names before building any command.
- Rollback is always one command: `netsh interface ip set dns name="<iface>" source=dhcp`.

## Limitations

- Windows only.
- Changing DNS needs elevation; the plugin cannot do it silently.
- Static DNS overrides DHCP. After moving to another network, re-apply or roll back to `source=dhcp`.
- Auto-switch triggers only when **both** the target and control domain fail, so it will not break working intranet resolution; it is off by default.
- No "magic acceleration": physical link, access authentication and carrier routing are out of scope. Windows' default TCP settings are usually already optimal.

## Development

The plugin is a plain ESM package. `index.js` is the Host half (agent tools + panel HTTP routes); `client.js` is the Web Client half (sidebar panel). No build step, no third-party runtime dependencies.

## License

MIT — see [LICENSE](./LICENSE).
