# simaptic-pack-tool-netexec

A Simaptic CE tool plugin that runs **NetExec (`nxc`) on the Simaptic server**,
forcing its traffic through a chosen beacon's inline SOCKS v2 proxy, and
auto-ingests the credentials it finds into Simaptic's credential store.

Requires **Simaptic CE 8.0.0 or later** (the server tool runner and isolated
tool environments). On an older core the plugin refuses to load with a clear
message.

## Isolated environment

NetExec and its dependencies are **not** added to Simaptic's own environment.
The plugin declares a `tool_environment` in its manifest (a pinned `netexec`
with the `nxc` entrypoint); Simaptic provisions it into a dedicated virtualenv
under its data directory on load, and the plugin resolves `nxc` from there. If
provisioning fails the plugin stays loaded but execution-disabled, and the
admin plugin reload retries it.

## Prerequisites (on the server)

- `proxychains4` (proxychains-ng) — NetExec's TCP traffic is wrapped through
  it to reach the beacon's SOCKS proxy.

(`netexec` itself is installed into the isolated environment, not by the
operator.)

## What it does

`execute` builds an `nxc <protocol> <target> [-u ...] [-p ...] [extra...]`
command and runs it through the beacon's SOCKS proxy. Running a network tool on
the server is an **admin-only** action: the plugin sets `privileged_execution`,
so both execute and stop require an admin user.

Credentials parsed out of NetExec's output (plaintext auth, SAM/NTDS NTLM
dumps, cached-domain `$DCC2$` hashes) are auto-ingested into the credential
store, each tied to the target host from NetExec's line prefix.

### Options

| Option | Meaning |
| --- | --- |
| `Beacon` | Beacon whose SOCKS proxy the run routes through (name or session ID). |
| `Protocol` | NetExec protocol (`smb`, `winrm`, `ldap`, `mssql`, `ssh`, `ftp`, `rdp`, `wmi`, `vnc`). |
| `Target` | Target host/CIDR/range. |
| `Username` | Username (or path handled via `ExtraArgs`). |
| `Password` | Password or NT hash (use `-H` in `ExtraArgs` for a hash). |
| `ExtraArgs` | Extra `nxc` flags, shell-tokenised (e.g. `--sam`, `--shares`, `-M spider_plus`). |

### Caveats

- **Use IP targets** unless the beacon does DNS over SOCKS; otherwise names
  resolve on the server, not in the target network.

## Development

```bash
SIMAPTIC_CE=/path/to/simaptic-ce scripts/test.sh --runslow
```

`SIMAPTIC_CE` points at a simaptic-ce core checkout (branch `main`); the pack's tests
import it and reuse its fixtures. Verified against Simaptic CE core providing the
server tool runner and isolated tool environments (`toolrunnerv2`,
`BasePlugin.run_tool`, `BasePlugin.tool_executable`).
