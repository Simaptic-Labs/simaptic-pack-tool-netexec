# simaptic-pack-tool-netexec

An Empire tool plugin that runs **NetExec (`nxc`) on the Empire server**,
forcing its traffic through a chosen agent's inline SOCKS v2 proxy, and
auto-ingests the credentials it finds into Empire's credential store.

Requires **Empire 8.0.0 or later** (the server tool runner and isolated tool
environments). On an older core the plugin refuses to load with a clear
message.

## Isolated environment

NetExec and its dependencies are **not** added to Empire's own environment.
The plugin declares a `tool_environment` in its manifest (a pinned `netexec`
with the `nxc` entrypoint); Empire provisions it into a dedicated virtualenv
under its data directory on load, and the plugin resolves `nxc` from there. If
provisioning fails the plugin stays loaded but execution-disabled, and the
admin plugin reload retries it.

## Prerequisites (on the server)

- `proxychains4` (proxychains-ng) — NetExec's TCP traffic is wrapped through
  it to reach the agent's SOCKS proxy.

(`netexec` itself is installed into the isolated environment, not by the
operator.)

## What it does

`execute` builds an `nxc <protocol> <target> [-u ...] [-p ...] [extra...]`
command and runs it through the agent's SOCKS proxy. Running a network tool on
the server is an **admin-only** action: the plugin sets `privileged_execution`,
so both execute and stop require an admin user.

### Options

| Option | Meaning |
| --- | --- |
| `Agent` | Agent whose SOCKS proxy the run routes through (name or session ID). |
| `Protocol` | NetExec protocol: `smb`, `winrm`, `ldap`, `mssql`, `ssh`, … |
| `Target` | Target host/CIDR/range. |
| `Username` / `Password` | Credentials to test (use `-H` in ExtraArgs for a hash). |
| `ExtraArgs` | Extra nxc flags, shell-tokenised (`--sam`, `--shares`, `-M ...`). |

### Credential ingestion

The run is parsed by a **named** credential parser (`tool-netexec`), registered
by this plugin and named on each run — detection is never auto-run, so this
parser only ever sees this plugin's output. It reads the **target host** from
NetExec's `PROTO HOST PORT NAME` line prefix, so every credential is tied to
the host it came from, and parses successful-auth plaintext (`[+] domain\user:
password`), SAM/NTDS NTLM dumps (`user:rid:lm:nt:::`), and cached-domain `$DCC2$`
hashes. A line whose prefix cannot be read is skipped and logged, never
ingested against a blank or wrong host.

### Caveats

- **Use IP targets** unless the agent does DNS over SOCKS.
- **ExtraArgs runs with the server process's privileges**: it is tokenised
  without a shell, but nxc's own flags (modules, output paths) act on the
  server. This is why the plugin is admin-only.

## Development

```bash
EMPIRE=/path/to/Empire scripts/test.sh --runslow
```

`EMPIRE` is an Empire core checkout (branch/tag `v8`); the pack's tests import
it and reuse its fixtures. Verified against Empire core providing the server
tool runner, `BasePlugin.run_tool`/`tool_executable`, and the `tool_environment`
provisioning mechanism.
