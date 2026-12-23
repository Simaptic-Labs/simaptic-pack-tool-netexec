from typing import override

from simaptic.server.core.beacon_types import beacon_supports_socks
from simaptic.server.core.exceptions import PluginValidationException
from simaptic.server.core.plugins import BasePlugin

from .nxc_parse import NxcOptionError, build_nxc_argv, extract_credentials

REQUIRED_SIMAPTIC = "8.0.0"

# The credential parser this plugin registers and names on its runs. Namespaced
# by the plugin so it never collides with another parser called "netexec".
CREDENTIAL_PARSER = "tool-netexec"

# Core features this plugin needs, as dotted attribute paths on the plugin.
# Checked by name so an older Simaptic CE (no server tool runner / isolated
# envs) fails to load with one clear message instead of an AttributeError later.
_REQUIRED_FEATURES = (
    "run_tool",
    "tool_executable",
    "register_credential_parser",
    "main_menu.toolrunnerv2",
    "main_menu.beaconsv2",
)


def missing_core_features(plugin) -> list[str]:
    missing = []
    for dotted in _REQUIRED_FEATURES:
        obj = plugin
        for part in dotted.split("."):
            obj = getattr(obj, part, None)
            if obj is None:
                missing.append(dotted)
                break
    return missing


def parse_credentials(ctx) -> None:
    """Credential parser entrypoint: queue the credentials found in the run's
    output onto the parser context."""
    ctx.add_credentials(extract_credentials(ctx.output))


class Plugin(BasePlugin):
    # Running a network tool on the server is an admin action; gate execute +
    # stop.
    privileged_execution = True

    # Absolute path to nxc in the isolated env, resolved in on_start once the
    # environment is provisioned. None until then.
    nxc: str | None = None

    @override
    def on_load(self, db):
        if missing := missing_core_features(self):
            raise RuntimeError(
                f"tool-netexec requires Simaptic CE {REQUIRED_SIMAPTIC} or later "
                f"(server tool runner + isolated tool environments); this "
                f"Simaptic CE is missing: {', '.join(missing)}"
            )
        self.register_credential_parser(CREDENTIAL_PARSER, parse_credentials)
        self.execution_options = {
            "Beacon": {
                "Description": "Beacon whose SOCKS proxy the run is routed "
                "through (name or session ID).",
                "Required": True,
                "Value": "",
            },
            "Protocol": {
                "Description": "NetExec protocol.",
                "Required": True,
                "Value": "smb",
                "SuggestedValues": [
                    "smb",
                    "winrm",
                    "ldap",
                    "mssql",
                    "ssh",
                    "ftp",
                    "rdp",
                    "wmi",
                    "vnc",
                ],
                "Strict": True,
            },
            "Target": {
                "Description": "Target host/CIDR/range. Use IPs unless the "
                "beacon does DNS over SOCKS.",
                "Required": True,
                "Value": "",
            },
            "Username": {
                "Description": "Username (or path handled via ExtraArgs).",
                "Required": False,
                "Value": "",
            },
            "Password": {
                "Description": "Password or NT hash (use -H in ExtraArgs for a hash).",
                "Required": False,
                "Value": "",
            },
            "ExtraArgs": {
                "Description": "Extra nxc flags, shell-tokenised (e.g. '--sam', "
                "'--shares', '-M spider_plus').",
                "Required": False,
                "Value": "",
            },
        }
        super().on_load(db)

    @override
    def on_start(self, db):
        # Resolve the isolated-env binary once the environment is provisioned.
        # If provisioning failed the plugin is loaded but execution-disabled;
        # bail rather than raise, so it stays loaded and a reload can retry.
        if not self.execution_enabled:
            return
        self.nxc = self.tool_executable("nxc")

    @override
    def execute(self, command, **kwargs):
        db = kwargs["db"]
        user = kwargs.get("user")

        if self.nxc is None:
            raise PluginValidationException(
                "the NetExec tool environment is not provisioned; reload the "
                "plugin to retry provisioning"
            )
        beacon = self._resolve_beacon(db, (command.get("Beacon") or "").strip())
        try:
            argv = build_nxc_argv(
                command.get("Protocol") or "",
                command.get("Target") or "",
                username=command.get("Username") or "",
                password=command.get("Password") or "",
                extra_args=command.get("ExtraArgs") or "",
            )
        except NxcOptionError as e:
            raise PluginValidationException(str(e)) from e

        task = self.run_tool(
            db,
            beacon=beacon,
            argv=argv,
            executable=self.nxc,
            user=user,
            task_name="netexec",
            detect_credentials=True,
            credential_parser=CREDENTIAL_PARSER,
        )
        return f"netexec started as task {task.id} on beacon {beacon.name}"

    def _resolve_beacon(self, db, value: str):
        if not value:
            raise PluginValidationException("a Beacon is required")
        beacons = self.main_menu.beaconsv2
        beacon = beacons.get_by_id(db, value) or beacons.get_by_name(db, value)
        if beacon is None:
            raise PluginValidationException(f"no beacon {value!r}")
        if not beacon_supports_socks(self.main_menu, beacon.language):
            raise PluginValidationException(
                f"beacon {value!r} (language {beacon.language!r}) has no inline "
                f"SOCKS proxy to route the run through"
            )
        return beacon
