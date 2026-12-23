from types import SimpleNamespace

import pytest
from simaptic.server.core.exceptions import PluginValidationException
from tool_netexec_pack import plugin as plugin_mod
from tool_netexec_pack.plugin import (
    CREDENTIAL_PARSER,
    Plugin,
    missing_core_features,
    parse_credentials,
)


@pytest.fixture(autouse=True)
def _socks_ok(monkeypatch):
    monkeypatch.setattr(plugin_mod, "beacon_supports_socks", lambda mm, lang: True)


def _bare_plugin(beacon=None):
    p = object.__new__(Plugin)
    found = (
        beacon if beacon is not None else SimpleNamespace(name="dc", language="python")
    )
    p.main_menu = SimpleNamespace(
        beaconsv2=SimpleNamespace(
            get_by_id=lambda db, v: found if v == "SESSION1" else None,
            get_by_name=lambda db, v: found if v == "dc" else None,
        )
    )
    p.nxc = "/envs/tool-netexec/bin/nxc"
    p.calls = []
    p.run_tool = lambda db, **kw: p.calls.append(kw) or SimpleNamespace(id=9)
    return p


def _opts(**over):
    base = {
        "Beacon": "dc",
        "Protocol": "smb",
        "Target": "10.0.0.5",
        "Username": "admin",
        "Password": "pw",
        "ExtraArgs": "",
    }
    base.update(over)
    return base


def test_privileged_execution_is_on():
    assert Plugin.privileged_execution is True


def test_execute_runs_the_isolated_binary_with_credential_ingest():
    p = _bare_plugin()
    result = p.execute(_opts(), db=None, user=None)
    assert "task 9" in result
    (kw,) = p.calls
    assert kw["executable"] == "/envs/tool-netexec/bin/nxc"
    assert kw["argv"][:2] == ["smb", "10.0.0.5"]
    assert kw["detect_credentials"] is True
    assert kw["credential_parser"] == CREDENTIAL_PARSER
    # Pin the keyword the core requires (regression to agent= would TypeError
    # against the real run_tool) and that the resolved beacon flows through.
    assert kw["beacon"].name == "dc"


def test_execute_rejects_unknown_beacon():
    p = _bare_plugin()
    with pytest.raises(PluginValidationException, match="no beacon"):
        p.execute(_opts(Beacon="ghost"), db=None, user=None)


def test_execute_rejects_beacon_without_socks(monkeypatch):
    monkeypatch.setattr(plugin_mod, "beacon_supports_socks", lambda mm, lang: False)
    p = _bare_plugin()
    with pytest.raises(PluginValidationException, match="SOCKS"):
        p.execute(_opts(), db=None, user=None)
    assert p.calls == []


def test_execute_rejects_missing_target():
    p = _bare_plugin()
    with pytest.raises(PluginValidationException, match="target"):
        p.execute(_opts(Target=""), db=None, user=None)
    assert p.calls == []


def test_on_load_registers_the_named_credential_parser():
    p = object.__new__(Plugin)
    registered = {}
    p.register_credential_parser = lambda name, fn: registered.update(name=name, fn=fn)
    p.run_tool = object()
    p.tool_executable = object()
    p.main_menu = SimpleNamespace(toolrunnerv2=object(), beaconsv2=object())
    Plugin.on_load(p, db=None)
    assert registered["name"] == CREDENTIAL_PARSER
    assert registered["fn"] is parse_credentials


def test_on_load_rejects_old_core():
    p = object.__new__(Plugin)
    p.main_menu = SimpleNamespace(beaconsv2=object())
    with pytest.raises(RuntimeError, match="requires Simaptic"):
        Plugin.on_load(p, db=None)


def test_parse_credentials_queues_extracted_creds():
    added = []
    ctx = SimpleNamespace(
        output="SMB  10.0.0.5  445  DC  [+] corp\\admin:pw (Pwn3d!)\n",
        add_credentials=added.extend,
    )
    parse_credentials(ctx)
    assert len(added) == 1
    assert added[0].host == "10.0.0.5"


def test_on_start_bails_when_execution_disabled():
    p = object.__new__(Plugin)
    p.execution_enabled = False
    p.tool_executable = lambda name: pytest.fail("must not resolve when disabled")
    Plugin.on_start(p, db=None)  # returns without raising / resolving


def test_feature_gate_lists_the_missing_runner_bits():
    stale = SimpleNamespace(main_menu=SimpleNamespace(beaconsv2=object()))
    missing = missing_core_features(stale)
    assert "run_tool" in missing
    assert "tool_executable" in missing
    assert "register_credential_parser" in missing


def test_execute_errors_cleanly_when_env_not_provisioned():
    p = _bare_plugin()
    p.nxc = None  # provisioning failed / on_start not run
    with pytest.raises(PluginValidationException, match="not provisioned"):
        p.execute(_opts(), db=None, user=None)
    assert p.calls == []
