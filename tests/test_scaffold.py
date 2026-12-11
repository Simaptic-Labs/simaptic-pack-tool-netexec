from pathlib import Path

from empire.server.core.plugin_validation import validate_plugin_dir

PACK_DIR = Path(__file__).resolve().parent.parent / "pack"
REPO = PACK_DIR.parent


def test_manifest_validates():
    config = validate_plugin_dir(PACK_DIR)
    assert (config.name, config.main, config.plugin_api) == (
        "tool-netexec",
        "plugin.py",
        1,
    )


def test_manifest_declares_a_pinned_tool_environment():
    config = validate_plugin_dir(PACK_DIR)
    env = config.tool_environment
    assert env is not None
    assert env.entrypoints == ["nxc"]
    assert all("==" in req for req in env.requirements)
    assert any(req.startswith("netexec==") for req in env.requirements)


def test_empire_fixtures_reachable(main):
    assert main.listenersv2.get_active_listener_by_name("new-listener-1")


def test_readme_records_prerequisites():
    text = (REPO / "README.md").read_text()
    for needle in ("netexec", "proxychains", "8.0.0", "admin", "credential"):
        assert needle in text
