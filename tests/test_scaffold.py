from pathlib import Path

from simaptic.server.core.plugin_validation import validate_plugin_dir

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
    # NetExec is not on PyPI: pinned to an immutable git commit SHA. It is the
    # sole requirement — its own transitive git-URL deps (impacket,
    # pynfsclient) are unpinned in NetExec's pyproject and pip honours those
    # directly; a top-level pinned URL for the same package would conflict with
    # NetExec's bare URL. Bumped off tag v1.5.1 (c7dc286), whose unpinned
    # certipy-ad URL now resolves to the renamed certipy-nxc and breaks the
    # install; this commit depends on certipy-nxc from PyPI instead.
    assert len(env.requirements) == 1
    (req,) = env.requirements
    assert req.startswith("netexec @ git+")
    assert req.rsplit("@", 1)[1] == "4e9ca08e89ac6b46fd7a08a055ace61283fca91f"


def test_simaptic_fixtures_reachable(main):
    assert main.listenersv2.get_active_listener_by_name("new-listener-1")


def test_readme_records_prerequisites():
    text = (REPO / "README.md").read_text()
    for needle in ("netexec", "proxychains", "8.0.0", "admin", "credential"):
        assert needle in text
