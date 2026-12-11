import pytest
from tool_netexec_pack.nxc_parse import (
    NxcOptionError,
    build_nxc_argv,
    extract_credentials,
)

# --- build_nxc_argv ---------------------------------------------------------


def test_argv_protocol_and_target_first():
    argv = build_nxc_argv("smb", "10.0.0.5")
    assert argv == ["smb", "10.0.0.5"]


def test_argv_includes_user_and_password():
    argv = build_nxc_argv("smb", "10.0.0.5", username="admin", password="pw")
    assert argv == ["smb", "10.0.0.5", "-u", "admin", "-p", "pw"]


def test_argv_extra_args_shlex():
    argv = build_nxc_argv("smb", "10.0.0.5", extra_args="--sam --shares")
    assert argv[-2:] == ["--sam", "--shares"]


def test_argv_requires_protocol():
    with pytest.raises(NxcOptionError, match="protocol"):
        build_nxc_argv("", "10.0.0.5")


def test_argv_requires_target():
    with pytest.raises(NxcOptionError, match="target"):
        build_nxc_argv("smb", "  ")


def test_argv_rejects_unbalanced_extra_args():
    with pytest.raises(NxcOptionError, match="extra args"):
        build_nxc_argv("smb", "10.0.0.5", extra_args="--opt 'unterminated")


# --- extract_credentials ----------------------------------------------------

AUTH_OK = (
    "SMB  10.129.1.5  445  DC01  [*] Windows Server 2019 (domain:corp.local)\n"
    "SMB  10.129.1.5  445  DC01  [+] corp.local\\administrator:Passw0rd! (Pwn3d!)\n"
)

AUTH_FAIL = (
    "SMB  10.129.1.5  445  DC01  [-] corp.local\\bob:badpass STATUS_LOGON_FAILURE\n"
)

SAM_DUMP = (
    "SMB  10.129.1.5  445  DC01  [+] Dumping SAM hashes\n"
    "SMB  10.129.1.5  445  DC01  Administrator:500:aad3b435b51404eeaad3b435b51404ee:"
    "31d6cfe0d16ae931b73c59d7e0c089c0:::\n"
    "SMB  10.129.1.5  445  DC01  Guest:501:aad3b435b51404eeaad3b435b51404ee:"
    "31d6cfe0d16ae931b73c59d7e0c089c0:::\n"
)

LSA_DCC2 = (
    "SMB  10.129.1.5  445  DC01  CORP.LOCAL/svc_sql:$DCC2$10240#svc_sql#abc123def\n"
)

NO_PREFIX = "random banner text with no netexec prefix admin:pw\n"


def test_extracts_plaintext_auth_with_host_from_prefix():
    creds = extract_credentials(AUTH_OK)
    assert len(creds) == 1
    c = creds[0]
    assert (c.credtype, c.domain, c.username, c.password, c.host) == (
        "plaintext",
        "corp.local",
        "administrator",
        "Passw0rd!",
        "10.129.1.5",
    )


def test_extracts_sam_hashes():
    creds = extract_credentials(SAM_DUMP)
    assert len(creds) == 2
    admin = creds[0]
    assert admin.credtype == "hash"
    assert admin.username == "Administrator"
    assert admin.host == "10.129.1.5"
    assert admin.password.endswith("31d6cfe0d16ae931b73c59d7e0c089c0")


def test_extracts_dcc2_hash():
    creds = extract_credentials(LSA_DCC2)
    assert len(creds) == 1
    assert creds[0].credtype == "hash"
    assert creds[0].username == "svc_sql"
    assert creds[0].password.startswith("$DCC2$")
    assert creds[0].host == "10.129.1.5"


def test_failed_auth_is_not_ingested():
    assert extract_credentials(AUTH_FAIL) == []


def test_info_lines_are_not_ingested():
    info = "SMB  10.129.1.5  445  DC01  [*] Windows Server 2019 (signing:True)\n"
    assert extract_credentials(info) == []


def test_line_without_a_prefix_is_skipped_never_blank_host():
    assert extract_credentials(NO_PREFIX) == []


def test_every_credential_has_a_nonblank_host():
    creds = extract_credentials(AUTH_OK + SAM_DUMP + LSA_DCC2)
    assert creds
    assert all(c.host for c in creds)


# --- regression fixtures for domain-qualified / hash-auth / non-AD formats ---

NTDS_DOMAIN_DUMP = (
    "SMB  10.129.1.5  445  DC01  corp.local\\Administrator:500:"
    "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n"
    "SMB  10.129.1.5  445  DC01  CORP\\DC01$:1000:"
    "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n"
)

HASH_AUTH = (
    "SMB  10.129.1.5  445  DC01  [+] corp.local\\administrator:"
    "31d6cfe0d16ae931b73c59d7e0c089c0 (Pwn3d!)\n"
)

SSH_AUTH = "SSH  10.129.1.5  22  host  [+] root:toor\n"

IPV6_AUTH = "SMB  dead:beef::1  445  H  [+] corp\\user:Secret1!\n"

SWEEP = (
    "SMB  10.0.0.1  445  H1  [+] corp\\alice:PwA\n"
    "SMB  10.0.0.2  445  H2  [+] corp\\bob:PwB\n"
)


def test_ntds_dump_splits_domain_from_username():
    creds = extract_credentials(NTDS_DOMAIN_DUMP)
    assert len(creds) == 2
    admin, machine = creds
    assert (admin.domain, admin.username, admin.credtype) == (
        "corp.local",
        "Administrator",
        "hash",
    )
    assert (machine.domain, machine.username) == ("CORP", "DC01$")


def test_hash_based_auth_is_classified_as_hash():
    (c,) = extract_credentials(HASH_AUTH)
    assert c.credtype == "hash"
    assert c.username == "administrator"
    assert c.domain == "corp.local"
    assert c.password == "31d6cfe0d16ae931b73c59d7e0c089c0"


def test_non_ad_protocol_plaintext_is_ingested():
    (c,) = extract_credentials(SSH_AUTH)
    assert (c.credtype, c.domain, c.username, c.password, c.host) == (
        "plaintext",
        "",
        "root",
        "toor",
        "10.129.1.5",
    )


def test_ipv6_host_is_captured_and_does_not_corrupt_fields():
    (c,) = extract_credentials(IPV6_AUTH)
    assert c.host == "dead:beef::1"
    assert c.username == "user"
    assert c.password == "Secret1!"


def test_each_credential_binds_to_its_own_prefix_host():
    creds = extract_credentials(SWEEP)
    assert {(c.username, c.host) for c in creds} == {
        ("alice", "10.0.0.1"),
        ("bob", "10.0.0.2"),
    }
