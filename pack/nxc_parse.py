"""Pure helpers for the NetExec tool plugin: building the nxc argv and parsing
credentials out of nxc output. No Simaptic imports beyond the credential DTO, so
the logic can be unit-tested directly.

NetExec prefixes every line with its protocol table columns:

    PROTO  HOST  PORT  NAME  <status/payload>

The host is read from that prefix, so a credential is always tied to the host
it came from. A line whose prefix does not parse yields a blank host, and such
a line is skipped and logged rather than ingested against the wrong host.
"""

import logging
import re
import shlex

from simaptic.server.api.v2.credential.credential_dto import CredentialPostRequest

log = logging.getLogger(__name__)


class NxcOptionError(Exception):
    """A supplied NetExec option was invalid."""


# PROTO  HOST  PORT  NAME  rest...  — columns are whitespace-separated and the
# rest (status line / dumped payload) follows the 4th column.
_PREFIX = re.compile(
    r"^(?P<proto>\S+)\s+(?P<host>\S+)\s+(?P<port>\d+)\s+(?P<name>\S+)\s+(?P<rest>.*)$"
)

# [+] [DOMAIN\]user:password   (optionally trailed by " (Pwn3d!)"). The domain
# is optional: AD protocols print `domain\user`, others (ssh/ftp/…) just `user`.
_AUTH_OK = re.compile(
    r"\[\+\]\s+(?:(?P<domain>[^\\/\s:]+)[\\/])?(?P<user>[^:\s]+):(?P<pw>.*?)"
    r"(?:\s+\(Pwn3d!\))?\s*$"
)

# NTLM dump row: [DOMAIN\]user:rid:lmhash:nthash:::   (SAM is local/unqualified;
# NTDS and machine accounts are domain-qualified).
_NTLM_HASH = re.compile(
    r"^(?:(?P<domain>[^:\\/\s]+)[\\/])?(?P<user>[^:\\/]+):(?P<rid>\d+):"
    r"(?P<lm>[0-9a-fA-F]{32}):(?P<nt>[0-9a-fA-F]{32}):::"
)

# Domain cached creds (DCC2) from --lsa: DOMAIN/user:$DCC2$...
_DCC2 = re.compile(
    r"^(?P<domain>[^\\/\s]+)[\\/](?P<user>[^:\s]+):(?P<hash>\$DCC2\$\S+)\s*$"
)

# An NT hash on its own, or lmhash:nthash — what nxc echoes in the credential
# position when the operator authenticated with a hash (-H) rather than a word.
_HASH_VALUE = re.compile(r"^[0-9a-fA-F]{32}(?::[0-9a-fA-F]{32})?$")


def build_nxc_argv(
    protocol: str,
    target: str,
    *,
    username: str = "",
    password: str = "",
    extra_args: str = "",
) -> list[str]:
    """Build the nxc argv (without the executable): ``<protocol> <target>
    [-u user] [-p password] [extra...]``. ``extra_args`` is tokenised with
    ``shlex``."""
    if not protocol.strip():
        raise NxcOptionError("a protocol is required")
    if not target.strip():
        raise NxcOptionError("a target is required")
    argv = [protocol.strip(), target.strip()]
    if username:
        argv += ["-u", username]
    if password:
        argv += ["-p", password]
    if extra_args.strip():
        try:
            argv += shlex.split(extra_args)
        except ValueError as e:
            raise NxcOptionError(f"could not parse extra args: {e}") from e
    return argv


def _credential_from_rest(host: str, rest: str) -> CredentialPostRequest | None:
    if m := _AUTH_OK.search(rest):
        pw = m["pw"]
        return CredentialPostRequest(
            credtype="hash" if _HASH_VALUE.match(pw) else "plaintext",
            domain=m["domain"] or "",
            username=m["user"],
            password=pw,
            host=host,
        )
    if m := _NTLM_HASH.match(rest):
        return CredentialPostRequest(
            credtype="hash",
            domain=m["domain"] or "",
            username=m["user"],
            password=f"{m['lm']}:{m['nt']}",
            host=host,
        )
    if m := _DCC2.match(rest):
        return CredentialPostRequest(
            credtype="hash",
            domain=m["domain"],
            username=m["user"],
            password=m["hash"],
            host=host,
        )
    return None


def extract_credentials(output: str) -> list[CredentialPostRequest]:
    """Parse NetExec output into credentials, each tied to the host from its
    line prefix. Lines that are not credentials, or whose prefix (and so host)
    cannot be read, are skipped."""
    creds: list[CredentialPostRequest] = []
    for line in output.splitlines():
        prefix = _PREFIX.match(line.strip())
        if not prefix:
            continue
        host = prefix["host"]
        if not host:
            log.debug("nxc line has no host, skipping: %r", line)
            continue
        cred = _credential_from_rest(host, prefix["rest"])
        if cred is not None:
            creds.append(cred)
    return creds
