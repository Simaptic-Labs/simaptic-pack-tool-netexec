# Changelog

All notable changes to this pack are documented here.

## [1.0.1]

- Fix tool-environment provisioning, which failed with "No matching
  distribution found for certipy-ad". NetExec's pinned commit (v1.5.1,
  `c7dc286`) depends on `certipy-ad` via an unpinned git URL, but that
  upstream repo has since renamed its package to `certipy-nxc`, so the URL no
  longer yields a `certipy-ad` distribution and the install cannot resolve.
  Bump the NetExec pin to a post-rename commit that depends on `certipy-nxc`
  from PyPI (and drops `oscrypto`). NetExec remains the sole requirement: its
  other transitive git-URL deps (`impacket`, `pynfsclient`) are unpinned in
  NetExec's own metadata and pip resolves them directly — a top-level pinned
  URL for the same package conflicts with NetExec's bare URL.

## [1.0.0]

- Initial release: the `tool-netexec` plugin runs NetExec (`nxc`) on the
  Empire server through a chosen agent's SOCKS v2 proxy, from an isolated
  provisioned environment, admin-gated, and auto-ingests the credentials it
  parses (plaintext auth, SAM/NTDS NTLM dumps, cached-domain `$DCC2$` hashes),
  each tied to the target host from NetExec's line prefix.
