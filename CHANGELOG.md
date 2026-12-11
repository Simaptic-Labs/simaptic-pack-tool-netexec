# Changelog

All notable changes to this pack are documented here.

## [1.0.0]

- Initial release: the `tool-netexec` plugin runs NetExec (`nxc`) on the
  Empire server through a chosen agent's SOCKS v2 proxy, from an isolated
  provisioned environment, admin-gated, and auto-ingests the credentials it
  parses (plaintext auth, SAM/NTDS NTLM dumps, cached-domain `$DCC2$` hashes),
  each tied to the target host from NetExec's line prefix.
