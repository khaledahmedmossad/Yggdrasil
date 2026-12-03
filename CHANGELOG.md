# Changelog

All notable changes to DelegationFlow (hosted in the Yggdrasil
repository) are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.3.0] — 2026-11-25

Initial public release.

### Added

- Read-only LDAP discovery of Unconstrained Delegation
  (`TRUSTED_FOR_DELEGATION`), with SPN collection.
- Constrained delegation discovery (`msDS-AllowedToDelegateTo`) and
  RBCD descriptor-presence discovery
  (`msDS-AllowedToActOnBehalfOfOtherIdentity`).
- `full-audit`: delegation modes, domain-controller inventory, and
  Protected Users group context in one read-only run.
- Offline BloodHound JSON ACL-edge analysis (GenericWrite, GenericAll,
  WriteDacl, WriteOwner, AddMember, WriteSPN) with Mermaid graph export.
- `acl`: read a target DACL and identify allow ACEs for a principal.
- JSON export and standalone HTML reports (`--output` / `--html`).
- Opt-in `exploit` command for an authorized lab: ADIDNS/SPN writes,
  printer coercion, delegated-TGT capture, DCSync, and flag retrieval,
  with `--cleanup`.
- Example configuration at `examples/config.example.yaml`.
- Documentation: `docs/FEATURES.md`, `docs/DEVELOPMENT.md`,
  `docs/LAB-WORKFLOW.md`, `docs/SECURITY.md`.

### Security

- Read-only assessment commands perform no directory modifications,
  coercion, ticket extraction, or credential dumping.
- Passwords are never written to configuration or JSON output; the
  `exploit` JSON result contains sensitive evidence (ticket path,
  DCSynced hash, flag) and must be protected.
