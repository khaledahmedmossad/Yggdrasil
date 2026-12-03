# Security Policy

## Scope

DelegationFlow's assessment commands (`check`, `enumerate`, `assess`,
`full-audit`, `bloodhound`, `acl`) are designed as a read-only utility.
The separate `exploit` command is an opt-in, write-capable workflow
for an **authorized lab only**. See [docs/SECURITY.md](docs/SECURITY.md)
for the detailed security notes.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.3.x | ✅ |
| < 0.3.0 | ❌ |

## Reporting a vulnerability

**Do not open a public issue.** Please report security issues privately
using GitHub's private vulnerability reporting for this repository
(Security tab → "Report a vulnerability").

Include, where possible:

- A description of the issue and its impact.
- Steps to reproduce, without live credentials, hashes, or tickets.
- The version affected.

The maintainer will acknowledge the report and coordinate a fix and
disclosure. Please allow time for a fix before any public disclosure.

## Safe use

- Use DelegationFlow only against domains you own or are explicitly
  authorized to assess.
- Use a least-privileged account with directory read permissions.
- Prefer LDAPS with certificate validation where supported.
- Do not place passwords in YAML files, command-line arguments, shell
  history, or issue reports.
- Treat JSON/HTML output as potentially sensitive directory data.
- The `exploit` command performs DNS/SPN writes, coercion, ticket
  capture, DCSync, and remote file reads — authorized lab only, and
  prefer `--cleanup`.
