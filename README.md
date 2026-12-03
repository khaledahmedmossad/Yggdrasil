# Yggdrasil — DelegationFlow

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-0.3.0-blue.svg)](CHANGELOG.md)
[![CI](https://github.com/khaledahmedmossad/Yggdrasil/actions/workflows/ci.yml/badge.svg)](https://github.com/khaledahmedmossad/Yggdrasil/actions/workflows/ci.yml)
[![Tests](https://img.shields.io/badge/tests-pytest-green.svg)](tests/)

**Find risky Active Directory delegation before an attacker does.**

Yggdrasil is the repository that hosts **DelegationFlow** — a cross-platform
Python CLI for Active Directory delegation assessment. In seconds it finds
accounts configured for Unconstrained Delegation, maps constrained and
resource-based constrained delegation, correlates BloodHound ACL edges
offline, and produces JSON and standalone HTML reports you can hand to a
defender.

> **Read-only by default.** The `check`, `enumerate`, `assess`,
> `full-audit`, `bloodhound`, and `acl` commands only read the directory.
> Nothing is modified. A separate, opt-in `exploit` command exists for an
> **authorized lab only** — see [Security](#security) and
> [docs/SECURITY.md](docs/SECURITY.md).

---

## Why DelegationFlow?

Unconstrained Delegation is one of the oldest, highest-impact AD
misconfigurations: any service running as such an account can capture
forwarded Kerberos tickets — including a domain controller's — and reuse
them. It is easy to configure by accident and hard to spot by eye.

DelegationFlow answers, in one command:

- **Which accounts have Unconstrained Delegation?** (`TRUSTED_FOR_DELEGATION`)
- **Which accounts can delegate to what?** Constrained delegation
  (`msDS-AllowedToDelegateTo`) and RBCD
  (`msDS-AllowedToActOnBehalfOfOtherIdentity`).
- **Who can take over those accounts?** Offline BloodHound ACL-edge
  correlation for GenericWrite, GenericAll, WriteDacl, WriteOwner,
  AddMember, and WriteSPN.
- **What protects the domain?** Domain-controller inventory and Protected
  Users group context.
- **What do I tell the blue team?** Severity-rated findings with evidence
  and remediation advice, as JSON and HTML.

## Demo

```text
$ delegationflow full-audit \
    --server dc01.example.local \
    --base-dn "DC=example,DC=local" \
    --username 'EXAMPLE\analyst'

✓ LDAP bind successful — dc01.example.local:389
✓ 2 accounts with Unconstrained Delegation
  • svc-backup        CN=svc-backup,OU=Service Accounts,…  SPNs: CIFS/files01
  • SQL-SVC           CN=SQL-SVC,OU=Service Accounts,…     SPNs: MSSQLSvc/db01
⚠ DF-UNCONSTRAINED-0001  [HIGH]  Unconstrained Delegation enabled
    Recommendation: remove TRUSTED_FOR_DELEGATION unless the service
    genuinely requires it; prefer constrained delegation to named SPNs.

JSON: delegationflow-full-audit.json   HTML: delegationflow-full-audit.html
```

*(Example output with illustrative names — your results will reflect your
own directory.)*

## Quick start

Requires Python 3.11+ and network reachability to a domain controller.
macOS and Linux are supported.

```bash
git clone https://github.com/khaledahmedmossad/Yggdrasil.git
cd Yggdrasil

python3 -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
pip install -e ".[dev]"
```

Check the connection, then run a full read-only audit:

```bash
delegationflow check \
  --server dc01.example.local \
  --base-dn "DC=example,DC=local" \
  --username "EXAMPLE\\analyst"

delegationflow full-audit \
  --server dc01.example.local \
  --base-dn "DC=example,DC=local" \
  --username 'EXAMPLE\analyst' \
  --output full-audit.json \
  --html full-audit.html
```

The tool prompts for a password if one is not supplied through the
supported environment variable:

```bash
export DELEGATIONFLOW_PASSWORD='your-password'
delegationflow assess \
  --server dc01.example.local \
  --base-dn "DC=example,DC=local" \
  --username 'EXAMPLE\analyst' \
  --output assessment.json \
  --html assessment.html
unset DELEGATIONFLOW_PASSWORD
```

For LDAPS:

```bash
delegationflow assess \
  --server dc01.example.local --port 636 --use-ssl \
  --base-dn "DC=example,DC=local" \
  --username 'EXAMPLE\analyst'
```

Analyse a BloodHound export offline — no LDAP bind needed:

```bash
delegationflow bloodhound \
  --directory ./bloodhound-export \
  --output acl-analysis.json \
  --graph candidate-paths.mmd
```

Use `delegationflow --help` for all commands and options. A sample
configuration file is provided at
[`examples/config.example.yaml`](examples/config.example.yaml);
configuration files must not contain passwords.

## Features

| Area | What it does |
| --- | --- |
| Unconstrained delegation | LDAP discovery of user and computer objects with `TRUSTED_FOR_DELEGATION` (`0x80000`) |
| Constrained delegation | Discovery through `msDS-AllowedToDelegateTo` |
| RBCD | Discovery through `msDS-AllowedToActOnBehalfOfOtherIdentity` (descriptor presence) |
| Domain context | Domain-controller discovery and Protected Users group membership |
| BloodHound (offline) | ACL-edge analysis for GenericWrite, GenericAll, WriteDacl, WriteOwner, AddMember, WriteSPN, with Mermaid candidate-path graphs |
| SPNs | SPN collection and lightweight analysis |
| Reporting | Severity, evidence, and recommendations; Rich terminal output, JSON export, standalone HTML reports |
| LDAP | Paged searches, explicit connection/error handling, LDAPS with certificate validation |

See [docs/FEATURES.md](docs/FEATURES.md) for the full feature guide.

## Architecture

```text
delegationflow/
├── cli.py                  # Typer CLI: check / enumerate / assess / full-audit /
│                           #   bloodhound / acl / exploit / version
├── core/                   # config, models, exceptions, logging
├── integrations/
│   └── ldap_client.py      # LDAP operations, isolated from the CLI
├── modules/
│   ├── enumeration.py      # read-only unconstrained-delegation discovery
│   ├── assessment.py       # deterministic finding rules
│   ├── delegation_modes.py # constrained / RBCD / DC / Protected Users
│   ├── bloodhound.py       # offline BloodHound JSON ACL analysis
│   └── acl.py              # target DACL audit
├── exploit/                # opt-in authorized-lab chain only (see below)
└── output/
    ├── render.py           # Rich terminal + JSON output
    └── html.py             # standalone HTML reports
```

Design principles:

- **LDAP is isolated** in `integrations/ldap_client.py`; enumeration is
  read-only and uses the AD matching rule in `modules/enumeration.py`.
- **Assessment rules are deterministic** and do not claim exploitability —
  a configuration finding is not proof of an exploitable path.
- **Output renderers never receive or store bind credentials.**
- **The exploit chain is a separate command**, so a read-only assessment
  can never accidentally modify the directory.

## The exploit command (authorized lab only)

> ⚠️ **Only use `exploit` against systems you own or are explicitly
> authorized to test.** It writes an ADIDNS record and an SPN, coerces
> authentication, captures a delegated ticket, performs DCSync, and reads
> a remote file. Use `--cleanup` to remove the SPN and DNS record it
> created.

```bash
export DELEGATIONFLOW_PASSWORD='<account password>'
delegationflow exploit \
  --server dc01.lab.local \
  --base-dn 'DC=lab,DC=local' \
  --username 'LAB\analyst' \
  --target-account someuser \
  --target-password 'someuser-password' \
  --attacker-host roguecomputer \
  --loot-dir ./loot \
  --flag-path 'C:\flags\target-flag.txt' \
  --cleanup
unset DELEGATIONFLOW_PASSWORD
```

Install the optional extras first: `pip install -e ".[dev,exploit]"`.
The full lab workflow is documented in
[docs/LAB-WORKFLOW.md](docs/LAB-WORKFLOW.md).

## How it compares

| Tool | Delegation focus | Offline BloodHound ACL correlation | HTML report | Built-in lab exploit chain |
| --- | --- | --- | --- | --- |
| **DelegationFlow** | ✅ Unconstrained / constrained / RBCD | ✅ | ✅ | ✅ (opt-in, lab only) |
| Generic LDAP browsers | Manual queries | ❌ | ❌ | ❌ |
| BloodHound alone | Graph-first, needs a collector | ✅ (its own graph) | ❌ | ❌ |

DelegationFlow is intentionally narrow: it does one assessment well,
from the command line, with evidence you can file.

## What is detected?

The assessment searches for directory objects whose
`userAccountControl` contains `TRUSTED_FOR_DELEGATION`
(`0x80000` / `524288`). It records object class, account name, DN, UAC
value, enabled state when available, and SPNs.

It currently flags:

- Unconstrained Delegation enabled on an account.
- A service principal name present on a delegation-enabled account.
- A delegation-enabled account with no SPN (informational context; not
  itself proof of exploitability).

These are configuration findings, not proof that an attack path is
exploitable. The read-only commands do not attempt exploitation.

## Security and limitations

- The `check`, `enumerate`, `assess`, `full-audit`, `bloodhound`, and
  `acl` commands use read-only LDAP operations only.
- The `exploit` command performs ADIDNS/SPN writes, authentication
  coercion, delegated-TGT capture, DCSync, and remote file reads. Use it
  only in an authorized lab.
- BloodHound ACL analysis is offline and depends on the completeness and
  schema of the supplied export. A write edge is not proof of effective
  access or exploitability.
- The LDAP full audit reports whether an RBCD descriptor is present; it
  does not yet decode the descriptor into effective trustees.
- Passwords are never written to configuration or JSON output. The
  `exploit` JSON result does contain the captured ticket path, the
  DCSynced NTLM hash, and the flag, so protect that file as sensitive
  evidence.
- Use least-privileged, authorized directory credentials. Prefer LDAPS
  with certificate validation.
- `check` verifies LDAP connectivity and bind; it does not guarantee
  every query is authorized.

See [SECURITY.md](SECURITY.md) and [docs/SECURITY.md](docs/SECURITY.md).
To report a vulnerability, use GitHub's private vulnerability reporting
for this repository — do not open a public issue.

## FAQ

**Is this safe to run against production AD?**
The read-only commands only perform LDAP searches with the credentials
you supply. They do not modify objects. As with any assessment tool,
use a least-privileged account, get authorization first, and validate
in a lab before relying on results.

**Does it need domain-admin rights?**
No. It needs an account authorized to perform directory reads for the
search base you give it.

**Why is the repo called Yggdrasil and the tool DelegationFlow?**
Yggdrasil is the repository/project name; DelegationFlow is the CLI
inside it (the installable package is `delegationflow`, version 0.3.0).

**Does the BloodHound command need a live domain?**
No — it reads an extracted BloodHound JSON export offline.

**Where do I start if I just want the findings?**
`delegationflow full-audit` — one command, JSON + HTML evidence.

## Roadmap

- [ ] Real screenshot / asciinema demo of a `full-audit` run
- [ ] RBCD descriptor decoding into effective trustees
- [ ] Recursive / nested Protected Users group expansion
- [ ] PyPI release of `delegationflow`
- [ ] SARIF output for CI / SIEM ingestion
- [ ] More BloodHound export-format coverage

Ideas and pull requests are welcome — see
[CONTRIBUTING.md](CONTRIBUTING.md).

## Development

```bash
pip install -e ".[dev]"
pytest
```

See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) and
[CONTRIBUTING.md](CONTRIBUTING.md).

## Contributing

Contributions are welcome. Please read
[CONTRIBUTING.md](CONTRIBUTING.md), open an issue first for larger
changes, and keep the read-only assessment commands read-only.

## License

MIT. See [LICENSE](LICENSE).
