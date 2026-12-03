# Contributing to Yggdrasil / DelegationFlow

Thanks for helping improve DelegationFlow. This project is an
Active Directory delegation assessment CLI; the read-only assessment
commands must stay read-only, and the `exploit` command is only for an
authorized lab.

## How to contribute

1. **Open an issue first** for anything larger than a typo, so the
   design can be agreed before you write code.
2. Fork the repository and create a branch from `main`
   (`git checkout -b fix/short-description`).
3. Make focused changes with tests where behaviour changes.
4. Run the test suite: `pip install -e ".[dev]"` then `pytest`.
5. Open a pull request against `main` using the PR template, and
   describe what changed, why, and how you tested it.

## Ground rules

- **Read-only stays read-only.** The `check`, `enumerate`, `assess`,
  `full-audit`, `bloodhound`, and `acl` commands must not create DNS
  records, modify SPNs, coerce authentication, capture tickets, dump
  credentials, or perform DCSync.
- **Exploit changes stay in `delegationflow/exploit/`** and in the
  `exploit` command, with the authorized-lab warning kept prominent.
- **No secrets in code, tests, issues, or PRs.** No passwords, hashes,
  tickets, keytabs, or lab credentials. Use the example values in
  `examples/config.example.yaml` and the README.
- **Findings are configuration findings, not proof of exploitability.**
  Do not add wording that claims an attack path is exploitable without
  evidence.
- Keep output renderers free of credentials, and escape
  directory-derived text before rendering HTML.

## Development setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for design notes.

## Reporting security issues

Do **not** open a public issue for a vulnerability. Use GitHub's
private vulnerability reporting for this repository, or contact the
maintainer privately. See [SECURITY.md](SECURITY.md).
