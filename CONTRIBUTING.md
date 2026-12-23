# Contributing to PortHound

Thank you for your interest in improving PortHound. Contributions of bug reports,
documentation improvements, test fixtures, and focused code changes are welcome.

## Reporting issues

- Search existing GitHub issues before opening a new one.
- Use GitHub Issues for reproducible bugs and feature proposals.
- Do not include real credentials, session tokens, personal data, or private
  target details in issues, logs, screenshots, or attachments.
- Report security vulnerabilities in PortHound itself privately through the process
  in [`SECURITY.md`](SECURITY.md).

## Development setup

You need a current stable Rust toolchain. The lab also needs Docker and Python 3.

```sh
cargo build --release
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The GitHub Actions workflow runs these checks on pushes and pull requests.

The lab starts weak and hardened servers in containers and compares the results with the
exact list of expected findings. It has no connection to the outside and publishes no ports:

```sh
lab/up.sh && python3 lab/test.py; lab/down.sh
```

## Adding a check

Most checks are YAML templates and need no Rust. See
[docs/TEMPLATES.md](docs/TEMPLATES.md). Every template needs a test that fires and one
that stays silent.

## Coding rules

- All traffic goes through `src/net.rs`, which enforces scope and limits.
- A timeout or an unclear reply is *unknown*. It must never count as secure.
- Treat every reply as hostile: limit sizes and never trust lengths.
- Close a connection before opening the next one to the same host.
- Checks that guess passwords, write, or add load run only with `--intrusive`.
- Never put passwords or customer data in evidence, messages or tests.
- Do not copy probes or text from projects with an incompatible licence, such as Nmap.
- Update `docs/CHECKS.md` and `CHANGELOG.md` when behaviour changes.

## Pull requests

- Keep pull requests focused and describe the motivation, behavior changes,
  tests run, and any known limitations.
- Confirm that no unrelated generated files, databases, credentials, or local
  build artifacts are included.
- By submitting a contribution, you agree that it is your original work or is
  compatible with the repository's MIT license and that you have the right to
  submit it under that license.

## Code of conduct

Participation in this project is governed by
[`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
