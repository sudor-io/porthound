# Architecture

```text
open ports -> scope -> identify -> TLS -> service module -> login -> templates -> CVEs
                                                                          |
                                      report <- network-wide findings <---+
```

1. **Scope.** Only addresses and ports in the input are contacted.
2. **Identify.** The service is recognised by its reply, not its port number. If nothing
   fits, the name is marked as a guess and no checks run on it.
3. **Service module.** Rust code speaks the protocol and records *facts*, such as
   `redis.auth_required`.
4. **Login.** Optional. It adds facts from inside the machine.
5. **Templates.** YAML files compare facts and create findings.
6. **CVEs.** Versions and installed packages are compared with local data.
7. **Network.** Facts from all hosts are compared with each other.

## Source code

| Path | Job |
|---|---|
| `src/input.rs` | Reads other scanners' output |
| `src/ports.rs` | Starts an installed port scanner for hosts given without ports |
| `src/net.rs` | The only code that opens connections; enforces scope and limits |
| `src/identify.rs`, `data/fingerprints.yaml` | Recognise services |
| `src/proto/` | One client for each protocol |
| `src/tlscheck.rs` | TLS versions, ciphers and certificates |
| `src/template.rs`, `templates/builtin/` | Template engine and built-in checks |
| `src/login.rs`, `src/creds.rs` | Checks after a login, and credentials |
| `src/vulndb.rs`, `src/advisory.rs` | CVE and update data |
| `src/correlate.rs` | Network-wide findings |
| `src/feed.rs` | Signed template feed |
| `src/report.rs` | Text, JSON, HTML and SARIF |
| `lab/` | Test servers in containers |

## Rules

- A missing fact means *unknown*, never *secure*.
- Every reply may be hostile. Sizes and lengths are always checked.
- At most one open connection per service check, so a server that allows only one never
  locks up a scan.
- Passwords never reach templates, messages or reports.
