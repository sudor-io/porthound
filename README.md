<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
    <img src="assets/logo-light.png" alt="PortHound" width="560">
  </picture>
</p>

<p align="center">Open-source network vulnerability scanner, written in Rust.</p>

<p align="center">
  <a href="https://github.com/sudor-io/porthound/actions/workflows/ci.yml"><img src="https://github.com/sudor-io/porthound/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <img src="https://img.shields.io/badge/Rust-stable-orange?logo=rust" alt="Rust stable">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT licence"></a>
  <img src="https://img.shields.io/badge/status-early%20version-informational" alt="Early version">
</p>

PortHound takes the open ports that a port scanner such as RustScan found, works out what is
really running on each one, and reports what is wrong: exposure, misconfiguration,
information leaks and known CVEs. With a login it also looks inside the machine for
missing updates and unsafe settings.

It does not scan for ports itself, but it can start a port scanner that you have
installed. It does not exploit anything.

> **Use it only on systems you own or have written permission to test.**

## Install

Download the ready-made program for Linux. It works on any distribution and needs nothing
else installed. On ARM, replace `x86_64` with `aarch64`.

```bash
curl -fLO https://github.com/sudor-io/porthound/releases/latest/download/porthound-x86_64-linux.tar.gz
```

```bash
curl -fL https://github.com/sudor-io/porthound/releases/latest/download/porthound-x86_64-linux.tar.gz.sha256 | sha256sum -c
```

```bash
tar xzf porthound-x86_64-linux.tar.gz && sudo install porthound-x86_64-linux/porthound /usr/local/bin/
```

Or build it yourself with a current stable [Rust](https://rustup.rs) and a C compiler:

```bash
git clone https://github.com/sudor-io/porthound.git && cd porthound && cargo install --path . --locked
```

Then download the CVE data. This takes about ten minutes. Without it, CVE matching is
skipped and the report says so.

```bash
porthound db update
```

## Scan

Give only a host, and PortHound asks which port scanner should find the open ports:

```bash
porthound scan 10.0.0.5
```

It looks for [RustScan](https://github.com/bee-san/RustScan),
[Naabu](https://github.com/projectdiscovery/naabu), [Nmap](https://nmap.org) and
[Masscan](https://github.com/robertdavidgraham/masscan) on your machine. We recommend
RustScan, because it is the fastest; PortHound can install it with cargo or Homebrew. You
can also type the ports yourself. In a script, where nobody can answer, it uses the first
one it finds in that order; choose with `--port-scanner nmap`. All TCP ports are searched.
UDP ports are not, so give those yourself.

With ports, or with the output of any of these programs, it starts at once:

```bash
rustscan -a 10.0.0.5 -g | porthound scan -i -
```

```bash
porthound scan -i nmap.xml -f html -o report.html
```

```bash
porthound scan 10.0.0.5:22,445,3389 10.0.0.9:161/udp
```

Sample output, shortened:

```text
PortHound 0.1.0: 3 ports, 1 critical, 1 high, 3 medium, 3 info

SERVICES
  10.0.0.2 21/tcp         ftp vsftpd 3.0.5
  10.0.0.2 6379/tcp       redis Redis 8.0.2
  10.0.0.4 389/tcp        ldap Active Directory

FINDINGS
  [CRITICAL] Redis answers without a login
      where:    10.0.0.2 6379/tcp
      check:    redis-no-auth (confirmed)
      evidence: redis.no_auth = true
      evidence: redis.os = Linux 6.12.117+deb13-amd64 x86_64
      evidence: service.version = 8.0.2
      fix:      Require a login, and limit which machines can connect.

  [HIGH] Redis 8.0.2 may be affected by 9 known vulnerabilities
      where:    10.0.0.2 6379/tcp
      check:    cve-match (possible)
      evidence: known_exploited = 0
      evidence: product = Redis
      evidence: version = 8.0.2
      cves:     CVE-2025-49844, CVE-2025-32023, CVE-2026-25243, CVE-2026-23631, CVE-2025-46817 and 4 more
      fix:      Update Redis to the newest supported version, or confirm that the installed package already has the fixes.

  [MEDIUM] FTP allows anonymous login
      where:    10.0.0.2 21/tcp
      check:    ftp-anonymous (confirmed)
      evidence: ftp.anonymous = true
      evidence: ftp.system = 215 UNIX Type: L8
      fix:      Turn off anonymous login unless the files are meant to be public.

  [MEDIUM] FTP does not offer encryption
      where:    10.0.0.2 21/tcp
      check:    ftp-no-tls (confirmed)
      evidence: ftp.tls = false
      fix:      Use SFTP, or turn on FTPS.
```

## Scan with a login

This is the most reliable way to find missing updates. It works for Linux over SSH, for
Windows and for Active Directory.

```bash
porthound db update --system debian:12 --system windows
```

```bash
porthound scan -i ports.txt --credentials creds.yaml
```

[docs/LOGIN.md](docs/LOGIN.md) shows the credentials file, the rights each login needs and
how logins are protected.

## What it covers

| Area | Services |
|---|---|
| Windows | SMB, LDAP and Active Directory, RDP, MSRPC, NetBIOS, Kerberos, WinRM |
| Databases | SQL Server, MySQL, MariaDB, PostgreSQL, Oracle, Redis, MongoDB, Elasticsearch, CouchDB, Memcached |
| Access and files | SSH, FTP, Telnet, VNC, X11, NFS, rsync |
| Infrastructure | DNS, SMTP, IMAP, POP3, SNMP, IPMI, Docker, MQTT, RPC |
| Encryption | TLS on any of them, including STARTTLS |
| Inside Linux | Missing updates for Debian, Ubuntu, RHEL, Rocky, AlmaLinux, Alpine and openSUSE Leap; unsafe settings |
| Inside Windows | Missing monthly updates, outdated programs, unsafe settings, Active Directory problems |
| Whole network | Shared keys, unsigned SMB, default logins, clear-text logins, mixed versions |

[docs/CHECKS.md](docs/CHECKS.md) lists every check. Web servers are identified and
checked for logins over plain HTTP, but not tested further. Use a web scanner such as [Vane](https://github.com/sudor-io/vane) for those.

## Options

| Option | Meaning |
|---|---|
| `-f text\|json\|html\|sarif` | Report format |
| `--credentials FILE` | Log in and check inside the machines |
| `--intrusive` | Also try well-known default passwords, at most three for each service |
| `--external` | Treat private addresses as if they were on the internet |
| `--exclude 10.0.0.1,10.1.0.0/16` | Never contact these |
| `--templates DIR` | Add your own checks |
| `--only ID,ID` | Run only these checks |
| `--fail-on high` | Exit with code 2 when something this severe is found |
| `--no-banner` | Do not show the logo. It never appears in piped output. |

`porthound scan --help` lists the rest. `porthound diff old.json new.json` compares two
reports.

## Reading the results

- **Confirmed:** the check tested the problem itself.
- **Likely:** strong evidence, such as the version of an installed program.
- **Possible:** based only on a version that the service shows. Linux distributions fix
  flaws without changing that version, so a login gives a better answer.
- **Not known:** a check that got no clear answer is listed. It never counts as secure.

## Add your own checks

Checks are YAML files and need no rebuild. See [docs/TEMPLATES.md](docs/TEMPLATES.md) and
the [examples](templates/examples). To send checks to many users, publish a signed feed:
[docs/FEED.md](docs/FEED.md).

## Limits

PortHound is new. Know these before you rely on it:

- **Not tested on real Windows yet.** The Windows checks were tested against Samba, partly
  with a made-up registry.
- SQL Server, Oracle, MongoDB, Elasticsearch, Docker, WinRM, IPMI, Telnet and mountd were
  tested only against simulated replies. CouchDB, IMAP and POP3 were not tested against any
  server.
- No login over WinRM, to Windows servers that require SMB encryption, or to domains with
  NTLM turned off.
- No update data for SUSE Enterprise, Fedora, Oracle Linux, Amazon Linux or CentOS.
- CVE matching by version covers 70 products.
- UDP covers DNS, Kerberos, NTP, NetBIOS, SNMP, IPMI, SQL Server Browser and Memcached.
- Commercial scanners have far more checks.

## Documentation

| Document | Contents |
|---|---|
| [Checks](docs/CHECKS.md) | Everything PortHound looks for |
| [Scanning with a login](docs/LOGIN.md) | Credentials file, rights and protection |
| [Writing a template](docs/TEMPLATES.md) | The format for your own checks |
| [Template feed](docs/FEED.md) | Using and publishing signed checks |
| [Architecture](docs/ARCHITECTURE.md) | How a scan works, and the rules in the code |
| [Changelog](CHANGELOG.md) | What changed |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems in PortHound itself
privately, as described in [SECURITY.md](SECURITY.md).

## Licence

[MIT](LICENSE). Data sources and libraries: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
