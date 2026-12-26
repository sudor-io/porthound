# Changelog

All notable changes to PortHound are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, anything may change.

## [Unreleased]

### Added

- `porthound scan 10.0.0.5` works without ports. PortHound looks for RustScan, Naabu, Nmap
  and Masscan on your machine, asks which one to use, and checks the ports it finds. It can
  also install RustScan, or take ports that you type. `--port-scanner` chooses without asking.
- `http-login-without-tls` reports a web login served over plain HTTP: a page with a
  password field, or basic authentication. It follows redirects on the same port only.
  Login forms that a script builds in the browser are not found.
- The report has a new section, "What the machines show": names, Windows version, domain,
  domain SID, site, certificate issuer, RPC services, web pages and logins, SMB signing and clock
  difference. The JSON report has the same in `machines`.
- RPC services are named, such as the print spooler or certificate services. New checks:
  `msrpc-print-spooler`, `msrpc-deployment-services` and `adcs-web-enrollment`.
- DNS is asked for the domains that other ports on the same machine reveal. This tests
  zone transfer without `--zone` and lists the domain controllers and their addresses,
  including IPv6.
- A note lists ports that RPC uses but that were not among the targets.
- Active Directory Web Services, RPC over HTTP and NetBIOS sessions are recognised.

### Fixed

- A web server that is slow to answer its first request, such as IIS, is asked again
  instead of being reported only as "tls".
- SQL Server 2016 to 2025 is now matched to known CVEs by build number. Before, no build
  ever matched, and the check looked clean. Run `porthound db update` to get the data.
  Until then, and for older releases, the report says the CVEs are not known.
- `porthound db update` no longer waits minutes for IPv6 addresses that lead nowhere, asks
  for several products at the same time, and keeps older data for a product that fails.
- RPC services on the network are no longer hidden by local ones in a long list.
- A DNS server that cannot reach the internet no longer makes the other DNS checks fail.
- Ports that Windows gives to RPC are recognised in much less time.
- TLS 1.3 is now listed among the TLS versions a server accepts.

## [0.1.0] - 2026-12-23

First public version. Ready-made downloads for Linux on Intel/AMD (`x86_64`) and ARM
(`aarch64`) need nothing else installed.

Not tested on real Windows yet. See
[Limits](https://github.com/sudor-io/porthound#limits) before you rely on it.

### Added

- Input from RustScan, Nmap, Masscan or a plain list.
- Service identification by reply, not port number, and TLS assessment.
- Checks for Windows, database, access, file and infrastructure services.
- Network-wide findings, such as shared keys and unsigned SMB.
- CVE matching with CISA KEV and EPSS data.
- Login scanning for Linux, Windows and Active Directory, with missing updates.
- YAML templates, and a signed feed to distribute them.
- Text, JSON, HTML and SARIF reports, and a comparison of two reports.

[Unreleased]: https://github.com/sudor-io/porthound/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/sudor-io/porthound/releases/tag/v0.1.0
