# Changelog

All notable changes to PortHound are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, anything may change.

## [Unreleased]

### Fixed

- A web server that is slow to answer its first request, such as IIS, is asked again
  instead of being reported only as "tls".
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
