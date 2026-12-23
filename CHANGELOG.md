# Changelog

All notable changes to PortHound are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, anything may change.

## [Unreleased]

First public version.

### Added

- Input from RustScan, Nmap, Masscan or a plain list.
- Service identification by reply, not port number, and TLS assessment.
- Checks for Windows, database, access, file and infrastructure services.
- Network-wide findings, such as shared keys and unsigned SMB.
- CVE matching with CISA KEV and EPSS data.
- Login scanning for Linux, Windows and Active Directory, with missing updates.
- YAML templates, and a signed feed to distribute them.
- Text, JSON, HTML and SARIF reports, and a comparison of two reports.
