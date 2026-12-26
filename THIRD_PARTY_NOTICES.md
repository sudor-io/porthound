# Third-party notices

## Libraries

PortHound uses Rust libraries under permissive licences, mostly MIT and Apache-2.0.
`Cargo.lock` lists the exact versions. To see each licence:

```sh
cargo install cargo-license && cargo license
```

## Port scanners

PortHound can start these programs if you have installed them, and reads what they print. It
does not include or change them. Each has its own licence:

- [RustScan](https://github.com/bee-san/RustScan): GPL-3.0
- [Naabu](https://github.com/projectdiscovery/naabu): MIT
- [Nmap](https://nmap.org): Nmap Public Source License
- [Masscan](https://github.com/robertdavidgraham/masscan): AGPL-3.0

## Data

PortHound ships no vulnerability data. `porthound db update` downloads it from these
sources, each under its own terms:

- National Vulnerability Database (NVD). This product uses the NVD API but is not endorsed
  or certified by the NVD.
- CISA Known Exploited Vulnerabilities catalog
- EPSS, by FIRST
- OSV exports, with advisories from the Linux distributions
- Microsoft Security Response Center update guide

## Methods

The choice of checks was informed by public documentation, including HackTricks. No text,
probes or scripts were copied from HackTricks, Nmap, Nessus or OpenVAS.

Product names and trademarks belong to their owners.
