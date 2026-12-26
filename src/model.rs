//! Shared types: targets, services, facts and findings.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, net::IpAddr};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

impl std::fmt::Display for Proto {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(if *self == Proto::Tcp { "tcp" } else { "udp" })
    }
}

/// One open port on one address. `host` is the name the user gave us.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Target {
    pub host: String,
    pub ip: IpAddr,
    pub port: u16,
    pub proto: Proto,
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, clap::ValueEnum,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn name(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// How sure a finding is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Certainty {
    Possible,
    Likely,
    #[default]
    Confirmed,
}

/// How sure the service name is. A guess comes only from the port number.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Identified {
    #[default]
    Guess,
    Confirmed,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Service {
    pub name: String,
    pub identified: Identified,
    pub tls: bool,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub product: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub os: Option<String>,
    /// `vendor:product`, as used in CPE names.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub cpe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub banner: Option<String>,
}

pub type Facts = BTreeMap<String, Value>;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CveHit {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub cvss: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub epss: Option<f64>,
    #[serde(default)]
    pub known_exploited: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    /// Stable across scans, so two reports can be compared.
    pub id: String,
    pub check: String,
    pub title: String,
    pub severity: Severity,
    pub certainty: Certainty,
    pub host: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub ip: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub proto: Option<Proto>,
    #[serde(default)]
    pub service: String,
    pub description: String,
    pub fix: String,
    pub evidence: Facts,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cves: Vec<CveHit>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    /// The check ran and reported a problem.
    Found,
    /// The check ran and the problem is not there.
    Clear,
    /// The check could not get an answer. This is not "secure".
    Unknown,
    /// The check was not run (for example, intrusive checks are off).
    Skipped,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CheckResult {
    pub check: String,
    pub outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PortResult {
    pub host: String,
    pub ip: IpAddr,
    pub port: u16,
    pub proto: Proto,
    /// False when the port did not answer us at all.
    pub responded: bool,
    pub service: Service,
    pub facts: Facts,
    pub checks: Vec<CheckResult>,
}

/// What one address told us about itself, on all its ports together.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Machine {
    pub ip: IpAddr,
    pub details: Vec<Detail>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Detail {
    /// Stays the same between versions. The label is for people and may change.
    pub id: String,
    pub label: String,
    pub values: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Report {
    pub schema: u32,
    pub tool: String,
    pub version: String,
    pub started: u64,
    pub finished: u64,
    /// False when the scan was stopped or a host ran out of time.
    pub complete: bool,
    pub notes: Vec<String>,
    pub findings: Vec<Finding>,
    /// Missing in reports from version 0.1.0.
    #[serde(default)]
    pub machines: Vec<Machine>,
    pub ports: Vec<PortResult>,
}

/// Make text from an untrusted server safe to print and store.
pub fn clean(s: &str, max: usize) -> String {
    let mut out: String = s
        .chars()
        .map(|c| {
            if c.is_control() || ('\u{202a}'..='\u{202e}').contains(&c) {
                ' '
            } else {
                c
            }
        })
        .take(max)
        .collect();
    while out.contains("  ") {
        out = out.replace("  ", " ");
    }
    out.trim().to_string()
}

pub fn clean_bytes(b: &[u8], max: usize) -> String {
    clean(&String::from_utf8_lossy(&b[..b.len().min(max * 4)]), max)
}

pub fn finding_id(parts: &[&str]) -> String {
    hex(&sha256(parts.join("\u{1f}").as_bytes())[..8])
}

pub fn sha256(b: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    sha2::Sha256::digest(b).to_vec()
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
