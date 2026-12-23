//! Which installed packages and Windows builds miss security updates.
//!
//! Data: OSV exports of each distribution's own advisories, and Microsoft's update guide.
//! Whole files are downloaded in advance, so no list of installed software leaves the machine.
use crate::{
    model::*,
    vulndb::{download, fetch},
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    io::Read,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

/// One flaw in one package.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Advisory {
    pub id: String,
    pub cves: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss: Option<f64>,
    /// (first affected version, first fixed version). No fixed version: no update exists.
    pub ranges: Vec<(String, Option<String>)>,
}

/// One flaw in Windows, fixed at a build.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WinFix {
    pub cve: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss: Option<f64>,
    #[serde(default)]
    pub exploited: bool,
    pub kb: String,
    pub revision: u32,
}

#[derive(Default, Serialize, Deserialize)]
pub struct System {
    pub schema: u32,
    pub built: u64,
    #[serde(default)]
    pub packages: BTreeMap<String, Vec<Advisory>>,
    /// Key: "server 20348" or "client 22631".
    #[serde(default)]
    pub windows: BTreeMap<String, Vec<WinFix>>,
    /// CVEs known to be exploited (CISA KEV), among those above.
    #[serde(default)]
    pub kev: BTreeSet<String>,
    #[serde(default)]
    pub epss: BTreeMap<String, f64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Deb,
    Rpm,
    Apk,
}

// ---- Version rules. Each packaging system has its own. ----

/// The comparison used by dpkg.
fn deb_part(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    let order = |c: Option<&u8>| match c {
        Some(b'~') => -1i32,
        None => 0,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => *c as i32,
        Some(c) => *c as i32 + 256,
    };
    while !a.is_empty() || !b.is_empty() {
        while a.first().is_some_and(|c| !c.is_ascii_digit())
            || b.first().is_some_and(|c| !c.is_ascii_digit())
        {
            let o = order(a.first()).cmp(&order(b.first()));
            if o != Ordering::Equal {
                return o;
            }
            a = a.get(1..).unwrap_or_default();
            b = b.get(1..).unwrap_or_default();
        }
        let o = number(&mut a).cmp(&number(&mut b));
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

/// Takes leading digits. The result compares like a number of any size.
fn number<'a>(s: &mut &'a [u8]) -> (usize, &'a [u8]) {
    let n = s.iter().take_while(|c| c.is_ascii_digit()).count();
    let (d, rest) = s.split_at(n);
    *s = rest;
    let d = &d[d.iter().take_while(|c| **c == b'0').count()..];
    (d.len(), d)
}

/// The comparison used by rpm.
fn rpm_part(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    let skip = |s: &mut &[u8]| {
        let n = s
            .iter()
            .take_while(|c| !c.is_ascii_alphanumeric() && **c != b'~' && **c != b'^')
            .count();
        *s = &s[n..];
    };
    loop {
        skip(&mut a);
        skip(&mut b);
        match (a.first(), b.first()) {
            (None, None) => return Ordering::Equal,
            (Some(b'~'), Some(b'~')) | (Some(b'^'), Some(b'^')) => {
                a = &a[1..];
                b = &b[1..];
                continue;
            }
            (Some(b'~'), _) => return Ordering::Less,
            (_, Some(b'~')) => return Ordering::Greater,
            (Some(b'^'), None) | (Some(_), None) => return Ordering::Greater,
            (None, Some(_)) => return Ordering::Less,
            (Some(b'^'), _) => return Ordering::Less,
            (_, Some(b'^')) => return Ordering::Greater,
            (Some(x), Some(y)) if x.is_ascii_digit() != y.is_ascii_digit() => {
                return if x.is_ascii_digit() {
                    Ordering::Greater
                } else {
                    Ordering::Less
                };
            }
            (Some(x), _) if x.is_ascii_digit() => {
                let o = number(&mut a).cmp(&number(&mut b));
                if o != Ordering::Equal {
                    return o;
                }
            }
            _ => {
                let word = |s: &[u8]| s.iter().take_while(|c| c.is_ascii_alphabetic()).count();
                let (x, y) = (word(a), word(b));
                let o = a[..x].cmp(&b[..y]);
                if o != Ordering::Equal {
                    return o;
                }
                a = &a[x..];
                b = &b[y..];
            }
        }
    }
}

/// The comparison used by apk: 1.2.3a_rc1_p2-r3
fn apk(a: &str, b: &str) -> Ordering {
    fn cut(v: &str) -> (Vec<&str>, u8, Vec<(i32, u64)>, u64) {
        let (v, r) = match v.rsplit_once("-r") {
            Some((v, r)) if r.bytes().all(|c| c.is_ascii_digit()) => (v, r.parse().unwrap_or(0)),
            _ => (v, 0),
        };
        let mut p = v.split('_');
        let main = p.next().unwrap_or("");
        let letter = main
            .bytes()
            .last()
            .filter(|c| c.is_ascii_lowercase())
            .unwrap_or(0);
        let nums = main
            .trim_end_matches(|c: char| c.is_ascii_lowercase())
            .split('.')
            .collect();
        let suf = p
            .map(|s| {
                let n = s.find(|c: char| c.is_ascii_digit()).unwrap_or(s.len());
                let rank = match &s[..n] {
                    "alpha" => -4,
                    "beta" => -3,
                    "pre" => -2,
                    "rc" => -1,
                    "cvs" => 1,
                    "svn" => 2,
                    "git" => 3,
                    "hg" => 4,
                    "p" => 5,
                    _ => 0,
                };
                (rank, s[n..].parse().unwrap_or(0))
            })
            .collect();
        (nums, letter, suf, r)
    }
    let (x, y) = (cut(a), cut(b));
    for i in 0..x.0.len().max(y.0.len()) {
        let o = match (x.0.get(i), y.0.get(i)) {
            (Some(p), Some(q)) => number(&mut p.as_bytes()).cmp(&number(&mut q.as_bytes())),
            (p, q) => p.is_some().cmp(&q.is_some()),
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    let mut o = x.1.cmp(&y.1);
    for i in 0..x.2.len().max(y.2.len()) {
        o = o.then(
            x.2.get(i)
                .unwrap_or(&(0, 0))
                .cmp(y.2.get(i).unwrap_or(&(0, 0))),
        );
    }
    o.then(x.3.cmp(&y.3))
}

pub fn compare(k: Kind, a: &str, b: &str) -> Ordering {
    let part = match k {
        Kind::Apk => return apk(a, b),
        Kind::Deb => deb_part,
        Kind::Rpm => rpm_part,
    };
    let cut = |v: &str| -> (u64, String, String) {
        let (e, v) = match v.split_once(':') {
            Some((e, r)) => (e.parse().unwrap_or(0), r),
            None => (0, v),
        };
        let (v, r) = v.rsplit_once('-').unwrap_or((v, ""));
        (e, v.into(), r.into())
    };
    let (x, y) = (cut(a), cut(b));
    x.0.cmp(&y.0).then_with(|| part(&x.1, &y.1)).then_with(|| {
        // An rpm version without a release matches every release.
        if k == Kind::Rpm && (x.2.is_empty() || y.2.is_empty()) {
            Ordering::Equal
        } else {
            part(&x.2, &y.2)
        }
    })
}

/// CVSS 3 base score from its vector. Version 4 needs large tables, so it is not computed.
pub fn cvss3(v: &str) -> Option<f64> {
    let m: HashMap<&str, &str> = v
        .strip_prefix("CVSS:3.")?
        .split('/')
        .skip(1)
        .filter_map(|p| p.split_once(':'))
        .collect();
    let changed = *m.get("S")? == "C";
    let imp = |k: &str| {
        Some(match *m.get(k)? {
            "H" => 0.56,
            "L" => 0.22,
            "N" => 0.0,
            _ => return None,
        })
    };
    let iss = 1.0 - (1.0 - imp("C")?) * (1.0 - imp("I")?) * (1.0 - imp("A")?);
    let impact = if changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02f64).powi(15)
    } else {
        6.42 * iss
    };
    let av = match *m.get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let ac = if *m.get("AC")? == "L" { 0.77 } else { 0.44 };
    let pr = match (*m.get("PR")?, changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let ui = if *m.get("UI")? == "N" { 0.85 } else { 0.62 };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let s = (impact + 8.22 * av * ac * pr * ui) * if changed { 1.08 } else { 1.0 };
    // Round up to one decimal, as the standard says.
    Some(((s.min(10.0) * 100_000.0).round() / 10_000.0).ceil() / 10.0)
}

// ---- Where the data for a system comes from ----

struct Source {
    /// Folder in the OSV export. Folders for a single version also exist there, but they
    /// stopped being updated in October 2024, so they must not be used.
    folder: String,
    /// Accepts the ecosystem names that belong to this system.
    accept: regex::Regex,
    pub kind: Kind,
}

/// `id` is a distribution and version, such as "debian:13".
fn source(id: &str) -> Result<Source> {
    let (n, v) = id
        .split_once(':')
        .with_context(|| format!("'{id}' needs a version, such as debian:13"))?;
    if !v.chars().all(|c| c.is_ascii_digit() || c == '.') || v.is_empty() {
        bail!("bad version in '{id}'");
    }
    let q = regex::escape(v);
    let lts = v
        .split_once('.')
        .is_some_and(|(y, m)| m == "04" && y.parse::<u32>().is_ok_and(|y| y % 2 == 0));
    let (folder, accept, kind) = match n {
        "debian" => ("Debian".into(), format!("^Debian:{q}$"), Kind::Deb),
        "ubuntu" => {
            let l = if lts { ":LTS" } else { "" };
            ("Ubuntu".into(), format!("^Ubuntu:{q}{l}$"), Kind::Deb)
        }
        "alpine" => ("Alpine".into(), format!("^Alpine:v{q}$"), Kind::Apk),
        "rocky" => (
            "Rocky Linux".into(),
            format!("^Rocky Linux:{q}$"),
            Kind::Rpm,
        ),
        "almalinux" => ("AlmaLinux".into(), format!("^AlmaLinux:{q}$"), Kind::Rpm),
        "rhel" => (
            "Red Hat".into(),
            format!(r"^Red Hat:enterprise_linux:{q}(\.\d+)?(::|$)"),
            Kind::Rpm,
        ),
        "opensuse-leap" => ("openSUSE".into(), format!("^openSUSE:Leap {q}$"), Kind::Rpm),
        _ => bail!(
            "no advisory data for '{n}'; known: debian, ubuntu, alpine, rocky, almalinux, rhel, opensuse-leap, windows"
        ),
    };
    Ok(Source {
        folder,
        accept: regex::Regex::new(&accept)?,
        kind,
    })
}

/// Turns /etc/os-release values into the name used here. Versions are cut to what the
/// distribution publishes advisories for.
pub fn system_id(id: &str, version: &str) -> Option<(String, Option<Kind>)> {
    let mut p = version.split('.');
    let (a, b) = (p.next().filter(|x| !x.is_empty())?, p.next());
    let v = match id {
        "ubuntu" | "alpine" | "opensuse-leap" => format!("{a}.{}", b?),
        _ => a.to_string(),
    };
    let s = format!("{id}:{v}");
    let k = source(&s).ok().map(|x| x.kind);
    Some((s, k))
}

/// The day free updates end, as (date, already past).
pub fn end_of_life(name: &str, version: &str) -> Option<(String, bool)> {
    static T: std::sync::OnceLock<HashMap<String, HashMap<String, String>>> =
        std::sync::OnceLock::new();
    let t = T.get_or_init(|| {
        serde_yaml_ng::from_str(include_str!("../data/eol.yaml")).expect("eol.yaml")
    });
    let d = t.get(name)?.get(version)?;
    Some((d.clone(), day(d)? < now() / 86400))
}

/// Days since 1970 for YYYY-MM-DD.
pub fn day(d: &str) -> Option<u64> {
    let mut p = d.split('-').map(|x| x.parse::<i64>().ok());
    let (y, m, d) = (p.next()??, p.next()??, p.next()??);
    let (y, m) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    u64::try_from(365 * y + y / 4 - y / 100 + y / 400 + (m * 306 + 5) / 10 + d - 1 - 719_468).ok()
}

pub fn folder() -> PathBuf {
    crate::vulndb::data_dir().join("systems")
}

fn file(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{}.json", id.replace(':', "-")))
}

/// Loads each system's data once, when a host needs it.
#[derive(Default)]
pub struct Store {
    dir: Option<PathBuf>,
    seen: Mutex<HashMap<String, Option<Arc<System>>>>,
}

impl Store {
    pub fn new(dir: PathBuf) -> Self {
        Store {
            dir: Some(dir),
            seen: Default::default(),
        }
    }
    pub fn get(&self, id: &str) -> Result<Option<Arc<System>>> {
        let Some(dir) = &self.dir else {
            return Ok(None);
        };
        let mut l = self.seen.lock().unwrap();
        if let Some(s) = l.get(id) {
            return Ok(s.clone());
        }
        let p = file(dir, id);
        let s = match std::fs::read(&p) {
            Ok(b) => {
                let s: System = serde_json::from_slice(&b).with_context(|| {
                    format!(
                        "{} is damaged; run 'porthound db update --system {id}'",
                        p.display()
                    )
                })?;
                if s.schema != 1 {
                    bail!(
                        "{} has another format; run 'porthound db update --system {id}'",
                        p.display()
                    );
                }
                Some(Arc::new(s))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e).with_context(|| p.display().to_string()),
        };
        l.insert(id.into(), s.clone());
        Ok(s)
    }
}

// ---- Matching ----

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Package {
    /// Binary package name.
    pub name: String,
    pub version: String,
    /// The package this one was built from. Advisories use this name; for rpm, also `name`.
    pub source: String,
    pub source_version: String,
}

/// A package that needs an update.
#[derive(Debug, Default)]
pub struct Missing {
    pub source: String,
    pub packages: BTreeSet<String>,
    pub installed: String,
    pub fixed: String,
    pub advisories: BTreeSet<String>,
    pub cves: BTreeMap<String, Option<f64>>,
}

/// Several versions of one rpm module can be current at the same time, so a fix in one
/// stream says nothing about another.
fn same_stream(installed: &str, fixed: &str) -> bool {
    let module = |v: &str| v.contains(".module");
    if !module(installed) && !module(fixed) {
        return true;
    }
    let major = |v: &str| {
        v.rsplit(':')
            .next()
            .and_then(|v| v.split('.').next().map(String::from))
    };
    module(installed) == module(fixed) && major(installed) == major(fixed)
}

/// Returns packages with an update available, and how many known flaws have none yet.
pub fn missing(s: &System, kind: Kind, installed: &[Package]) -> (Vec<Missing>, usize) {
    let mut out: BTreeMap<(String, String), Missing> = BTreeMap::new();
    let mut open = BTreeSet::new();
    for p in installed {
        // rpm advisories use binary names, and leave some out. See rpm() in login.rs.
        let own = s
            .packages
            .get(&p.name)
            .filter(|_| kind == Kind::Rpm && p.name != p.source);
        for a in s.packages.get(&p.source).into_iter().chain(own).flatten() {
            let v = &p.source_version;
            for (from, fixed) in &a.ranges {
                if from != "0" && compare(kind, v, from).is_lt() {
                    continue;
                }
                let Some(f) = fixed else {
                    open.insert((p.source.clone(), a.id.clone()));
                    continue;
                };
                if compare(kind, v, f).is_ge() || (kind == Kind::Rpm && !same_stream(v, f)) {
                    continue;
                }
                let m = out
                    .entry((p.source.clone(), v.clone()))
                    .or_insert_with(|| Missing {
                        source: p.source.clone(),
                        installed: v.clone(),
                        fixed: f.clone(),
                        ..Default::default()
                    });
                m.packages.insert(p.name.clone());
                if compare(kind, f, &m.fixed).is_gt() {
                    m.fixed = f.clone();
                }
                m.advisories.insert(a.id.clone());
                for c in &a.cves {
                    let e = m.cves.entry(c.clone()).or_default();
                    if a.cvss > *e {
                        *e = a.cvss;
                    }
                }
            }
        }
    }
    (out.into_values().collect(), open.len())
}

fn severity(score: Option<f64>, exploited: bool) -> Severity {
    match score {
        Some(x) if x >= 9.0 => Severity::Critical,
        Some(x) if x >= 7.0 => {
            if exploited {
                Severity::Critical
            } else {
                Severity::High
            }
        }
        Some(x) if x < 4.0 && !exploited => Severity::Low,
        _ => {
            if exploited {
                Severity::High
            } else {
                Severity::Medium
            }
        }
    }
}

fn hits(s: &System, l: impl Iterator<Item = (String, Option<f64>, bool)>) -> Vec<CveHit> {
    let mut v: Vec<CveHit> = l
        .map(|(id, cvss, x)| CveHit {
            known_exploited: x || s.kev.contains(&id),
            epss: s.epss.get(&id).copied(),
            id,
            cvss,
        })
        .collect();
    let k = |c: &CveHit| {
        (
            c.known_exploited,
            c.cvss.unwrap_or(0.0),
            c.epss.unwrap_or(0.0),
        )
    };
    v.sort_by(|a, b| k(b).partial_cmp(&k(a)).unwrap_or(Ordering::Equal));
    v
}

fn finding(
    t: &Target,
    service: &str,
    check: &str,
    key: &str,
    title: String,
    cves: Vec<CveHit>,
    evidence: Value,
    fix: String,
) -> Finding {
    let top = cves
        .iter()
        .filter_map(|c| c.cvss)
        .fold(None, |a: Option<f64>, x| {
            Some(a.map_or(x, |a: f64| a.max(x)))
        });
    Finding {
        id: finding_id(&[check, key, &t.host, &t.ip.to_string()]),
        check: check.into(),
        title,
        severity: severity(top, cves.iter().any(|c| c.known_exploited)),
        certainty: Certainty::Confirmed,
        host: t.host.clone(),
        ip: Some(t.ip),
        port: Some(t.port),
        proto: Some(t.proto),
        service: service.into(),
        description: "The installed version is older than the one the vendor published to fix these flaws. PortHound read it after logging in.".into(),
        fix,
        evidence: evidence.as_object().cloned().unwrap_or_default().into_iter().collect(),
        references: cves.iter().take(5).map(|c| format!("https://nvd.nist.gov/vuln/detail/{}", c.id)).collect(),
        cves,
    }
}

pub fn package_findings(s: &System, t: &Target, service: &str, l: Vec<Missing>) -> Vec<Finding> {
    l.into_iter().map(|m| {
        let cves = hits(s, m.cves.into_iter().map(|(c, x)| (c, x, false)));
        let mut evidence = json!({"installed": m.installed, "fixed_in": m.fixed, "packages": m.packages.iter().take(20).collect::<Vec<_>>()});
        // Names like DEBIAN-CVE-2024-1 only repeat the CVE list.
        let a: Vec<_> = m.advisories.iter().filter(|a| !a.contains("CVE-")).take(20).collect();
        if !a.is_empty() {
            evidence["advisories"] = json!(a);
        }
        finding(t, service, "missing-updates", &m.source, format!("{} is missing security updates", m.source), cves,
            evidence,
            format!("Update {} to {} or later.", m.source, m.fixed))
    }).collect()
}

pub fn windows_finding(
    s: &System,
    t: &Target,
    service: &str,
    name: &str,
    server: bool,
    build: &str,
    revision: u32,
) -> Option<Option<Finding>> {
    let l = s.windows.get(&format!(
        "{} {build}",
        if server { "server" } else { "client" }
    ))?;
    // One CVE can list several updates. It is fixed when the build reaches the lowest one.
    let mut need: BTreeMap<&str, &WinFix> = BTreeMap::new();
    for f in l {
        need.entry(&f.cve)
            .and_modify(|x| {
                if f.revision < x.revision {
                    *x = f
                }
            })
            .or_insert(f);
    }
    let old: Vec<&&WinFix> = need.values().filter(|f| f.revision > revision).collect();
    let Some(last) = old.iter().max_by_key(|f| f.revision) else {
        return Some(None);
    };
    let cves = hits(s, old.iter().map(|f| (f.cve.clone(), f.cvss, f.exploited)));
    Some(Some(finding(
        t,
        service,
        "missing-windows-updates",
        build,
        format!("{name} is missing security updates"),
        cves,
        json!({"installed_build": format!("{build}.{revision}"), "fixed_in_build": format!("{build}.{}", last.revision), "newest_update": format!("KB{}", last.kb)}),
        format!(
            "Install KB{} or a later cumulative update, then restart.",
            last.kb
        ),
    )))
}

// ---- Building the data ----

pub fn from_osv(v: &Value, accept: &regex::Regex) -> Vec<(String, Advisory)> {
    let Some(id) = v["id"].as_str().filter(|_| v["withdrawn"].is_null()) else {
        return vec![];
    };
    let mut cves: BTreeSet<String> = [&v["upstream"], &v["aliases"]]
        .into_iter()
        .filter_map(|x| x.as_array())
        .flatten()
        .filter_map(|x| x.as_str())
        .chain([id])
        .filter_map(|x| x.find("CVE-").map(|i| x[i..].to_string()))
        .collect();
    if cves.is_empty() {
        cves.insert(id.into());
    }
    let score = |s: &Value| {
        s.as_array()?
            .iter()
            .filter_map(|x| cvss3(x["score"].as_str()?))
            .fold(None, |a: Option<f64>, x| {
                Some(a.map_or(x, |a: f64| a.max(x)))
            })
    };
    let mut out: BTreeMap<String, Advisory> = BTreeMap::new();
    for a in v["affected"].as_array().into_iter().flatten() {
        let p = &a["package"];
        let (Some(name), Some(eco)) = (p["name"].as_str(), p["ecosystem"].as_str()) else {
            continue;
        };
        // Debian marks flaws without real impact as unimportant.
        if !accept.is_match(eco) || a["ecosystem_specific"]["urgency"] == "unimportant" {
            continue;
        }
        let e = out.entry(name.into()).or_insert_with(|| Advisory {
            id: id.into(),
            cves: cves.iter().cloned().collect(),
            cvss: score(&a["severity"]).or_else(|| score(&v["severity"])),
            ranges: vec![],
        });
        for r in a["ranges"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|r| r["type"] == "ECOSYSTEM")
        {
            let mut from = None;
            for ev in r["events"].as_array().into_iter().flatten() {
                if let Some(i) = ev["introduced"].as_str() {
                    from = Some(i.to_string());
                } else if let (Some(f), Some(s)) = (ev["fixed"].as_str(), from.take()) {
                    e.ranges.push((s, Some(f.into())));
                }
            }
            if let Some(s) = from {
                e.ranges.push((s, None));
            }
        }
    }
    out.into_iter()
        .filter(|(_, a)| !a.ranges.is_empty())
        .collect()
}

/// Reads one month of Microsoft's update guide.
pub fn from_msrc(v: &Value, out: &mut BTreeMap<String, Vec<WinFix>>) {
    let names: HashMap<&str, &str> = v["ProductTree"]["FullProductName"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| Some((p["ProductID"].as_str()?, p["Value"].as_str()?)))
        .collect();
    for x in v["Vulnerability"].as_array().into_iter().flatten() {
        let Some(cve) = x["CVE"].as_str().filter(|c| c.starts_with("CVE-")) else {
            continue;
        };
        let exploited = x["Threats"].as_array().into_iter().flatten().any(|t| {
            t["Description"]["Value"]
                .as_str()
                .is_some_and(|d| d.contains("Exploited:Yes"))
        });
        for r in x["Remediations"].as_array().into_iter().flatten() {
            let Some(b) = r["FixedBuild"].as_str() else {
                continue;
            };
            let p: Vec<&str> = b.trim().split('.').collect();
            let &[major, _, build, rev] = p.as_slice() else {
                continue;
            };
            let (Ok(revision), Some(kb)) = (
                rev.parse(),
                r["Description"]["Value"]
                    .as_str()
                    .filter(|k| k.bytes().all(|c| c.is_ascii_digit())),
            ) else {
                continue;
            };
            if !matches!(major, "6" | "10") {
                continue;
            }
            let ids: Vec<&str> = r["ProductID"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|i| i.as_str())
                .collect();
            let kinds: HashSet<&str> = ids
                .iter()
                .filter_map(|i| names.get(i))
                .filter(|n| n.starts_with("Windows "))
                .map(|n| {
                    if n.contains("Server") {
                        "server"
                    } else {
                        "client"
                    }
                })
                .collect();
            let cvss = x["CVSSScoreSets"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|s| {
                    s["ProductID"].as_array().is_some_and(|a| {
                        a.iter()
                            .any(|i| i.as_str().is_some_and(|i| ids.contains(&i)))
                    })
                })
                .filter_map(|s| s["BaseScore"].as_f64())
                .fold(None, |a: Option<f64>, x| {
                    Some(a.map_or(x, |a: f64| a.max(x)))
                });
            for k in kinds {
                out.entry(format!("{k} {build}")).or_default().push(WinFix {
                    cve: cve.into(),
                    cvss,
                    exploited,
                    kb: kb.into(),
                    revision,
                });
            }
        }
    }
}

pub fn update(dir: &Path, ids: &[String]) -> Result<()> {
    let sources = ids
        .iter()
        .map(|i| {
            if i == "windows" {
                Ok(None)
            } else {
                source(i).map(Some)
            }
        })
        .collect::<Result<Vec<_>>>()?;
    std::fs::create_dir_all(dir)?;
    let k = fetch(
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    )?;
    let kev: HashSet<&str> = k["vulnerabilities"]
        .as_array()
        .context("unexpected KEV reply")?
        .iter()
        .filter_map(|v| v["cveID"].as_str())
        .collect();
    let mut csv = String::new();
    flate2::read::GzDecoder::new(
        &download("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz")?[..],
    )
    .take(200 << 20)
    .read_to_string(&mut csv)?;
    let epss: HashMap<&str, f64> = csv
        .lines()
        .filter_map(|l| {
            let mut p = l.split(',');
            Some((p.next()?, p.next()?.parse().ok()?))
        })
        .collect();
    // Several versions share one file, so keep the last one. It is on disk because Ubuntu's is large.
    let mut zip: Option<(String, PathBuf)> = None;
    let tmp = dir.join("download.tmp");
    for (id, src) in ids.iter().zip(sources) {
        let mut s = System {
            schema: 1,
            built: now(),
            ..Default::default()
        };
        if let Some(src) = src {
            if zip.as_ref().is_none_or(|z| z.0 != src.folder) {
                eprintln!(
                    "{id}: downloading{}",
                    if src.folder == "Ubuntu" {
                        " about 1 GB; this can take several minutes"
                    } else {
                        ""
                    }
                );
                let u = format!(
                    "https://osv-vulnerabilities.storage.googleapis.com/{}/all.zip",
                    src.folder.replace(' ', "%20")
                );
                crate::vulndb::download_to(&u, &tmp)?;
                zip = Some((src.folder.clone(), tmp.clone()));
            }
            let mut z = zip::ZipArchive::new(std::io::BufReader::new(std::fs::File::open(
                &zip.as_ref().unwrap().1,
            )?))?;
            let mut newest = String::new();
            for i in 0..z.len() {
                let mut b = vec![];
                z.by_index(i)?.take(64 << 20).read_to_end(&mut b)?;
                let v: Value = serde_json::from_slice(&b).context("bad advisory file")?;
                newest = newest.max(
                    v["modified"]
                        .as_str()
                        .unwrap_or("")
                        .chars()
                        .take(10)
                        .collect(),
                );
                for (n, a) in from_osv(&v, &src.accept) {
                    s.packages.entry(n).or_default().push(a);
                }
            }
            // Old data would hide missing updates, so it is refused.
            if day(&newest).is_none_or(|d| d + 60 < now() / 86400) {
                bail!(
                    "{id}: the newest advisory in the download is from {newest}, so the source is out of date"
                );
            }
            if s.packages.is_empty() {
                bail!("{id}: the download has no advisories for this version");
            }
        } else {
            windows(&mut s)?;
        }
        let used: HashSet<&str> = s
            .packages
            .values()
            .flatten()
            .flat_map(|a| a.cves.iter())
            .map(|c| c.as_str())
            .chain(s.windows.values().flatten().map(|f| f.cve.as_str()))
            .collect();
        s.kev = used
            .iter()
            .filter(|c| kev.contains(*c))
            .map(|c| c.to_string())
            .collect();
        s.epss = used
            .iter()
            .filter_map(|c| Some((c.to_string(), *epss.get(c)?)))
            .collect();
        let n = used.len();
        crate::vulndb::save(&file(dir, id), &serde_json::to_vec(&s)?)?;
        eprintln!("{id}: saved {n} CVEs");
    }
    if zip.is_some() {
        std::fs::remove_file(&tmp)?;
    }
    Ok(())
}

fn windows(s: &mut System) -> Result<()> {
    let l = fetch("https://api.msrc.microsoft.com/cvrf/v3.0/updates")?;
    // Updates are cumulative, so older months add little beyond old CVE numbers.
    let months: Vec<String> = l["value"]
        .as_array()
        .context("unexpected reply from Microsoft")?
        .iter()
        .filter_map(|m| m["ID"].as_str())
        .filter(|m| {
            m.split_once('-')
                .and_then(|(y, _)| y.parse::<u32>().ok())
                .is_some_and(|y| y >= 2019)
        })
        .map(String::from)
        .collect();
    let todo = Mutex::new(months.iter());
    let out = Mutex::new((BTreeMap::new(), 0));
    let results: Vec<Result<()>> = std::thread::scope(|t| {
        let h: Vec<_> = (0..4)
            .map(|_| {
                t.spawn(|| -> Result<()> {
                    loop {
                        let Some(m) = todo.lock().unwrap().next() else {
                            return Ok(());
                        };
                        let v = fetch(&format!(
                            "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{m}"
                        ))?;
                        let mut o = BTreeMap::new();
                        from_msrc(&v, &mut o);
                        let mut l = out.lock().unwrap();
                        o.into_iter().for_each(|(k, mut f)| {
                            l.0.entry(k).or_insert_with(Vec::new).append(&mut f)
                        });
                        l.1 += 1;
                        eprintln!("windows: {}/{} months", l.1, months.len());
                    }
                })
            })
            .collect();
        h.into_iter()
            .map(|h| h.join().expect("download thread"))
            .collect()
    });
    results.into_iter().collect::<Result<()>>()?;
    s.windows = out.into_inner().unwrap().0;
    if s.windows.is_empty() {
        bail!("windows: no updates found in the download");
    }
    Ok(())
}

/// One line for each installed data file.
pub fn info(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let n = e.path().file_stem()?.to_str()?.to_string();
            let s: System = serde_json::from_slice(&std::fs::read(e.path()).ok()?).ok()?;
            Some(format!(
                "{n:<44} {} packages, {} Windows builds, {} days old",
                s.packages.len(),
                s.windows.len(),
                now().saturating_sub(s.built) / 86400
            ))
        })
        .collect();
    v.sort();
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use Ordering::*;
    #[test]
    fn version_rules() {
        for (k, a, b, o) in [
            (Kind::Deb, "1.0-1", "1.0-2", Less),
            (Kind::Deb, "1.0~rc1-1", "1.0-1", Less),
            (Kind::Deb, "1:0.9", "2.0", Greater),
            (Kind::Deb, "3.0.17-1~deb12u2", "3.0.17-1", Less),
            (Kind::Deb, "2.36-9+deb12u10", "2.36-9+deb12u9", Greater),
            (Kind::Deb, "1.10", "1.9", Greater),
            (Kind::Deb, "9.6p1-3ubuntu13.5", "9.6p1-3ubuntu13.12", Less),
            (Kind::Deb, "1.0", "1.0-0", Equal),
            (Kind::Deb, "1.0a", "1.0", Greater),
            (Kind::Rpm, "0:3.0.7-27.el9", "0:3.0.7-28.el9_4", Less),
            (Kind::Rpm, "1.0", "0:1.0-5", Equal),
            (Kind::Rpm, "0:1.0~rc1-1", "0:1.0-1", Less),
            (Kind::Rpm, "0:1.0^git1-1", "0:1.0-1", Greater),
            (Kind::Rpm, "0:1.0^git1-1", "0:1.0.1-1", Less),
            (Kind::Rpm, "0:1.a-1", "0:1.1-1", Less),
            (Kind::Rpm, "0:5.14.0-9-1", "0:5.14.0-10-1", Less),
            (Kind::Apk, "3.1.4-r5", "3.1.4-r6", Less),
            (Kind::Apk, "1.2.3_rc1-r0", "1.2.3-r0", Less),
            (Kind::Apk, "1.2.3_p1-r0", "1.2.3-r0", Greater),
            (Kind::Apk, "1.10-r0", "1.9-r0", Greater),
            (Kind::Apk, "1.1.1t-r2", "1.1.1u-r0", Less),
            (Kind::Apk, "1.2.1-r0", "1.2-r9", Greater),
        ] {
            assert_eq!(compare(k, a, b), o, "{k:?} {a} {b}");
            assert_eq!(compare(k, b, a), o.reverse(), "{k:?} {b} {a}");
        }
    }
    #[test]
    fn scores() {
        for (v, s) in [
            ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
            ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
            ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
            ("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
            ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ] {
            assert_eq!(cvss3(&format!("CVSS:3.1/{v}")), Some(s), "{v}");
        }
        assert_eq!(cvss3("CVSS:4.0/AV:N"), None);
    }
    #[test]
    fn dates() {
        assert_eq!(day("1970-01-01"), Some(0));
        assert_eq!(day("2026-12-23"), Some(20810));
        assert!(end_of_life("debian", "9").unwrap().1);
        assert!(!end_of_life("rhel", "10").unwrap().1);
    }
    fn sys() -> System {
        let acc = source("debian:13").unwrap().accept;
        let v = json!({"id": "DSA-1", "upstream": ["CVE-2026-1", "DEBIAN-CVE-2026-1"], "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}], "affected": [
            {"package": {"name": "openssl", "ecosystem": "Debian:13"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.5.1-1+deb13u1"}]}]},
            {"package": {"name": "openssl", "ecosystem": "Debian:12"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9"}]}]},
            {"package": {"name": "zlib", "ecosystem": "Debian:13"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]});
        let mut s = System::default();
        from_osv(&v, &acc)
            .into_iter()
            .for_each(|(n, a)| s.packages.entry(n).or_default().push(a));
        s
    }
    #[test]
    fn packages() {
        let p = |n: &str, v: &str| Package {
            name: format!("lib{n}"),
            version: v.into(),
            source: n.into(),
            source_version: v.into(),
        };
        let (m, open) = missing(
            &sys(),
            Kind::Deb,
            &[p("openssl", "3.5.1-1"), p("zlib", "1")],
        );
        assert_eq!((m.len(), open), (1, 1));
        assert_eq!(
            (
                m[0].fixed.as_str(),
                m[0].cves.keys().next().unwrap().as_str()
            ),
            ("3.5.1-1+deb13u1", "CVE-2026-1")
        );
        assert!(
            missing(&sys(), Kind::Deb, &[p("openssl", "3.5.1-1+deb13u1")])
                .0
                .is_empty()
        );
        assert!(
            !same_stream("1:18.2.0-1.module+el8", "1:20.1.0-1.module+el8")
                && same_stream("1.2-1.el9", "1.3-1.el9")
        );
    }
    #[test]
    fn microsoft() {
        let v = json!({"ProductTree": {"FullProductName": [{"ProductID": "1", "Value": "Windows Server 2022"}, {"ProductID": "2", "Value": "Windows 11 Version 23H2 for x64-based Systems"}]},
            "Vulnerability": [{"CVE": "CVE-2026-2", "Threats": [{"Type": 1, "Description": {"Value": "Exploited:Yes"}}], "CVSSScoreSets": [{"BaseScore": 7.8, "ProductID": ["1"]}],
                "Remediations": [{"FixedBuild": "10.0.20348.5870", "Description": {"Value": "5131090"}, "ProductID": ["1"]}, {"FixedBuild": "10.0.22631.99", "Description": {"Value": "1"}, "ProductID": ["2"]}]}]});
        let mut s = System::default();
        from_msrc(&v, &mut s.windows);
        let t = Target {
            host: "h".into(),
            ip: "10.0.0.1".parse().unwrap(),
            port: 445,
            proto: Proto::Tcp,
        };
        let f = windows_finding(&s, &t, "smb", "Windows Server 2022", true, "20348", 100)
            .unwrap()
            .unwrap();
        assert_eq!(
            (f.severity, f.evidence["newest_update"].as_str()),
            (Severity::Critical, Some("KB5131090"))
        );
        assert!(
            windows_finding(&s, &t, "smb", "x", true, "20348", 5870)
                .unwrap()
                .is_none()
        );
        assert!(
            windows_finding(&s, &t, "smb", "x", false, "20348", 1).is_none(),
            "no data is not the same as up to date"
        );
    }
}
