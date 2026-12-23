//! YAML checks. Built-in checks and installed ones use the same format.
//!
//! Conditions have three results: true, false, and unknown. A fact that was never
//! collected gives "unknown", so silence is never reported as "secure".
use crate::{
    engine::Ctx,
    model::*,
    proto::{databases, http, ldap},
};
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use std::{collections::BTreeMap, path::Path, time::Duration};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Safety {
    Safe,
    Intrusive,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Info {
    pub name: String,
    pub severity: Severity,
    pub safety: Safety,
    #[serde(default)]
    pub certainty: Certainty,
    pub description: String,
    pub fix: String,
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default)]
    pub cves: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Requires {
    /// Service names, or `any`.
    pub service: Vec<String>,
    /// Only when the service offers TLS, directly or through STARTTLS.
    #[serde(default)]
    pub tls: bool,
    /// Only after a login to this kind of system: linux, windows or domain.
    #[serde(default)]
    pub login: Option<LoginKind>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LoginKind {
    Linux,
    Windows,
    Domain,
}

impl LoginKind {
    fn name(self) -> &'static str {
        match self {
            LoginKind::Linux => "linux",
            LoginKind::Windows => "windows",
            LoginKind::Domain => "domain",
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cond {
    #[serde(default)]
    pub all: Option<Vec<Cond>>,
    #[serde(default)]
    pub any: Option<Vec<Cond>>,
    #[serde(default)]
    pub not: Option<Box<Cond>>,
    #[serde(default)]
    pub fact: Option<String>,
    #[serde(default)]
    pub equals: Option<Value>,
    #[serde(default)]
    pub contains: Option<String>,
    #[serde(default)]
    pub matches: Option<String>,
    #[serde(default)]
    pub at_least: Option<f64>,
    #[serde(default)]
    pub below: Option<f64>,
    #[serde(default)]
    pub not_empty: Option<bool>,
    #[serde(default)]
    pub version_below: Option<String>,
    #[serde(default)]
    pub version_at_least: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "lowercase")]
pub enum Step {
    /// Send raw bytes and keep the reply: `ID.text`, `ID.hex`, `ID.length`.
    Tcp {
        id: String,
        #[serde(default)]
        send: Option<String>,
        #[serde(default)]
        send_hex: Option<String>,
    },
    /// `ID.status`, `ID.body`, `ID.header.NAME`.
    Http {
        id: String,
        #[serde(default = "get")]
        method: String,
        path: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
    },
    /// Anonymous search. `ID.count`, `ID.names`, `ID.code`.
    Ldap {
        id: String,
        base: String,
        #[serde(default)]
        scope: Scope,
        filter: String,
        #[serde(default)]
        attributes: Vec<String>,
        #[serde(default = "one")]
        limit: u32,
    },
    /// `ID.ok`, `ID.reply`.
    Redis { id: String, command: Vec<String> },
}

fn get() -> String {
    "GET".into()
}
fn one() -> u32 {
    1
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Base,
    One,
    #[default]
    Sub,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Expect {
    Fires,
    Silent,
    Unknown,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Test {
    pub facts: Facts,
    pub expect: Expect,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Template {
    pub format: u32,
    pub id: String,
    pub info: Info,
    pub requires: Requires,
    #[serde(default)]
    pub steps: Vec<Step>,
    #[serde(rename = "match")]
    pub cond: Cond,
    #[serde(default)]
    pub evidence: Vec<String>,
    pub tests: Vec<Test>,
}

const SAFE_REDIS: &[&str] = &[
    "PING",
    "INFO",
    "ACL WHOAMI",
    "DBSIZE",
    "TIME",
    "COMMAND COUNT",
    "ROLE",
];

impl Cond {
    fn check(&self, depth: u8) -> Result<()> {
        if depth > 8 {
            bail!("conditions are nested too deeply");
        }
        let kinds = [
            self.all.is_some(),
            self.any.is_some(),
            self.not.is_some(),
            self.fact.is_some(),
        ]
        .iter()
        .filter(|x| **x)
        .count();
        if kinds != 1 {
            bail!("each condition needs exactly one of: all, any, not, fact");
        }
        let tests = [
            self.equals.is_some(),
            self.contains.is_some(),
            self.matches.is_some(),
            self.at_least.is_some(),
            self.below.is_some(),
            self.not_empty.is_some(),
            self.version_below.is_some(),
            self.version_at_least.is_some(),
        ]
        .iter()
        .filter(|x| **x)
        .count();
        if self.fact.is_some() != (tests > 0) {
            bail!("a fact needs at least one test, and a test needs a fact");
        }
        if let Some(r) = &self.matches {
            pattern(r)?;
        }
        for l in [&self.all, &self.any].into_iter().flatten() {
            if l.is_empty() {
                bail!("empty condition list");
            }
            l.iter().try_for_each(|c| c.check(depth + 1))?;
        }
        self.not.as_ref().map_or(Ok(()), |c| c.check(depth + 1))
    }

    pub fn eval(&self, f: &Facts) -> Option<bool> {
        if let Some(l) = &self.all {
            let r: Vec<_> = l.iter().map(|c| c.eval(f)).collect();
            return if r.contains(&Some(false)) {
                Some(false)
            } else if r.contains(&None) {
                None
            } else {
                Some(true)
            };
        }
        if let Some(l) = &self.any {
            let r: Vec<_> = l.iter().map(|c| c.eval(f)).collect();
            return if r.contains(&Some(true)) {
                Some(true)
            } else if r.contains(&None) {
                None
            } else {
                Some(false)
            };
        }
        if let Some(c) = &self.not {
            return c.eval(f).map(|b| !b);
        }
        let v = f.get(self.fact.as_ref()?)?;
        let text = match v {
            Value::String(s) => s.clone(),
            _ => v.to_string(),
        };
        let mut ok = true;
        if let Some(e) = &self.equals {
            ok &= v == e;
        }
        if let Some(c) = &self.contains {
            ok &= match v {
                Value::Array(a) => a.iter().any(|x| x.as_str() == Some(c)),
                _ => text.contains(c.as_str()),
            };
        }
        if let Some(r) = &self.matches {
            ok &= pattern(r).ok()?.is_match(&text);
        }
        if let Some(n) = self.at_least {
            ok &= v.as_f64()? >= n;
        }
        if let Some(n) = self.below {
            ok &= v.as_f64()? < n;
        }
        if let Some(w) = self.not_empty {
            let e = match v {
                Value::Array(a) => a.is_empty(),
                Value::String(s) => s.is_empty(),
                Value::Null => true,
                _ => false,
            };
            ok &= e != w;
        }
        if let Some(x) = &self.version_below {
            ok &= crate::vulndb::compare(&text, x).is_lt();
        }
        if let Some(x) = &self.version_at_least {
            ok &= crate::vulndb::compare(&text, x).is_ge();
        }
        Some(ok)
    }

    fn missing(&self, f: &Facts, out: &mut Vec<String>) {
        for c in [&self.all, &self.any]
            .into_iter()
            .flatten()
            .flatten()
            .chain(self.not.as_deref())
        {
            c.missing(f, out);
        }
        if let Some(k) = self
            .fact
            .as_ref()
            .filter(|k| !f.contains_key(*k) && !out.contains(k))
        {
            out.push(k.clone());
        }
    }
}

fn pattern(r: &str) -> Result<Regex> {
    regex::RegexBuilder::new(r)
        .size_limit(1 << 20)
        .build()
        .with_context(|| format!("bad pattern '{r}'"))
}

fn fill(s: &str, f: &Facts) -> Option<String> {
    let mut out = String::new();
    let mut rest = s;
    while let Some((a, b)) = rest.split_once("{{") {
        let (k, r) = b.split_once("}}")?;
        out += a;
        // Values came from a server: they must not add lines to a request.
        out += &match f.get(k.trim())? {
            Value::String(s) => clean(s, 1000),
            v => v.to_string(),
        };
        rest = r;
    }
    Some(out + rest)
}

impl Template {
    pub fn parse(text: &str) -> Result<Template> {
        let t: Template = serde_yaml_ng::from_str(text)?;
        t.validate()
            .with_context(|| format!("template '{}'", clean(&t.id, 80)))?;
        Ok(t)
    }

    fn validate(&self) -> Result<()> {
        if self.format != 1 {
            bail!(
                "format {} is not supported; this version reads format 1",
                self.format
            );
        }
        if self.id.is_empty()
            || self.id.len() > 80
            || !self
                .id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            bail!("id must be lower case letters, digits and '-'");
        }
        if self.requires.service.is_empty() {
            bail!("requires.service is empty");
        }
        self.cond.check(0)?;
        for s in &self.steps {
            let safe = self.info.safety == Safety::Safe;
            match s {
                Step::Http { method, .. }
                    if safe && !["GET", "HEAD", "OPTIONS"].contains(&method.as_str()) =>
                {
                    bail!("{method} requests need 'safety: intrusive'")
                }
                Step::Redis { command, .. }
                    if safe
                        && !SAFE_REDIS.contains(&command.join(" ").to_uppercase().as_str())
                        && !(command.len() == 2 && command[0].eq_ignore_ascii_case("INFO")) =>
                {
                    bail!("this Redis command needs 'safety: intrusive'")
                }
                Step::Ldap { filter, limit, .. } => {
                    ldap::filter(filter)?;
                    if *limit == 0 || *limit > 100 {
                        bail!("limit must be 1 to 100");
                    }
                }
                Step::Tcp { send, send_hex, .. } => {
                    if send.is_some() == send_hex.is_some() {
                        bail!("a tcp step needs either send or send_hex");
                    }
                    if let Some(h) = send_hex {
                        unhex(h).context("bad send_hex")?;
                    }
                }
                _ => {}
            }
        }
        for want in [Expect::Fires, Expect::Silent] {
            if !self.tests.iter().any(|t| t.expect == want) {
                bail!(
                    "needs a test with 'expect: {}'",
                    if want == Expect::Fires {
                        "fires"
                    } else {
                        "silent"
                    }
                );
            }
        }
        for (i, t) in self.tests.iter().enumerate() {
            let got = match self.cond.eval(&t.facts) {
                Some(true) => Expect::Fires,
                Some(false) => Expect::Silent,
                None => Expect::Unknown,
            };
            if got != t.expect {
                bail!("test {} expected {:?} but got {:?}", i + 1, t.expect, got);
            }
        }
        Ok(())
    }

    pub fn applies(&self, s: &Service, tls: bool, login: Option<&str>) -> bool {
        (tls || !self.requires.tls)
            && self.requires.login.is_none_or(|l| login == Some(l.name()))
            && self
                .requires
                .service
                .iter()
                .any(|x| x == "any" || *x == s.name)
    }

    pub async fn run(&self, c: &Ctx) -> ((Outcome, Option<String>), Option<Finding>) {
        if self.info.safety == Safety::Intrusive && !c.opts.intrusive {
            return (
                (Outcome::Skipped, Some("intrusive checks are off".into())),
                None,
            );
        }
        let mut f = c.facts();
        // Do not send anything when what we already know rules the problem out.
        if self.cond.eval(&f) == Some(false) {
            return ((Outcome::Clear, None), None);
        }
        for s in &self.steps {
            if let Err(e) = step(c, s, &mut f).await {
                return ((Outcome::Unknown, Some(format!("{e:#}"))), None);
            }
        }
        match self.cond.eval(&f) {
            Some(false) => ((Outcome::Clear, None), None),
            None => {
                let mut m = vec![];
                self.cond.missing(&f, &mut m);
                (
                    (
                        Outcome::Unknown,
                        Some(format!("not known: {}", m.join(", "))),
                    ),
                    None,
                )
            }
            Some(true) => {
                let s = c.service();
                let evidence = self
                    .evidence
                    .iter()
                    .filter_map(|k| Some((k.clone(), f.get(k)?.clone())))
                    .collect();
                let finding = Finding {
                    id: finding_id(&[
                        &self.id,
                        &c.t.host,
                        &c.t.ip.to_string(),
                        &c.t.port.to_string(),
                        &c.t.proto.to_string(),
                    ]),
                    check: self.id.clone(),
                    title: self.info.name.clone(),
                    severity: self.info.severity,
                    certainty: self.info.certainty,
                    host: c.t.host.clone(),
                    ip: Some(c.t.ip),
                    port: Some(c.t.port),
                    proto: Some(c.t.proto),
                    service: s.name,
                    description: self.info.description.trim().into(),
                    fix: self.info.fix.trim().into(),
                    evidence,
                    references: self.info.references.clone(),
                    cves: self
                        .info
                        .cves
                        .iter()
                        .map(|i| CveHit {
                            id: i.clone(),
                            cvss: None,
                            epss: None,
                            known_exploited: false,
                        })
                        .collect(),
                };
                ((Outcome::Found, None), Some(finding))
            }
        }
    }
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let s: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    s.chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
        .collect()
}

async fn step(c: &Ctx, s: &Step, f: &mut Facts) -> Result<()> {
    let need = |s: &str, f: &Facts| {
        fill(s, f).with_context(|| format!("a value in '{}' is not known", clean(s, 80)))
    };
    match s {
        Step::Tcp { id, send, send_hex } => {
            let d = match (send, send_hex) {
                (Some(s), _) => need(s, f)?.into_bytes(),
                (_, Some(h)) => unhex(h).context("bad send_hex")?,
                _ => vec![],
            };
            let mut k = c.conn().await?;
            k.send(&d).await?;
            let r = k
                .drain(c.net.timeout(), Duration::from_millis(300), 65536)
                .await;
            if r.is_empty() {
                bail!("no reply");
            }
            f.insert(format!("{id}.length"), r.len().into());
            f.insert(format!("{id}.hex"), hex(&r[..r.len().min(2048)]).into());
            f.insert(format!("{id}.text"), clean_bytes(&r, 4096).into());
        }
        Step::Http {
            id,
            method,
            path,
            headers,
        } => {
            let h = headers
                .iter()
                .map(|(k, v)| Ok((k.clone(), need(v, f)?)))
                .collect::<Result<Vec<_>>>()?;
            let r = http::request(c.conn().await?, method, &c.t.host, &need(path, f)?, &h).await?;
            f.insert(format!("{id}.status"), r.status.into());
            f.insert(format!("{id}.body"), clean(&r.body, 65536).into());
            for (k, v) in r.headers {
                f.insert(format!("{id}.header.{k}"), v.into());
            }
        }
        Step::Ldap {
            id,
            base,
            scope,
            filter,
            attributes,
            limit,
        } => {
            let mut l = ldap::Ldap::new(c.conn().await?);
            l.bind().await?;
            let a: Vec<&str> = if attributes.is_empty() {
                vec!["1.1"]
            } else {
                attributes.iter().map(|s| s.as_str()).collect()
            };
            let n = match scope {
                Scope::Base => 0,
                Scope::One => 1,
                Scope::Sub => 2,
            };
            let (code, e) = l
                .search(&need(base, f)?, n, &ldap::filter(filter)?, &a, *limit)
                .await?;
            f.insert(format!("{id}.code"), code.into());
            f.insert(format!("{id}.count"), e.len().into());
            f.insert(
                format!("{id}.names"),
                e.into_iter().map(|e| e.0).collect::<Vec<_>>().into(),
            );
        }
        Step::Redis { id, command } => {
            let a: Vec<&str> = command.iter().map(|s| s.as_str()).collect();
            let (ok, r) = databases::redis_command(&mut c.conn().await?, &a).await?;
            f.insert(format!("{id}.ok"), ok.into());
            f.insert(format!("{id}.reply"), clean(&r, 4096).into());
        }
    }
    Ok(())
}

pub const BUILTIN: &[&str] = &[
    include_str!("../templates/builtin/exposure.yaml"),
    include_str!("../templates/builtin/windows.yaml"),
    include_str!("../templates/builtin/data.yaml"),
    include_str!("../templates/builtin/access.yaml"),
    include_str!("../templates/builtin/infrastructure.yaml"),
    include_str!("../templates/builtin/tls.yaml"),
    include_str!("../templates/builtin/login.yaml"),
    include_str!("../templates/builtin/logins-linux.yaml"),
    include_str!("../templates/builtin/logins-windows.yaml"),
];

/// A file may hold several templates separated by `---`.
fn split(text: &str) -> impl Iterator<Item = &str> {
    text.split("\n---").filter(|p| {
        p.lines()
            .any(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#') && l.trim() != "---")
    })
}

pub fn builtin() -> Result<Vec<Template>> {
    BUILTIN
        .iter()
        .flat_map(|t| split(t))
        .map(|t| Template::parse(t.trim_start_matches("---")))
        .collect()
}

/// Loads a file or a folder. One bad template stops the load, so nothing is skipped silently.
pub fn load(p: &Path) -> Result<Vec<Template>> {
    let mut files = vec![];
    if p.is_dir() {
        let mut dirs = vec![p.to_path_buf()];
        while let Some(d) = dirs.pop() {
            for e in std::fs::read_dir(&d)? {
                let e = e?;
                let ty = e.file_type()?;
                if ty.is_dir() {
                    dirs.push(e.path());
                } else if ty.is_file()
                    && e.path()
                        .extension()
                        .is_some_and(|x| x == "yaml" || x == "yml")
                {
                    files.push(e.path());
                }
            }
        }
        files.sort();
    } else {
        files.push(p.to_path_buf());
    }
    let mut out = vec![];
    for f in files {
        let t = std::fs::read_to_string(&f).with_context(|| f.display().to_string())?;
        for part in split(&t) {
            out.push(
                Template::parse(part.trim_start_matches("---"))
                    .with_context(|| f.display().to_string())?,
            );
        }
    }
    Ok(out)
}

pub fn unique(t: &[Template]) -> Result<()> {
    let mut seen = std::collections::HashSet::new();
    match t.iter().find(|t| !seen.insert(&t.id)) {
        Some(t) => bail!("two templates have the id '{}'", t.id),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_templates_are_valid() {
        let t = builtin().unwrap();
        unique(&t).unwrap();
        assert!(t.len() > 40, "{}", t.len());
    }

    const T: &str = "
format: 1
id: x
info: { name: n, severity: low, safety: safe, description: d, fix: f }
requires: { service: [redis] }
match: { fact: a, equals: true }
tests:
  - { facts: { a: true }, expect: fires }
  - { facts: { a: false }, expect: silent }
  - { facts: {}, expect: unknown }
";
    #[test]
    fn validation() {
        Template::parse(T).unwrap();
        for (a, b) in [
            ("format: 1", "format: 2"),
            ("id: x", "id: ../x"),
            ("equals: true", "equals: false"),
            ("fact: a, equals: true", "fact: a"),
            ("  - { facts: { a: false }, expect: silent }\n", ""),
            ("requires:", "shell: rm\nrequires:"),
            (
                "match:",
                "steps: [ !http { id: r, method: DELETE, path: / } ]\nmatch:",
            ),
            (
                "match:",
                "steps: [ !redis { id: r, command: [FLUSHALL] } ]\nmatch:",
            ),
        ] {
            assert!(Template::parse(&T.replace(a, b)).is_err(), "{b}");
        }
    }

    #[test]
    fn three_values() {
        let c: Cond =
            serde_yaml_ng::from_str("{ any: [ { fact: a, equals: 1 }, { fact: b, equals: 1 } ] }")
                .unwrap();
        let f = |s: &str| serde_json::from_str::<Facts>(s).unwrap();
        assert_eq!(c.eval(&f("{}")), None);
        assert_eq!(c.eval(&f(r#"{"a":1}"#)), Some(true));
        assert_eq!(c.eval(&f(r#"{"a":2}"#)), None);
        assert_eq!(c.eval(&f(r#"{"a":2,"b":2}"#)), Some(false));
    }

    #[test]
    fn values_cannot_inject_lines() {
        let f: Facts = [("a".to_string(), Value::from("x\r\nEvil: 1"))].into();
        assert_eq!(fill("/{{a}}", &f).unwrap(), "/x Evil: 1");
        assert!(fill("/{{b}}", &f).is_none());
    }
}
