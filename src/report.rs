//! Output formats, and comparing two reports.
use crate::model::*;
use anyhow::Result;
use serde_json::json;
use std::{collections::BTreeMap, fmt::Write};

fn at(f: &Finding) -> String {
    match (f.ip, f.port, f.proto) {
        (Some(ip), Some(p), Some(pr)) => {
            let h = if f.host == ip.to_string() {
                f.host.clone()
            } else {
                format!("{} ({ip})", f.host)
            };
            format!("{h} {p}/{pr}")
        }
        _ => f.host.clone(),
    }
}

fn show(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(a) if a.iter().all(|x| x.is_string()) => {
            let mut s = a
                .iter()
                .take(12)
                .filter_map(|x| x.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            if a.len() > 12 {
                let _ = write!(s, " and {} more", a.len() - 12);
            }
            s
        }
        v => v.to_string(),
    }
}

fn counts(r: &Report) -> String {
    let mut m: BTreeMap<Severity, usize> = BTreeMap::new();
    r.findings
        .iter()
        .for_each(|f| *m.entry(f.severity).or_default() += 1);
    if m.is_empty() {
        "no findings".into()
    } else {
        m.iter()
            .rev()
            .map(|(s, n)| format!("{n} {}", s.name()))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn unknowns(r: &Report) -> Vec<String> {
    r.ports
        .iter()
        .flat_map(|p| {
            p.checks
                .iter()
                .filter(|c| c.outcome == Outcome::Unknown)
                .map(move |c| {
                    format!(
                        "{} {}/{} {}: {}",
                        p.ip,
                        p.port,
                        p.proto,
                        c.check,
                        c.reason.as_deref().unwrap_or("no answer")
                    )
                })
        })
        .collect()
}

pub fn text(r: &Report) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "PortHound {}: {} ports, {}\n",
        r.version,
        r.ports.len(),
        counts(r)
    );
    let _ = writeln!(o, "SERVICES");
    for p in &r.ports {
        let s = &p.service;
        let mut d = s.name.clone();
        if s.tls {
            d += " (TLS)"
        }
        for x in [&s.product, &s.version].into_iter().flatten() {
            d += " ";
            d += x;
        }
        if !p.responded {
            d += "  [no answer]"
        } else if s.identified == Identified::Guess {
            d += "  [guess]"
        }
        let _ = writeln!(
            o,
            "  {:<40} {d}",
            format!("{} {}/{}", p.ip, p.port, p.proto)
        );
    }
    let _ = writeln!(o, "\nFINDINGS");
    for f in &r.findings {
        let _ = writeln!(o, "  [{}] {}", f.severity.name().to_uppercase(), f.title);
        let _ = writeln!(o, "      where:    {}", at(f));
        let _ = writeln!(
            o,
            "      check:    {} ({})",
            f.check,
            format!("{:?}", f.certainty).to_lowercase()
        );
        for (k, v) in &f.evidence {
            let _ = writeln!(o, "      evidence: {k} = {}", show(v));
        }
        if !f.cves.is_empty() {
            let l: Vec<_> = f
                .cves
                .iter()
                .take(5)
                .map(|c| {
                    format!(
                        "{}{}",
                        c.id,
                        if c.known_exploited {
                            " (exploited)"
                        } else {
                            ""
                        }
                    )
                })
                .collect();
            let _ = writeln!(
                o,
                "      cves:     {}{}",
                l.join(", "),
                if f.cves.len() > 5 {
                    format!(" and {} more", f.cves.len() - 5)
                } else {
                    String::new()
                }
            );
        }
        let _ = writeln!(o, "      fix:      {}\n", f.fix);
    }
    let u = unknowns(r);
    if !u.is_empty() {
        let _ = writeln!(
            o,
            "NOT KNOWN ({} checks got no answer; this does not mean \"secure\")",
            u.len()
        );
        u.iter().take(20).for_each(|x| {
            let _ = writeln!(o, "  {x}");
        });
        if u.len() > 20 {
            let _ = writeln!(o, "  ... {} more in the JSON report", u.len() - 20);
        }
    }
    r.notes.iter().for_each(|n| {
        let _ = writeln!(o, "NOTE: {n}");
    });
    o
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub fn html(r: &Report) -> String {
    let mut o = String::from(
        r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>PortHound report</title><style>
:root{color-scheme:light dark;--b:#8884}body{font:16px/1.5 system-ui,sans-serif;max-width:62rem;margin:2rem auto;padding:0 1rem}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:.4rem .6rem;border-bottom:1px solid var(--b);vertical-align:top;overflow-wrap:anywhere}
details{border:1px solid var(--b);border-radius:6px;margin:.5rem 0;padding:.5rem .8rem}summary{cursor:pointer}
.s{display:inline-block;min-width:4.5rem;font-weight:700}.critical{color:#b3003c}.high{color:#c43d00}.medium{color:#9a6700}.low{color:#1f6feb}.info{color:#777}
@media(prefers-color-scheme:dark){.critical{color:#ff6b93}.high{color:#ff9466}.medium{color:#e3b341}.low{color:#79b8ff}.info{color:#aaa}}
.w{color:#777}dt{font-weight:600}dd{margin:0 0 .4rem 0;overflow-wrap:anywhere}</style></head><body><h1>PortHound report</h1>"#,
    );
    let _ = write!(o, "<p>{} ports checked: {}.</p>", r.ports.len(), counts(r));
    r.notes.iter().for_each(|n| {
        let _ = write!(o, "<p><strong>Note:</strong> {}</p>", esc(n));
    });
    o += "<h2>Findings</h2>";
    for f in &r.findings {
        let s = f.severity.name();
        let _ = write!(
            o,
            "<details><summary><span class=\"s {s}\">{s}</span> {} <span class=\"w\">{}</span></summary><p>{}</p><dl><dt>Fix</dt><dd>{}</dd><dt>Certainty</dt><dd>{:?}</dd>",
            esc(&f.title),
            esc(&at(f)),
            esc(&f.description),
            esc(&f.fix),
            f.certainty
        );
        for (k, v) in &f.evidence {
            let _ = write!(o, "<dt>{}</dt><dd>{}</dd>", esc(k), esc(&show(v)));
        }
        if !f.cves.is_empty() {
            let l: Vec<_> = f
                .cves
                .iter()
                .map(|c| {
                    format!(
                        "{}{}{}",
                        esc(&c.id),
                        c.cvss.map(|x| format!(" CVSS {x}")).unwrap_or_default(),
                        if c.known_exploited {
                            ", known to be exploited"
                        } else {
                            ""
                        }
                    )
                })
                .collect();
            let _ = write!(o, "<dt>CVEs</dt><dd>{}</dd>", l.join("<br>"));
        }
        for u in f.references.iter().filter(|u| u.starts_with("https://")) {
            let _ = write!(
                o,
                "<dd><a rel=\"noreferrer\" href=\"{0}\">{0}</a></dd>",
                esc(u)
            );
        }
        o += "</dl></details>";
    }
    o += "<h2>Services</h2><table><tr><th>Address</th><th>Service</th><th>Product</th></tr>";
    for p in &r.ports {
        let s = &p.service;
        let st = if !p.responded {
            " (no answer)"
        } else if s.identified == Identified::Guess {
            " (guess)"
        } else if s.tls {
            " (TLS)"
        } else {
            ""
        };
        let _ = write!(
            o,
            "<tr><td>{} {}/{}</td><td>{}{st}</td><td>{} {}</td></tr>",
            p.ip,
            p.port,
            p.proto,
            esc(&s.name),
            esc(s.product.as_deref().unwrap_or("")),
            esc(s.version.as_deref().unwrap_or(""))
        );
    }
    o += "</table>";
    let u = unknowns(r);
    if !u.is_empty() {
        let _ = write!(
            o,
            "<h2>Not known</h2><p>These checks got no answer. That does not mean the service is secure.</p><ul>"
        );
        u.iter().for_each(|x| {
            let _ = write!(o, "<li>{}</li>", esc(x));
        });
        o += "</ul>";
    }
    o + "</body></html>\n"
}

pub fn sarif(r: &Report) -> Result<String> {
    let mut rules = BTreeMap::new();
    for f in &r.findings {
        rules.entry(&f.check).or_insert_with(|| json!({"id": f.check, "shortDescription": {"text": f.title}, "fullDescription": {"text": f.description}, "help": {"text": f.fix}}));
    }
    let res: Vec<_> = r.findings.iter().map(|f| json!({
        "ruleId": f.check,
        "level": match f.severity { Severity::Critical | Severity::High => "error", Severity::Medium => "warning", _ => "note" },
        "message": {"text": format!("{} at {}. {}", f.title, at(f), f.fix)},
        "partialFingerprints": {"porthound/v1": f.id},
        "locations": [{"logicalLocations": [{"fullyQualifiedName": at(f), "kind": "resource"}]}],
        "properties": {"severity": f.severity, "certainty": f.certainty},
    })).collect();
    Ok(serde_json::to_string_pretty(&json!({
        "version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{"tool": {"driver": {"name": "PortHound", "version": r.version, "rules": rules.values().collect::<Vec<_>>()}}, "results": res}]
    }))?)
}

/// A finding that is gone is "fixed" only when its check ran again and came back clear.
pub fn diff(old: &Report, new: &Report) -> String {
    let key = |r: &Report| {
        r.findings
            .iter()
            .map(|f| (f.id.clone(), f.clone()))
            .collect::<BTreeMap<_, _>>()
    };
    let (a, b) = (key(old), key(new));
    let mut o = String::new();
    let mut list = |t: &str, l: Vec<&Finding>| {
        let _ = writeln!(o, "{t} ({})", l.len());
        l.iter().for_each(|f| {
            let _ = writeln!(
                o,
                "  [{}] {}  {}",
                f.severity.name().to_uppercase(),
                f.title,
                at(f)
            );
        });
    };
    let clear = |f: &Finding| {
        match f.port {
        None => new.complete,
        Some(_) => new.ports.iter().any(|p| Some(p.ip) == f.ip && p.host == f.host && Some(p.port) == f.port && Some(p.proto) == f.proto && p.checks.iter().any(|c| c.check == f.check && (c.outcome == Outcome::Clear
            // One check, many findings: when it ran again, a missing one is fixed.
            || (c.outcome == Outcome::Found && matches!(f.check.as_str(), "missing-updates" | "vulnerable-program"))))),
    }
    };
    let (fixed, lost): (Vec<_>, Vec<_>) = a
        .iter()
        .filter(|(k, _)| !b.contains_key(*k))
        .map(|(_, f)| f)
        .partition(|f| clear(f));
    list(
        "NEW",
        b.iter()
            .filter(|(k, _)| !a.contains_key(*k))
            .map(|(_, f)| f)
            .collect(),
    );
    list("FIXED", fixed);
    list("NOT SEEN THIS TIME (not proven fixed)", lost);
    list(
        "STILL OPEN",
        b.iter()
            .filter(|(k, _)| a.contains_key(*k))
            .map(|(_, f)| f)
            .collect(),
    );
    o
}
