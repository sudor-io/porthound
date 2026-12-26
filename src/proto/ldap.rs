//! LDAP: root information and anonymous directory access.
use super::ber::{self, Items, cat, int, num, octets, seq, tlv};
use super::ntlm;
use crate::{
    creds::Login,
    engine::Ctx,
    model::{Service, clean_bytes, sha256},
    net::Conn,
};
use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;

pub type Entry = (String, BTreeMap<String, Vec<String>>);

pub struct Ldap {
    c: Conn,
    id: u32,
}

impl Ldap {
    pub fn new(c: Conn) -> Self {
        Ldap { c, id: 0 }
    }

    async fn send(&mut self, op: Vec<u8>) -> Result<()> {
        self.id += 1;
        self.c.send(&seq(&[int(self.id), op])).await
    }

    async fn recv(&mut self) -> Result<(u8, Vec<u8>)> {
        let mut h = self.c.exact(2).await?;
        if h[0] != 0x30 {
            bail!("not LDAP");
        }
        if h[1] > 0x80 {
            h.extend(self.c.exact((h[1] & 0x7f) as usize).await?);
        }
        let (_, n) = ber::header(&h).context("bad LDAP length")?;
        let b = self.c.exact(n).await?;
        let mut it = Items(&b);
        it.next().filter(|(t, _)| *t == 2).context("not LDAP")?;
        let (t, v) = it.next().context("not LDAP")?;
        Ok((t, v.to_vec()))
    }

    /// Anonymous bind. Returns the LDAP result code; 0 is success.
    pub async fn bind(&mut self) -> Result<u64> {
        self.send(cat(0x60, &[int(3), octets(b""), tlv(0x80, b"")]))
            .await?;
        let (t, v) = self.recv().await?;
        if t != 0x61 {
            bail!("unexpected LDAP reply");
        }
        ber::find(&v, &[0x0a])
            .and_then(ber::uint)
            .context("bad bind reply")
    }

    /// Logs in with NTLM, tied to this TLS connection. The password itself is never sent.
    pub async fn login(&mut self, l: &Login) -> Result<()> {
        let binding = sha256(self.c.certs.first().context("an LDAP login needs TLS")?);
        let mut token = ntlm::negotiate_unsigned();
        for step in 0..2 {
            self.send(cat(
                0x60,
                &[
                    int(3),
                    octets(b""),
                    cat(0xa3, &[octets(b"GSS-SPNEGO"), octets(&token)]),
                ],
            ))
            .await?;
            let (t, v) = self.recv().await?;
            let code = ber::find(&v, &[0x0a])
                .and_then(ber::uint)
                .filter(|_| t == 0x61)
                .context("bad login reply")?;
            match (step, code) {
                (0, 14) => token = ntlm::authenticate(&v, l, Some(&binding), false)?.0,
                (1, 0) => return Ok(()),
                (_, 49) => bail!(crate::creds::BadLogin(
                    "the directory refused the user name or password"
                )),
                (_, 8) => bail!("the directory wants a stronger login than PortHound supports"),
                _ => bail!("directory login failed (LDAP code {code})"),
            }
        }
        bail!("directory login failed")
    }

    /// Returns (result code, entries). `scope`: 0 base, 1 one level, 2 subtree.
    pub async fn search(
        &mut self,
        base: &str,
        scope: u32,
        filter: &[u8],
        attrs: &[&str],
        limit: u32,
    ) -> Result<(u64, Vec<Entry>)> {
        let a: Vec<_> = attrs.iter().map(|a| octets(a.as_bytes())).collect();
        self.send(cat(
            0x63,
            &[
                octets(base.as_bytes()),
                num(0x0a, scope),
                num(0x0a, 0),
                int(limit),
                int(5),
                tlv(1, &[0]),
                filter.to_vec(),
                seq(&a),
            ],
        ))
        .await?;
        let mut out = vec![];
        for _ in 0..limit as usize + 50 {
            let (t, v) = self.recv().await?;
            match t {
                0x64 => out.push(entry(&v).context("bad LDAP entry")?),
                0x65 => {
                    return Ok((
                        ber::find(&v, &[0x0a])
                            .and_then(ber::uint)
                            .context("bad reply")?,
                        out,
                    ));
                }
                0x73 => {}
                _ => bail!("unexpected LDAP reply"),
            }
        }
        Ok((4, out))
    }
}

fn entry(v: &[u8]) -> Option<Entry> {
    let mut it = Items(v);
    let dn = clean_bytes(it.next()?.1, 300);
    let mut m = BTreeMap::new();
    for (_, a) in Items(it.next()?.1) {
        let mut p = Items(a);
        let k = clean_bytes(p.next()?.1, 100).to_lowercase();
        m.insert(
            k,
            Items(p.next()?.1)
                .take(100)
                .map(|(_, x)| clean_bytes(x, 300))
                .collect(),
        );
    }
    Some((dn, m))
}

/// Supports `(a=b)`, `(a=*)`, `&`, `|` and `!`.
pub fn filter(s: &str) -> Result<Vec<u8>> {
    fn one(s: &str, depth: u8) -> Result<(Vec<u8>, &str)> {
        let s = s.strip_prefix('(').context("filter must start with '('")?;
        if depth > 8 {
            bail!("filter too deep");
        }
        let tag = match s.as_bytes().first() {
            Some(b'&') => 0xa0,
            Some(b'|') => 0xa1,
            Some(b'!') => 0xa2,
            _ => {
                let (e, rest) = s.split_once(')').context("filter not closed")?;
                let (k, v) = e.split_once('=').context("filter needs '='")?;
                if v == "*" {
                    return Ok((tlv(0x87, k.as_bytes()), rest));
                }
                if v.contains('*') || k.ends_with(['>', '<', '~', ':']) {
                    bail!("only equality and presence filters are supported");
                }
                return Ok((
                    cat(0xa3, &[octets(k.as_bytes()), octets(v.as_bytes())]),
                    rest,
                ));
            }
        };
        let (mut rest, mut parts) = (&s[1..], vec![]);
        while rest.starts_with('(') {
            let (p, r) = one(rest, depth + 1)?;
            parts.push(p);
            rest = r;
        }
        Ok((
            cat(tag, &parts),
            rest.strip_prefix(')').context("filter not closed")?,
        ))
    }
    let (f, rest) = one(s.trim(), 0)?;
    if !rest.is_empty() {
        bail!("text after filter");
    }
    Ok(f)
}

pub fn and(f: &[Vec<u8>]) -> Vec<u8> {
    cat(0xa0, f)
}
pub fn not(f: Vec<u8>) -> Vec<u8> {
    cat(0xa2, &[f])
}
/// True when a number attribute has this bit. Uses Microsoft's matching rule.
pub fn bit(attr: &str, bit: u32) -> Vec<u8> {
    cat(
        0xa9,
        &[
            tlv(0x81, b"1.2.840.113556.1.4.803"),
            tlv(0x82, attr.as_bytes()),
            tlv(0x83, bit.to_string().as_bytes()),
        ],
    )
}

fn any() -> Vec<u8> {
    tlv(0x87, b"objectClass")
}

pub async fn probe(c: Conn) -> Result<Service> {
    let mut l = Ldap::new(c);
    l.search("", 0, &any(), &["vendorName"], 1).await?;
    Ok(Service {
        name: "ldap".into(),
        ..Default::default()
    })
}

/// DC=corp,DC=lab becomes corp.lab.
fn dns_name(dn: &str) -> String {
    dn.to_lowercase()
        .split(',')
        .filter_map(|p| p.trim().strip_prefix("dc="))
        .collect::<Vec<_>>()
        .join(".")
}

pub async fn run(c: &Ctx) -> Result<()> {
    let mut l = Ldap::new(c.conn().await?);
    let (_, e) = l.search("", 0, &any(), &["*", "+"], 1).await?;
    let root = e.into_iter().next().map(|e| e.1).unwrap_or_default();
    let get = |k: &str| root.get(&k.to_lowercase()).cloned().unwrap_or_default();
    let first = |k: &str| get(k).into_iter().next();
    c.set("ldap.naming_contexts", get("namingContexts"));
    c.opt(
        "ldap.default_naming_context",
        first("defaultNamingContext").or(first("namingContexts")),
    );
    c.opt("ldap.dns_host_name", first("dnsHostName"));
    c.opt("ldap.server_name", first("serverName"));
    c.opt(
        "ldap.functional_level",
        first("domainControllerFunctionality"),
    );
    c.opt(
        "ldap.vendor",
        first("vendorName").or(first("vendorVersion")),
    );
    c.set("ldap.sasl", get("supportedSASLMechanisms"));
    let ad = root.contains_key("defaultnamingcontext") && root.contains_key("dnshostname");
    c.set("ldap.active_directory", ad);
    if ad {
        c.set(
            "windows.dns_domain",
            dns_name(&first("defaultNamingContext").unwrap_or_default()),
        );
        c.set("windows.domain_controller", true);
        c.opt(
            "windows.functional_level",
            first("domainControllerFunctionality").map(|l| match l.as_str() {
                "3" => "Windows Server 2008".into(),
                "4" => "Windows Server 2008 R2".into(),
                "5" => "Windows Server 2012".into(),
                "6" => "Windows Server 2012 R2".into(),
                "7" => "Windows Server 2016".into(),
                "10" => "Windows Server 2025".into(),
                _ => l,
            }),
        );
        // CN=DC,CN=Servers,CN=SITE,CN=Sites,...
        c.opt(
            "windows.site",
            first("serverName")
                .and_then(|n| Some(n.split(',').nth(2)?.trim().strip_prefix("CN=")?.to_string())),
        );
        c.opt(
            "windows.forest",
            first("rootDomainNamingContext").map(|n| dns_name(&n)),
        );
        c.opt(
            "ldap.global_catalog",
            first("isGlobalCatalogReady").map(|v| v == "TRUE"),
        );
        c.opt(
            "windows.clock_offset",
            first("currentTime").and_then(|t| super::clock_offset(&t)),
        );
        c.update(|s| s.product = Some("Active Directory".into()));
    }
    if !c.service().tls {
        // The TLS check tried it. Some servers support StartTLS without listing it.
        c.opt("ldap.starttls", c.facts().get("tls.offered").cloned());
    }
    let code = l.bind().await?;
    c.set("ldap.anonymous_bind", code == 0);
    if code != 0 {
        c.set("ldap.anonymous_read", false);
        return Ok(());
    }
    // Anonymous read means entries below the root information, not the root itself.
    let mut readable = vec![];
    let mut answered = false;
    let contexts = get("namingContexts");
    for base in contexts.iter().filter(|b| !b.is_empty()).take(10) {
        // Ask for no attributes: we only need to know that entries come back.
        if let Ok((_, e)) = l.search(base, 2, &any(), &["1.1"], 3).await {
            answered = true;
            if !e.is_empty() {
                readable.push(base.clone());
            }
        }
    }
    if answered || contexts.is_empty() {
        c.set("ldap.anonymous_read", !readable.is_empty());
        c.set("ldap.readable_contexts", readable);
    }
    Ok(())
}

pub async fn starttls(c: &mut Conn) -> Result<()> {
    c.send(&seq(&[
        int(1),
        cat(0x77, &[tlv(0x80, b"1.3.6.1.4.1.1466.20037")]),
    ]))
    .await?;
    let r = c.recv().await?;
    match ber::find(&r, &[0x30, 0x78, 0x0a]) {
        Some([0]) => Ok(()),
        _ => bail!("StartTLS refused"),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn filters() {
        assert_eq!(
            super::filter("(objectClass=*)").unwrap(),
            b"\x87\x0bobjectClass"
        );
        assert_eq!(
            super::filter("(a=b)").unwrap(),
            b"\xa3\x06\x04\x01a\x04\x01b"
        );
        assert_eq!(
            super::filter("(&(a=b)(!(c=*)))").unwrap(),
            b"\xa0\x0d\xa3\x06\x04\x01a\x04\x01b\xa2\x03\x87\x01c"
        );
        for f in ["", "a=b", "(a=b", "(a)", "(a=b*)", "(a=b))", "(a>=b)"] {
            assert!(super::filter(f).is_err(), "{f}");
        }
    }
}
