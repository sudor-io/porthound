//! Infrastructure: DNS, SNMP, IPMI, NetBIOS, Kerberos, MQTT, X11 and NTP.
use super::{
    Rd,
    ber::{self, Items, cat, int, octets, seq, tlv},
};
use crate::{
    engine::Ctx,
    model::{Proto, Service, clean, clean_bytes, hex},
    net::Conn,
};
use anyhow::{Context, Result, bail};

// ---- DNS ----

fn dns_query(name: &str, ty: u16, class: u16, rd: bool) -> Vec<u8> {
    let mut m = vec![0x50, 0x48, rd as u8, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in name.split('.').filter(|l| !l.is_empty()) {
        m.push(l.len().min(63) as u8);
        m.extend(&l.as_bytes()[..l.len().min(63)]);
    }
    m.push(0);
    m.extend(ty.to_be_bytes());
    m.extend(class.to_be_bytes());
    m
}

pub fn is_dns(b: &[u8]) -> bool {
    b.len() >= 12 && b[..2] == [0x50, 0x48] && b[2] & 0x80 != 0
}

pub fn version_query() -> Vec<u8> {
    dns_query("version.bind", 16, 3, false)
}

async fn dns_ask(c: &Ctx, q: &[u8]) -> Result<Vec<u8>> {
    let r = if c.t.proto == Proto::Udp {
        c.net.udp(c.t.ip, c.t.port, q).await?
    } else {
        dns_tcp(&mut c.raw().await?, q).await?
    };
    if !is_dns(&r) {
        bail!("bad DNS reply");
    }
    Ok(r)
}

pub async fn dns_tcp(c: &mut Conn, q: &[u8]) -> Result<Vec<u8>> {
    c.send(&[&(q.len() as u16).to_be_bytes()[..], q].concat())
        .await?;
    let n = Rd(&c.exact(2).await?).b16(0).unwrap();
    c.exact(n as usize).await
}

/// Text of the first TXT answer.
fn dns_txt(b: &[u8]) -> Option<String> {
    let r = Rd(b);
    if r.b16(6)? == 0 {
        return None;
    }
    let mut o = skip_name(b, 12)? + 4;
    o = skip_name(b, o)?;
    if r.b16(o)? != 16 {
        return None;
    }
    let n = r.u8(o + 10)? as usize;
    Some(clean_bytes(r.at(o + 11, n)?, 100))
}

fn skip_name(b: &[u8], mut o: usize) -> Option<usize> {
    loop {
        match *b.get(o)? {
            0 => return Some(o + 1),
            l if l & 0xc0 == 0xc0 => return Some(o + 2),
            l => o += l as usize + 1,
        }
    }
}

/// A name that can point back into the message. Jumps are limited, because they can loop.
fn dns_name(b: &[u8], mut o: usize) -> Option<String> {
    let mut out: Vec<String> = vec![];
    for _ in 0..140 {
        match *b.get(o)? as usize {
            0 => return Some(clean(&out.join("."), 255)),
            l if l & 0xc0 == 0xc0 => o = (l & 0x3f) << 8 | *b.get(o + 1)? as usize,
            l if l < 64 => {
                out.push(String::from_utf8_lossy(b.get(o + 1..o + 1 + l)?).into_owned());
                o += l + 1;
            }
            _ => return None,
        }
    }
    None
}

/// Answers with an address or a machine name: A, AAAA and SRV (as host:port).
fn dns_records(b: &[u8]) -> Vec<(u16, String)> {
    let r = Rd(b);
    let mut out = vec![];
    let Some(mut o) = skip_name(b, 12).map(|o| o + 4) else {
        return out;
    };
    for _ in 0..r.b16(6).unwrap_or(0).min(100) {
        let Some(at) = skip_name(b, o) else { break };
        let (Some(ty), Some(n)) = (r.b16(at), r.b16(at + 8)) else {
            break;
        };
        let data = r.at(at + 10, n as usize);
        let value = match ty {
            1 => data
                .and_then(|d| <[u8; 4]>::try_from(d).ok())
                .map(|d| std::net::Ipv4Addr::from(d).to_string()),
            28 => data
                .and_then(|d| <[u8; 16]>::try_from(d).ok())
                .map(|d| std::net::Ipv6Addr::from(d).to_string()),
            33 => r
                .b16(at + 14)
                .zip(dns_name(b, at + 16))
                .map(|(p, h)| format!("{h}:{p}")),
            _ => None,
        };
        out.extend(value.map(|v| (ty, v)));
        o = at + 10 + n as usize;
    }
    out
}

/// Active Directory Web Services speaks .NET message framing. Say hello, send no request.
pub async fn adws_probe(mut c: Conn) -> Result<Service> {
    let to = b"net.tcp://localhost:9389/";
    let hello = [&[0, 1, 0, 1, 2, 2, to.len() as u8][..], to, &[3, 8, 12]].concat();
    c.send(&hello).await?;
    let r = c.recv().await?;
    // Accepted, or a fault with an address as its text.
    if r != [11] && !(r.first() == Some(&8) && r.get(2..6) == Some(b"http")) {
        bail!("not .NET message framing");
    }
    Ok(Service {
        name: "adws".into(),
        product: Some("Active Directory Web Services".into()),
        ..Default::default()
    })
}

pub fn dns_service(b: &[u8]) -> Service {
    let mut s = Service {
        name: "dns".into(),
        ..Default::default()
    };
    if let Some(t) = dns_txt(b) {
        let v: String = t
            .trim_start_matches(|c: char| !c.is_ascii_digit())
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        let named = t.to_lowercase();
        let (p, cpe) = if named.contains("dnsmasq") {
            ("dnsmasq", Some("thekelleys:dnsmasq"))
        } else if named.contains("unbound") {
            ("Unbound", Some("nlnetlabs:unbound"))
        } else if named.contains("powerdns") {
            ("PowerDNS", None)
        } else if v.starts_with("9.") {
            ("BIND", Some("isc:bind"))
        } else {
            ("", None)
        };
        if !p.is_empty() {
            s.product = Some(p.into());
            s.version = Some(v).filter(|v| !v.is_empty());
            s.cpe = cpe.map(String::from);
        }
        s.banner = Some(t);
    }
    s
}

pub async fn dns(c: &Ctx) -> Result<()> {
    if let Ok(r) = dns_ask(c, &version_query()).await {
        c.opt("dns.version", dns_txt(&r).filter(|t| !t.is_empty()));
    }
    // A server without internet access may need too long for this. The rest still counts.
    let asked = dns_ask(c, &dns_query("example.com", 1, 1, true)).await;
    if let Ok(r) = &asked {
        let (offered, code) = (r[3] & 0x80 != 0, r[3] & 15);
        // Recursion offered, no error, and a real answer for a name it does not own.
        // "Server failure" means that it tried for us, which proves neither.
        if !(offered && code == 2) {
            c.set(
                "dns.recursion",
                offered && code == 0 && Rd(r).b16(6) > Some(0),
            );
        }
    }
    if c.t.proto == Proto::Udp {
        return asked.map(|_| ());
    }
    let mut zones: Vec<String> = c.opts.zones.clone();
    zones.extend(c.zones.lock().unwrap().iter().cloned());
    if c.t.host.parse::<std::net::IpAddr>().is_err() {
        let l: Vec<&str> = c.t.host.split('.').collect();
        zones.extend((0..l.len().saturating_sub(1)).map(|i| l[i..].join(".")));
    }
    let mut seen = std::collections::BTreeSet::new();
    zones.retain(|z| seen.insert(z.to_lowercase()));
    if zones.is_empty() {
        return asked.map(|_| ());
    }
    let (mut open, mut dcs) = (vec![], std::collections::BTreeSet::new());
    for z in zones.iter().take(10) {
        let r = dns_ask(c, &dns_query(z, 252, 1, false)).await?;
        if r[3] & 15 == 0 && Rd(&r).b16(6) > Some(0) {
            open.push(z.clone());
        }
        // Active Directory lists its domain controllers here.
        let q = dns_query(&format!("_ldap._tcp.dc._msdcs.{z}"), 33, 1, false);
        if let Ok(r) = dns_ask(c, &q).await {
            dcs.extend(
                dns_records(&r)
                    .into_iter()
                    .filter(|x| x.0 == 33)
                    .map(|x| x.1),
            );
        }
    }
    // The addresses of the domains and their controllers. IPv6 ones are easy to overlook.
    let names: std::collections::BTreeSet<String> = zones
        .iter()
        .take(10)
        .map(|z| z.to_lowercase())
        .chain(
            dcs.iter()
                .filter_map(|d| Some(d.rsplit_once(':')?.0.to_lowercase())),
        )
        .collect();
    let mut addresses = std::collections::BTreeSet::new();
    for n in names.iter().take(20) {
        for ty in [1, 28] {
            if let Ok(r) = dns_ask(c, &dns_query(n, ty, 1, false)).await {
                addresses.extend(
                    dns_records(&r)
                        .into_iter()
                        .filter(|x| x.0 == ty)
                        .map(|x| format!("{n} {}", x.1)),
                );
            }
        }
    }
    if !addresses.is_empty() {
        c.set("dns.addresses", addresses);
    }
    c.set("dns.transfer_zones", open);
    c.set(
        "dns.zones_tested",
        zones.into_iter().take(10).collect::<Vec<_>>(),
    );
    if !dcs.is_empty() {
        c.set("dns.domain_controllers", dcs);
    }
    Ok(())
}

// ---- SNMP ----

pub fn snmp_discovery() -> Vec<u8> {
    let usm = seq(&[
        octets(b""),
        int(0),
        int(0),
        octets(b""),
        octets(b""),
        octets(b""),
    ]);
    let pdu = cat(0xa0, &[int(1), int(0), int(0), seq(&[])]);
    seq(&[
        int(3),
        seq(&[int(1), int(65507), octets(&[4]), int(3)]),
        octets(&usm),
        seq(&[octets(b""), octets(b""), pdu]),
    ])
}

fn snmp_get(community: &str) -> Vec<u8> {
    let oid = tlv(6, &[0x2b, 6, 1, 2, 1, 1, 1, 0]);
    let pdu = cat(
        0xa0,
        &[int(1), int(0), int(0), seq(&[seq(&[oid, tlv(5, b"")])])],
    );
    seq(&[int(1), octets(community.as_bytes()), pdu])
}

pub fn snmp_engine(b: &[u8]) -> Option<String> {
    let m = ber::find(b, &[0x30])?;
    let usm = Items(m).filter(|(t, _)| *t == 4).map(|(_, v)| v).next()?;
    Some(hex(ber::find(usm, &[0x30, 4])?))
}

pub async fn snmp(c: &Ctx) -> Result<()> {
    if let Ok(r) = c.net.udp(c.t.ip, c.t.port, &snmp_discovery()).await {
        c.set("snmp.v3", true);
        c.opt("snmp.engine_id", snmp_engine(&r));
    }
    if !c.opts.intrusive {
        return Ok(());
    }
    let mut ok = vec![];
    for s in ["public", "private"] {
        if let Ok(r) = c.net.udp(c.t.ip, c.t.port, &snmp_get(s)).await {
            if let Some(v) = ber::find(&r, &[0x30, 0xa2, 0x30, 0x30, 4]) {
                c.set("snmp.description", clean_bytes(v, 300));
                ok.push(s);
            }
        }
    }
    c.set("snmp.default_communities", ok);
    Ok(())
}

// ---- IPMI ----

pub fn ipmi_caps() -> Vec<u8> {
    vec![
        6, 0, 0xff, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0x20, 0x18, 0xc8, 0x81, 0, 0x38, 0x8e, 4, 0xb5,
    ]
}

/// (auth types, status, extended capabilities)
pub fn ipmi_parse(b: &[u8]) -> Option<(u8, u8, u8)> {
    if b.get(..4)? != [6, 0, 0xff, 7] || *b.get(19)? != 0x38 || *b.get(20)? != 0 {
        return None;
    }
    Some((*b.get(22)?, *b.get(23)?, *b.get(24)?))
}

pub async fn ipmi(c: &Ctx) -> Result<()> {
    let r = c.net.udp(c.t.ip, c.t.port, &ipmi_caps()).await?;
    let (types, status, ext) = ipmi_parse(&r).context("bad IPMI reply")?;
    let v2 = types & 0x80 != 0 && ext & 2 != 0;
    c.set("ipmi.v2", v2);
    c.set("ipmi.auth_none", types & 1 != 0);
    c.set("ipmi.anonymous", status & 3 != 0);
    if v2 {
        // Ask to open a session with cipher 0. No login is attempted.
        let mut m = vec![
            6, 0, 0xff, 7, 6, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0, 0, 0, 0, 0x50, 0x48, 0x4e,
            0x44,
        ];
        for i in 0..3 {
            m.extend([i, 0, 0, 8, 0, 0, 0, 0]);
        }
        if let Ok(r) = c.net.udp(c.t.ip, c.t.port, &m).await {
            if r.get(5) == Some(&0x11) {
                c.set("ipmi.cipher_zero", r.get(17) == Some(&0));
            }
        }
    }
    Ok(())
}

// ---- NetBIOS names ----

pub fn nbstat_query() -> Vec<u8> {
    let mut m = vec![0x50, 0x48, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 32, b'C', b'K'];
    m.extend([b'A'; 30]);
    m.extend([0, 0, 0x21, 0, 1]);
    m
}

pub fn nbstat(b: &[u8]) -> Option<Vec<(String, u8, bool)>> {
    if b.get(..2)? != [0x50, 0x48] || b[2] & 0x80 == 0 {
        return None;
    }
    let o = skip_name(b, 12)? + 10;
    let n = *b.get(o)? as usize;
    let mut v = vec![];
    for i in 0..n {
        let e = b.get(o + 1 + i * 18..o + 19 + i * 18)?;
        v.push((clean_bytes(&e[..15], 15), e[15], e[16] & 0x80 != 0));
    }
    Some(v)
}

pub async fn netbios(c: &Ctx) -> Result<()> {
    let r = c.net.udp(c.t.ip, c.t.port, &nbstat_query()).await?;
    let n = nbstat(&r).context("bad NetBIOS reply")?;
    c.opt(
        "windows.computer",
        n.iter().find(|x| x.1 == 0 && !x.2).map(|x| x.0.clone()),
    );
    c.opt(
        "windows.domain",
        n.iter().find(|x| x.1 == 0 && x.2).map(|x| x.0.clone()),
    );
    if n.iter().any(|x| x.1 == 0x1c) {
        c.set("windows.domain_controller", true);
    }
    c.set(
        "netbios.names",
        n.iter()
            .map(|x| format!("{}<{:02x}>{}", x.0, x.1, if x.2 { " group" } else { "" }))
            .collect::<Vec<_>>(),
    );
    Ok(())
}

// ---- Kerberos ----

pub fn krb_request() -> Vec<u8> {
    krb_ask("porthound", "PORTHOUND.INVALID", &[18, 17, 23])
}

/// Asks for a ticket without proving who we are. The server never counts this as a failed login.
fn krb_ask(user: &str, realm: &str, ciphers: &[u32]) -> Vec<u8> {
    let gs = |s: &str| tlv(0x1b, s.as_bytes());
    let name = |t: u32, p: &[&str]| {
        seq(&[
            cat(0xa0, &[int(t)]),
            cat(0xa1, &[seq(&p.iter().map(|s| gs(s)).collect::<Vec<_>>())]),
        ])
    };
    let body = seq(&[
        cat(0xa0, &[tlv(3, &[0, 0, 0, 0, 0])]),
        cat(0xa1, &[name(1, &[user])]),
        cat(0xa2, &[gs(realm)]),
        cat(0xa3, &[name(2, &["krbtgt", realm])]),
        cat(0xa5, &[tlv(0x18, b"20370913024805Z")]),
        cat(0xa7, &[int(0x5048)]),
        cat(
            0xa8,
            &[seq(&ciphers.iter().map(|c| int(*c)).collect::<Vec<_>>())],
        ),
    ]);
    cat(
        0x6a,
        &[seq(&[
            cat(0xa1, &[int(5)]),
            cat(0xa2, &[int(10)]),
            cat(0xa4, &[body]),
        ])],
    )
}

pub fn krb_error(b: &[u8]) -> Option<(u64, String, Option<String>)> {
    let e = ber::find(b, &[0x7e, 0x30])?;
    Some((
        ber::uint(ber::find(e, &[0xa6, 2])?)?,
        clean_bytes(ber::find(e, &[0xa4, 0x18])?, 20),
        ber::find(e, &[0xa9, 0x1b])
            .map(|r| clean_bytes(r, 100))
            .filter(|r| r != "PORTHOUND.INVALID"),
    ))
}

pub async fn krb_tcp(c: &mut Conn) -> Result<Vec<u8>> {
    krb_send(c, &krb_request()).await
}

async fn krb_send(c: &mut Conn, q: &[u8]) -> Result<Vec<u8>> {
    c.send(&[&(q.len() as u32).to_be_bytes()[..], q].concat())
        .await?;
    let n = Rd(&c.exact(4).await?).b32(0).unwrap();
    if n > 65535 {
        bail!("not Kerberos");
    }
    c.exact(n as usize).await
}

pub async fn kerberos(c: &Ctx) -> Result<()> {
    let udp = c.t.proto == Proto::Udp;
    let r = if udp {
        c.net.udp(c.t.ip, c.t.port, &krb_request()).await?
    } else {
        krb_tcp(&mut c.raw().await?).await?
    };
    let (_, time, realm) = krb_error(&r).context("bad Kerberos reply")?;
    c.opt("windows.clock_offset", super::clock_offset(&time));
    c.set("kerberos.server_time", time);
    c.opt("kerberos.realm", realm);
    let (Some(realm), false, false) = (&c.opts.realm, c.opts.users.is_empty(), udp) else {
        return Ok(());
    };
    let realm = realm.to_uppercase();
    let (mut found, mut open, mut rc4) = (vec![], vec![], None);
    for u in &c.opts.users {
        let r = krb_send(&mut c.raw().await?, &krb_ask(u, &realm, &[18, 17, 23])).await?;
        if r.first() == Some(&0x6b) {
            found.push(u.clone());
            open.push(u.clone()); // a ticket without a password
            continue;
        }
        match krb_error(&r).context("bad Kerberos reply")?.0 {
            6 => {} // no such user
            68 => bail!("the server does not serve the realm {}", clean(&realm, 80)),
            25 | 18 | 23 | 14 => {
                found.push(u.clone());
                if rc4.is_none() {
                    let r = krb_send(&mut c.raw().await?, &krb_ask(u, &realm, &[23])).await?;
                    rc4 = match krb_error(&r).map(|e| e.0) {
                        Some(14) => Some(false),
                        Some(25) => Some(true),
                        _ => None,
                    };
                }
            }
            _ => {}
        }
    }
    c.set("kerberos.names_tested", c.opts.users.len());
    c.set("kerberos.users_found", found);
    c.set("kerberos.no_password_users", open);
    c.opt("kerberos.rc4", rc4);
    Ok(())
}

// ---- MQTT ----

fn mqtt_connect() -> Vec<u8> {
    // Always random: reusing a client ID would disconnect the real client.
    let id = format!("ph{}", hex(&rand::random::<[u8; 8]>()));
    let mut b = b"\0\x04MQTT\x04\x02\0\x1e\0".to_vec();
    b.push(id.len() as u8);
    b.extend(id.as_bytes());
    [&[0x10, b.len() as u8][..], &b].concat()
}

async fn mqtt_ask(c: &mut Conn) -> Result<u8> {
    c.send(&mqtt_connect()).await?;
    let r = c.exact(4).await?;
    if r[0] != 0x20 || r[1] != 2 || r[2] > 1 || r[3] > 5 {
        bail!("not MQTT");
    }
    let _ = c.send(&[0xe0, 0]).await;
    Ok(r[3])
}

pub async fn mqtt_probe(mut c: Conn) -> Result<Service> {
    mqtt_ask(&mut c).await?;
    Ok(Service {
        name: "mqtt".into(),
        ..Default::default()
    })
}

pub async fn mqtt(c: &Ctx) -> Result<()> {
    match mqtt_ask(&mut c.conn().await?).await? {
        0 => c.set("mqtt.anonymous", true),
        4 | 5 => c.set("mqtt.anonymous", false),
        x => bail!("MQTT refused with code {x}"),
    }
    Ok(())
}

// ---- X11 ----

async fn x11_ask(c: &mut Conn) -> Result<(u8, String)> {
    c.send(&[b'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0]).await?;
    let h = c.exact(8).await?;
    if h[0] > 2 || Rd(&h).u16(2) != Some(11) {
        bail!("not X11");
    }
    let n = Rd(&h).u16(6).unwrap() as usize * 4;
    let b = c.exact(n).await?;
    let t = if h[0] == 1 {
        let l = Rd(&b).u16(16).unwrap_or(0) as usize;
        b.get(32..32 + l)
    } else {
        b.get(..h[1] as usize)
    };
    Ok((h[0], clean_bytes(t.unwrap_or_default(), 100)))
}

pub async fn x11_probe(mut c: Conn) -> Result<Service> {
    let (_, t) = x11_ask(&mut c).await?;
    Ok(Service {
        name: "x11".into(),
        banner: Some(t),
        ..Default::default()
    })
}

pub async fn x11(c: &Ctx) -> Result<()> {
    let (s, t) = x11_ask(&mut c.conn().await?).await?;
    c.set("x11.open", s == 1);
    c.set("x11.message", clean(&t, 100));
    Ok(())
}

pub fn ntp_query() -> Vec<u8> {
    let mut m = vec![0x23];
    m.resize(48, 0);
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dns_srv_records() {
        let mut m = super::dns_query("_ldap.a.lab", 33, 1, false);
        m[2] = 0x80;
        m[7] = 1;
        // The owner points to the question; the target ends with "a.lab" from it.
        m.extend(b"\xc0\x0c\0\x21\0\x01\0\0\0\x01\0\x0b\0\0\0\x64\x01\x85\x02dc\xc0\x12");
        assert_eq!(super::dns_records(&m), [(33, "dc.a.lab:389".to_string())]);
        for n in 0..m.len() {
            super::dns_records(&m[..n]);
        }
        let l = m.len();
        m[l - 2..].copy_from_slice(&[0xc0, l as u8 - 2]); // points to itself
        assert!(super::dns_records(&m).is_empty());
    }
    #[test]
    fn dns_addresses() {
        let mut m = super::dns_query("a.lab", 28, 1, false);
        m[7] = 3;
        m.extend(b"\xc0\x0c\0\x1c\0\x01\0\0\0\x01\0\x10\xfd\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01");
        m.extend(b"\xc0\x0c\0\x01\0\x01\0\0\0\x01\0\x04\x0a\0\0\x05");
        m.extend(b"\xc0\x0c\0\x01\0\x01\0\0\0\x01\0\x02\x0a\0"); // wrong length
        assert_eq!(
            super::dns_records(&m),
            [(28, "fd00::1".to_string()), (1, "10.0.0.5".to_string())]
        );
    }
    #[test]
    fn dns_answers() {
        let mut b = version_query();
        b[2] = 0x84;
        b[7] = 1;
        b.extend(b"\xc0\x0c\0\x10\0\x03\0\0\0\0\0\x08\x079.18.24");
        let s = dns_service(&b);
        assert_eq!(
            (s.product.as_deref(), s.version.as_deref()),
            (Some("BIND"), Some("9.18.24"))
        );
        for n in 0..b.len() {
            dns_service(&b[..n]);
        }
        assert!(skip_name(&[3, b'a'], 0).is_none());
    }
    #[test]
    fn hostile_udp() {
        for n in 0..200usize {
            let b: Vec<u8> = (0..n).map(|i| (i * 37 + n) as u8).collect();
            let _ = (nbstat(&b), ipmi_parse(&b), krb_error(&b), snmp_engine(&b));
        }
    }
}
