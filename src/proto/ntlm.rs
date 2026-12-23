//! NTLM: Windows services hand out host and domain names before any login.
use super::utf16;
use super::{Rd, filetime, from_utf16};
use crate::{creds::Login, crypto, engine::Ctx, model::clean};
use anyhow::{Context, Result};

pub fn negotiate() -> Vec<u8> {
    first(0xa2888207)
}

/// For connections that TLS already protects, where NTLM must not sign as well.
pub fn negotiate_unsigned() -> Vec<u8> {
    first(0xa2880207)
}

fn first(flags: u32) -> Vec<u8> {
    let mut m = b"NTLMSSP\0\x01\0\0\0".to_vec();
    m.extend(flags.to_le_bytes());
    m.extend([0; 16]);
    m.extend([10, 0, 0, 0, 0, 0, 0, 15]);
    m
}

/// An anonymous login: no user, no password.
pub fn anonymous() -> Vec<u8> {
    let mut m = b"NTLMSSP\0\x03\0\0\0".to_vec();
    let field =
        |l: u16, o: u32| [&l.to_le_bytes()[..], &l.to_le_bytes(), &o.to_le_bytes()].concat();
    m.extend(field(1, 72));
    for _ in 0..5 {
        m.extend(field(0, 73));
    }
    m.extend(0xa2888a05u32.to_le_bytes());
    m.extend([10, 0, 0, 0, 0, 0, 0, 15]);
    m.push(0);
    m
}

/// Answers a challenge with NTLMv2. Returns the message and the session key.
/// `binding` is the hash of the server's TLS certificate, which stops relaying.
pub fn authenticate(
    reply: &[u8],
    l: &Login,
    binding: Option<&[u8]>,
    sign: bool,
) -> Result<(Vec<u8>, [u8; 16])> {
    let i = reply
        .windows(12)
        .position(|w| w == b"NTLMSSP\0\x02\0\0\0")
        .context("no NTLM challenge")?;
    let r = Rd(&reply[i..]);
    let challenge = r.at(24, 8).context("short NTLM challenge")?;
    let info = r
        .at(
            r.u32(44).context("short")? as usize,
            r.u16(40).context("short")? as usize,
        )
        .context("short NTLM challenge")?;
    let (domain, user) = match l.user.split_once('\\') {
        // "." means the machine itself.
        Some((d, u)) => (if d == "." { "" } else { d }, u.trim_start_matches('\\')), // 'CORP\\user' in YAML quotes keeps both
        None => ("", l.user.as_str()), // user@domain works as it is
    };
    let password = l
        .password
        .as_ref()
        .context("a Windows login needs a password")?;
    let v2 = crypto::hmac_md5(
        &crypto::md4(&utf16(password.get())),
        &utf16(&format!("{}{domain}", user.to_uppercase())),
    );

    // Repeat what the server said about itself, and add the certificate hash.
    let (mut av, mut time, mut o) = (vec![], None, 0);
    let b = Rd(info);
    while let (Some(id), Some(n)) = (b.u16(o), b.u16(o + 2)) {
        let Some(v) = b.at(o + 4, n as usize).filter(|_| id != 0) else {
            break;
        };
        if id == 7 {
            time = Some(v.to_vec());
        }
        av.extend(&info[o..o + 4 + n as usize]);
        o += 4 + n as usize;
    }
    if let Some(h) = binding {
        let d = [b"tls-server-end-point:", h].concat();
        av.extend([10, 0, 16, 0]);
        av.extend(crypto::md5(
            &[&[0; 16][..], &(d.len() as u32).to_le_bytes(), &d].concat(),
        ));
    }
    av.extend([0; 4]);
    let time = time.filter(|t| t.len() == 8).unwrap_or_else(|| {
        ((crate::model::now() + 11_644_473_600) * 10_000_000)
            .to_le_bytes()
            .to_vec()
    });
    let client = rand::random::<[u8; 8]>();
    let blob = [
        &[1, 1, 0, 0, 0, 0, 0, 0][..],
        &time,
        &client,
        &[0; 4],
        &av,
        &[0; 4],
    ]
    .concat();
    let proof = crypto::hmac_md5(&v2, &[challenge, &blob].concat());
    let key = crypto::hmac_md5(&v2, &proof);

    let nt = [&proof[..], &blob].concat();
    let fields = [
        vec![0; 24],
        nt,
        utf16(domain),
        utf16(user),
        utf16("PORTHOUND"),
        vec![],
    ];
    let mut m = b"NTLMSSP\0\x03\0\0\0".to_vec();
    let mut at = 72;
    for f in &fields {
        m.extend((f.len() as u16).to_le_bytes());
        m.extend((f.len() as u16).to_le_bytes());
        m.extend((at as u32).to_le_bytes());
        at += f.len();
    }
    let flags = 0xa288_0205u32 | if sign { 0x8010 } else { 0 };
    m.extend(flags.to_le_bytes());
    m.extend([10, 0, 0, 0, 0, 0, 0, 15]);
    m.extend(fields.concat());
    Ok((m, key))
}

#[derive(Default, Debug, PartialEq)]
pub struct Challenge {
    pub computer: Option<String>,
    pub domain: Option<String>,
    pub dns_computer: Option<String>,
    pub dns_domain: Option<String>,
    pub forest: Option<String>,
    pub os_version: Option<String>,
    pub time: Option<u64>,
}

/// Finds and reads an NTLM challenge anywhere in `b`.
pub fn parse(b: &[u8]) -> Option<Challenge> {
    let i = b.windows(12).position(|w| w == b"NTLMSSP\0\x02\0\0\0")?;
    let r = Rd(&b[i..]);
    let flags = r.u32(20)?;
    let mut c = Challenge::default();
    if flags & 0x0200_0000 != 0 {
        if let (Some(a), Some(n), Some(bl)) = (r.u8(48), r.u8(49), r.u16(50)) {
            if a > 0 {
                c.os_version = Some(format!("{a}.{n}.{bl}"));
            }
        }
    }
    let (len, off) = (r.u16(40)? as usize, r.u32(44)? as usize);
    let info = Rd(r.at(off, len)?);
    let mut o = 0;
    while let (Some(id), Some(n)) = (info.u16(o), info.u16(o + 2)) {
        let Some(v) = info.at(o + 4, n as usize) else {
            break;
        };
        let s = Some(clean(&from_utf16(v), 255)).filter(|s| !s.is_empty());
        match id {
            0 => break,
            1 => c.computer = s,
            2 => c.domain = s,
            3 => c.dns_computer = s,
            4 => c.dns_domain = s,
            5 => c.forest = s,
            7 => c.time = Rd(v).u64(0).and_then(filetime),
            _ => {}
        }
        o += 4 + n as usize;
    }
    Some(c)
}

pub fn store(c: &Ctx, n: &Challenge) {
    c.opt("windows.computer", n.computer.clone());
    c.opt("windows.domain", n.domain.clone());
    c.opt("windows.dns_computer", n.dns_computer.clone());
    c.opt("windows.dns_domain", n.dns_domain.clone());
    c.opt("windows.forest", n.forest.clone());
    c.opt("windows.version", n.os_version.clone());
    c.set("windows.ntlm_disclosure", true);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::utf16;
    #[test]
    fn reads_challenge() {
        let mut info = vec![];
        for (id, s) in [
            (2u16, "CORP"),
            (1, "DC1"),
            (4, "corp.local"),
            (3, "dc1.corp.local"),
        ] {
            let v = utf16(s);
            info.extend(id.to_le_bytes());
            info.extend((v.len() as u16).to_le_bytes());
            info.extend(v);
        }
        info.extend([0; 4]);
        let mut m = b"junkNTLMSSP\0\x02\0\0\0".to_vec();
        m.extend([0; 8]);
        m.extend(0x0200_0000u32.to_le_bytes());
        m.extend([0; 16]);
        m.extend((info.len() as u16).to_le_bytes());
        m.extend((info.len() as u16).to_le_bytes());
        m.extend(56u32.to_le_bytes());
        m.extend([10, 0, 0x7c, 0x4f, 0, 0, 0, 15]);
        m.extend(info);
        let c = parse(&m).unwrap();
        assert_eq!(c.computer.as_deref(), Some("DC1"));
        assert_eq!(c.dns_domain.as_deref(), Some("corp.local"));
        assert_eq!(c.os_version.as_deref(), Some("10.0.20348"));
        for n in 0..m.len() {
            let _ = parse(&m[..n]); // must never panic
        }
    }
}
