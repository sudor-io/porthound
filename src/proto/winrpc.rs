//! Windows account policy (SAMR) and remote registry (WINREG) over SMB pipes. Read only.
use super::{
    Rd, from_utf16,
    smb::{Pipe, Refused, Session},
    utf16,
};
use crate::{engine::Ctx, model::clean};
use anyhow::{Context, Result, bail};

const SAMR: ([u8; 16], u16) = (
    [
        0x78, 0x57, 0x34, 0x12, 0x34, 0x12, 0xcd, 0xab, 0xef, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89,
        0xac,
    ],
    1,
);
const WINREG: ([u8; 16], u16) = (
    [
        0x01, 0xd0, 0x8c, 0x33, 0x44, 0x22, 0xf1, 0x31, 0xaa, 0xaa, 0x90, 0x00, 0x38, 0x00, 0x10,
        0x03,
    ],
    1,
);
const PTR: u32 = 0x20000;

fn words(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

fn pad(v: &mut Vec<u8>) {
    v.resize(v.len().next_multiple_of(4), 0);
}

/// Splits off the status code that ends every reply.
fn status(r: &[u8]) -> Result<(&[u8], u32)> {
    let n = r.len().checked_sub(4).context("short RPC reply")?;
    Ok((&r[..n], Rd(r).u32(n).unwrap()))
}

fn good(r: &[u8], what: &str) -> Result<Vec<u8>> {
    match status(r)? {
        (b, 0) => Ok(b.to_vec()),
        (_, 5 | 0xc000_0022) => Err(Refused(format!("{what}: access denied")).into()),
        (_, s) => bail!("{what}: status {s:08x}"),
    }
}

// ---- Accounts ----

#[derive(Debug, Default)]
pub struct Accounts {
    pub users: usize,
    min_length: Option<u16>,
    complexity: Option<bool>,
    lockout: Option<u16>,
}

impl Accounts {
    pub fn store(&self, c: &Ctx) {
        c.opt("windows.min_password_length", self.min_length);
        c.opt("windows.password_complexity", self.complexity);
        c.opt("windows.lockout_threshold", self.lockout);
    }
}

/// Counts accounts and reads the password rules. No account names are kept.
pub async fn accounts(s: &mut Session, host: &str) -> Result<Accounts> {
    let mut p = s.pipe("samr", SAMR).await?;
    let mut q = words(&[PTR]);
    let n = utf16(&format!("\\\\{host}\0"));
    q.extend(words(&[n.len() as u32 / 2, 0, n.len() as u32 / 2]));
    q.extend(n);
    pad(&mut q);
    q.extend(words(&[0x30])); // look up and list domains
    let server = good(&p.call(57, &q).await?, "accounts")?;

    let mut q = server.clone();
    q.extend(words(&[0, 8192]));
    let r = good(&p.call(6, &q).await?, "domain list")?;
    let name = domains(&r)
        .context("bad domain list")?
        .into_iter()
        .find(|d| !d.eq_ignore_ascii_case("Builtin"))
        .context("no account domain")?;

    let n = utf16(&name);
    let mut q = server.clone();
    q.extend((n.len() as u16).to_le_bytes());
    q.extend((n.len() as u16).to_le_bytes());
    q.extend(words(&[PTR, n.len() as u32 / 2, 0, n.len() as u32 / 2]));
    q.extend(n);
    let r = good(&p.call(5, &q).await?, "domain")?;
    let sid = r
        .get(4..)
        .filter(|s| s.len() >= 12 && Rd(&r).u32(0) != Some(0))
        .context("bad domain reply")?;

    let mut q = server;
    q.extend(words(&[0x305])); // read password rules and list accounts
    q.extend(sid);
    let domain = good(&p.call(7, &q).await?, "domain")?;
    let mut out = Accounts::default();
    // The fixed-size part sits at the end of the reply.
    let info = |r: Vec<u8>, n: usize| r.len().checked_sub(n).map(|o| r[o..].to_vec());
    if let Ok(r) = good(&p.call(8, &[&domain[..], &[1, 0]].concat()).await?, "rules") {
        if let Some(i) = info(r, 24) {
            out.min_length = Rd(&i).u16(0);
            out.complexity = Rd(&i).u32(4).map(|f| f & 1 != 0);
        }
    }
    if let Ok(r) = good(
        &p.call(8, &[&domain[..], &[12, 0]].concat()).await?,
        "lockout",
    ) {
        out.lockout = info(r, 20).and_then(|i| Rd(&i).u16(16));
    }
    let mut resume = 0;
    for _ in 0..200 {
        let mut q = domain.clone();
        q.extend(words(&[resume, 0x10, 65535])); // normal user accounts
        let r = p.call(13, &q).await?;
        let (b, st) = status(&r)?;
        if st != 0 && st != 0x105 {
            good(&r, "account list")?;
        }
        out.users += Rd(b).u32(b.len().saturating_sub(4)).unwrap_or(0) as usize;
        resume = Rd(b).u32(0).unwrap_or(0);
        if st == 0 {
            break;
        }
    }
    Ok(out)
}

const LSA: ([u8; 16], u16) = (
    [
        0x78, 0x57, 0x34, 0x12, 0x34, 0x12, 0xcd, 0xab, 0xef, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89,
        0xab,
    ],
    0,
);

/// The ID that starts every account ID in the domain. Windows domain controllers show it to
/// anonymous sessions.
pub async fn domain_sid(s: &mut Session, host: &str) -> Result<String> {
    let mut p = s.pipe("lsarpc", LSA).await?;
    let mut q = words(&[PTR]);
    let n = utf16(&format!("\\\\{host}\0"));
    q.extend(words(&[n.len() as u32 / 2, 0, n.len() as u32 / 2]));
    q.extend(n);
    pad(&mut q);
    q.extend(words(&[24, 0, 0, 0, 0, 0, 0x0200_0000])); // whatever rights we have
    let mut q = good(&p.call(44, &q).await?, "policy")?;
    q.extend([5, 0]); // account domain
    let r = good(&p.call(7, &q).await?, "policy")?;
    sid(&r).context("bad policy reply")
}

fn sid(b: &[u8]) -> Option<String> {
    let r = Rd(b);
    if r.u32(0)? == 0 || r.u32(16)? == 0 {
        return None;
    }
    let mut o = 20;
    if r.u32(12)? != 0 {
        let len = r.u32(o + 8)? as usize;
        o = o.checked_add(12)?.checked_add(len.checked_mul(2)?)?;
        o = o.checked_next_multiple_of(4)?;
    }
    let n = r.u8(o + 5)?.min(15) as usize;
    let mut out = format!("S-{}-{}", r.u8(o + 4)?, r.b32(o + 8)?);
    for i in 0..n {
        out += &format!("-{}", r.u32(o + 12 + i * 4)?);
    }
    Some(out)
}

fn domains(b: &[u8]) -> Option<Vec<String>> {
    let r = Rd(b);
    let n = r.u32(8)?.min(50) as usize;
    let mut o = 20 + n * 12;
    let mut out = vec![];
    for _ in 0..n {
        let len = r.u32(o + 8)? as usize;
        out.push(from_utf16(r.at(o + 12, len.checked_mul(2)?)?));
        o = (o + 12 + len * 2).next_multiple_of(4);
    }
    Some(out)
}

// ---- Registry ----

pub struct Registry<'a> {
    p: Pipe<'a>,
    root: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Reg {
    Text(String),
    Number(u32),
}

fn name(s: &str) -> Vec<u8> {
    let n = utf16(&format!("{s}\0"));
    let mut o = (n.len() as u16).to_le_bytes().repeat(2);
    o.extend(words(&[PTR, n.len() as u32 / 2, 0, n.len() as u32 / 2]));
    o.extend(n);
    pad(&mut o);
    o
}

impl<'a> Registry<'a> {
    pub async fn open(s: &'a mut Session) -> Result<Registry<'a>> {
        let mut p = s
            .pipe("winreg", WINREG)
            .await
            .context("remote registry (is the Remote Registry service running?)")?;
        let root = good(&p.call(2, &words(&[0, 0x0200_0000])).await?, "registry")?;
        Ok(Registry { p, root })
    }

    /// None: the key does not exist.
    pub async fn key(&mut self, path: &str) -> Result<Option<Vec<u8>>> {
        let mut q = self.root.clone();
        q.extend(name(path));
        q.extend(words(&[0, 0x20019])); // read only
        let r = self.p.call(15, &q).await?;
        match status(&r)?.1 {
            2 => Ok(None),
            _ => good(&r, path).map(Some),
        }
    }

    /// None: the value does not exist.
    pub async fn value(&mut self, key: &[u8], n: &str) -> Result<Option<Reg>> {
        let mut q = key.to_vec();
        q.extend(name(n));
        q.extend(words(&[
            PTR,
            0,
            PTR + 4,
            4096,
            0,
            0,
            PTR + 8,
            4096,
            PTR + 12,
            0,
        ]));
        let r = self.p.call(17, &q).await?;
        if status(&r)?.1 == 2 {
            return Ok(None);
        }
        let b = good(&r, n)?;
        let r = Rd(&b);
        let (Some(ty), Some(len)) = (r.u32(4), r.u32(20)) else {
            return Ok(None);
        };
        let d = r.at(24, len as usize).context("bad registry reply")?;
        Ok(match ty {
            1 | 2 => Some(Reg::Text(clean(
                from_utf16(d).split('\0').next().unwrap_or(""),
                300,
            ))),
            4 => Rd(d).u32(0).map(Reg::Number),
            _ => None,
        })
    }

    pub async fn keys(&mut self, key: &[u8]) -> Result<Vec<String>> {
        let mut out = vec![];
        for i in 0..2000u32 {
            let mut q = key.to_vec();
            q.extend(words(&[i]));
            q.extend([0, 0, 0, 2]); // length 0, room for 512 bytes
            q.extend(words(&[PTR, 256, 0, 0, PTR + 4]));
            q.extend([0, 0, 0, 2]); // the class, which Samba insists on
            q.extend(words(&[PTR + 8, 256, 0, 0, PTR + 12, 0, 0]));
            let r = self.p.call(9, &q).await?;
            match status(&r)?.1 {
                259 => break, // no more
                _ => {
                    let b = good(&r, "key list")?;
                    let n = Rd(&b).u32(16).context("bad key list")? as usize;
                    out.push(
                        from_utf16(
                            Rd(&b)
                                .at(20, n.checked_mul(2).context("bad key list")?)
                                .context("bad key list")?,
                        )
                        .trim_end_matches('\0')
                        .to_string(),
                    );
                }
            }
        }
        Ok(out)
    }

    pub async fn close(&mut self, key: &[u8]) {
        let _ = self.p.call(5, key).await;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_sid() {
        let mut b = super::words(&[1, 5, 0x0006_0004, 2, 3, 3, 0, 2]);
        b.extend(super::utf16("AB"));
        b.extend(super::words(&[4]));
        b.extend([1, 4, 0, 0, 0, 0, 0, 5]);
        b.extend(super::words(&[21, 1, 2, 3]));
        assert_eq!(super::sid(&b).as_deref(), Some("S-1-5-21-1-2-3"));
        for n in 0..b.len() {
            assert_eq!(super::sid(&b[..n]), None);
        }
    }
}
