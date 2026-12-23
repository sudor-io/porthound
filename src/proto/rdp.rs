//! RDP: which security layers the server accepts, and names from NTLM.
use super::{
    Rd,
    ber::{cat, int, octets, seq},
    ntlm,
};
use crate::{engine::Ctx, model::Service, net::Conn};
use anyhow::{Result, bail};

const TLS: u32 = 1;
const NLA: u32 = 2;

#[derive(Debug, PartialEq)]
enum Answer {
    Selected(u32),
    Refused(u32),
    /// An old server that does not negotiate: standard RDP security only.
    Legacy,
}

fn request(p: u32) -> Vec<u8> {
    let mut m = vec![3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0];
    m.extend(p.to_le_bytes());
    m
}

fn parse(b: &[u8]) -> Option<Answer> {
    if b.len() < 11 || b[0] != 3 || b[1] != 0 || b[5] & 0xf0 != 0xd0 {
        return None;
    }
    match b.get(11) {
        Some(2) => Some(Answer::Selected(Rd(b).u32(15)?)),
        Some(3) => Some(Answer::Refused(Rd(b).u32(15)?)),
        _ => Some(Answer::Legacy),
    }
}

async fn ask(c: &mut Conn, p: u32) -> Result<Answer> {
    c.send(&request(p)).await?;
    let h = c.exact(4).await?;
    let n = Rd(&h).b16(2).unwrap() as usize;
    if h[0] != 3 || !(11..=64).contains(&n) {
        bail!("not RDP");
    }
    let b = [h, c.exact(n - 4).await?].concat();
    match parse(&b) {
        Some(a) => Ok(a),
        None => bail!("not RDP"),
    }
}

pub async fn probe(mut c: Conn) -> Result<Service> {
    ask(&mut c, TLS | NLA).await?;
    Ok(Service {
        name: "rdp".into(),
        ..Default::default()
    })
}

pub async fn starttls(c: &mut Conn) -> Result<()> {
    match ask(c, TLS | NLA).await? {
        Answer::Selected(1 | 2) => Ok(()),
        _ => bail!("no TLS"),
    }
}

pub async fn run(c: &Ctx) -> Result<()> {
    let std = ask(&mut c.raw().await?, 0).await?;
    let tls = ask(&mut c.raw().await?, TLS).await?;
    let nla = ask(&mut c.raw().await?, NLA | TLS).await?;
    let std_ok = matches!(std, Answer::Selected(0) | Answer::Legacy);
    let tls_ok = tls == Answer::Selected(1);
    c.set("rdp.standard_security", std_ok);
    c.set("rdp.tls", tls_ok);
    c.set("rdp.nla", nla == Answer::Selected(2));
    c.set("rdp.nla_required", !std_ok && !tls_ok);
    if nla == Answer::Selected(2) {
        let mut s = c.raw().await?;
        ask(&mut s, NLA | TLS).await?;
        let mut s = s.tls(&c.t.host).await?;
        let token = seq(&[cat(0xa0, &[octets(&ntlm::negotiate())])]);
        s.send(&seq(&[cat(0xa0, &[int(6)]), cat(0xa1, &[seq(&[token])])]))
            .await?;
        if let Some(n) = ntlm::parse(&s.recv().await?) {
            ntlm::store(c, &n);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn answers() {
        let mut b = vec![3, 0, 0, 19, 14, 0xd0, 0, 0, 0, 0, 0, 2, 0, 8, 0, 2, 0, 0, 0];
        assert_eq!(parse(&b), Some(Answer::Selected(2)));
        b[11] = 3;
        b[15] = 5;
        assert_eq!(parse(&b), Some(Answer::Refused(5)));
        assert_eq!(parse(&b[..11]), Some(Answer::Legacy));
        assert_eq!(parse(b"HTTP/1.1 400"), None);
    }
}
