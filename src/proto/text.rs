//! Line-based services: FTP, SMTP, IMAP, POP3, Telnet, and VNC's short handshake.
use super::{Rd, ntlm};
use crate::{
    engine::Ctx,
    model::{clean, clean_bytes},
    net::Conn,
};
use anyhow::{Context, Result, bail};
use base64::Engine;

/// A reply such as "250-first / 250 last". Returns the code and all lines.
pub async fn reply(c: &mut Conn) -> Result<(u16, Vec<String>)> {
    let mut out: Vec<String> = vec![];
    for _ in 0..200 {
        let l = c.line().await?;
        let code = l.get(..3).and_then(|x| x.parse::<u16>().ok());
        let last = l.as_bytes().get(3) != Some(&b'-');
        out.push(clean(&l, 500));
        if let (Some(n), true) = (code, last) {
            return Ok((n, out));
        }
    }
    bail!("reply never ended")
}

pub async fn cmd(c: &mut Conn, s: &str) -> Result<(u16, Vec<String>)> {
    c.send(format!("{s}\r\n").as_bytes()).await?;
    reply(c).await
}

pub async fn ftp(c: &Ctx) -> Result<()> {
    let mut k = c.conn().await?;
    if reply(&mut k).await?.0 != 220 {
        bail!("FTP server is not accepting users");
    }
    let (n, f) = cmd(&mut k, "FEAT").await?;
    let feats: Vec<String> = f
        .iter()
        .filter(|_| n == 211)
        .skip(1)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.starts_with("211"))
        .collect();
    let tls = c.service().tls || matches!(cmd(&mut k, "AUTH TLS").await?.0, 234 | 334);
    c.set("ftp.tls", tls);
    c.set("ftp.features", feats);
    // A new connection: after AUTH TLS the server expects a handshake.
    drop(k);
    let mut k = c.conn().await?;
    reply(&mut k).await?;
    let (mut n, _) = cmd(&mut k, "USER anonymous").await?;
    if n == 331 {
        n = cmd(&mut k, "PASS porthound@example.invalid").await?.0;
    }
    match n {
        230 | 232 => {
            c.set("ftp.anonymous", true);
            if let Ok((215, l)) = cmd(&mut k, "SYST").await {
                c.set("ftp.system", l.join(" "));
            }
        }
        500..=599 => c.set("ftp.anonymous", false),
        // 421 and other temporary answers prove nothing.
        _ => bail!("anonymous login test got reply {n}"),
    }
    let _ = k.send(b"QUIT\r\n").await;
    Ok(())
}

pub async fn smtp(c: &Ctx) -> Result<()> {
    let mut k = c.conn().await?;
    reply(&mut k).await?;
    let (n, ext) = cmd(&mut k, "EHLO porthound.invalid").await?;
    if n != 250 {
        bail!("EHLO refused ({n})");
    }
    let ext: Vec<String> = ext
        .iter()
        .skip(1)
        .filter_map(|l| l.get(4..))
        .map(|s| s.to_uppercase())
        .collect();
    let auth = ext.iter().find(|e| e.starts_with("AUTH")).cloned();
    if !c.service().tls {
        c.set("smtp.starttls", ext.iter().any(|e| e == "STARTTLS"));
        c.set(
            "smtp.auth_without_tls",
            auth.as_deref()
                .is_some_and(|a| a.contains("PLAIN") || a.contains("LOGIN")),
        );
    }
    c.set("smtp.extensions", ext);
    // Ask about a name that cannot exist: 25x here means VRFY tells us nothing.
    let real = cmd(&mut k, "VRFY postmaster").await?.0;
    let fake = cmd(&mut k, "VRFY porthound-no-such-user").await?.0;
    c.set(
        "smtp.vrfy",
        matches!(real, 250 | 251) && matches!(fake, 550..=559),
    );
    if auth.is_some_and(|a| a.contains("NTLM")) {
        let t = base64::engine::general_purpose::STANDARD.encode(ntlm::negotiate());
        if let Ok((334, l)) = cmd(&mut k, &format!("AUTH NTLM {t}")).await {
            let b = base64::engine::general_purpose::STANDARD
                .decode(l[0].get(4..).unwrap_or("").trim());
            if let Some(n) = b.ok().and_then(|b| ntlm::parse(&b)) {
                ntlm::store(c, &n);
            }
        }
    }
    Ok(())
}

pub async fn mail(c: &Ctx) -> Result<()> {
    if c.service().tls {
        return Ok(());
    }
    let imap = c.service().name == "imap";
    let mut k = c.conn().await?;
    k.line().await?;
    k.send(if imap {
        b"a CAPABILITY\r\n"
    } else {
        b"CAPA\r\n"
    })
    .await?;
    let r = k
        .drain(c.net.timeout(), std::time::Duration::from_millis(300), 8192)
        .await;
    if r.is_empty() {
        bail!("no capability reply");
    }
    let t = String::from_utf8_lossy(&r).to_uppercase();
    c.set(
        "mail.starttls",
        t.contains(if imap { "STARTTLS" } else { "STLS" }),
    );
    c.set(
        "mail.login_without_tls",
        if imap {
            !t.contains("LOGINDISABLED")
        } else {
            t.lines()
                .any(|l| l.trim() == "USER" || l.starts_with("SASL PLAIN"))
        },
    );
    Ok(())
}

pub async fn starttls(c: &mut Conn, name: &str) -> Result<()> {
    match name {
        "smtp" => {
            reply(c).await?;
            cmd(c, "EHLO porthound.invalid").await?;
            if cmd(c, "STARTTLS").await?.0 != 220 {
                bail!("STARTTLS refused");
            }
        }
        "ftp" => {
            reply(c).await?;
            if cmd(c, "AUTH TLS").await?.0 != 234 {
                bail!("AUTH TLS refused");
            }
        }
        "imap" => {
            c.line().await?;
            c.send(b"a STARTTLS\r\n").await?;
            if !c.line().await?.starts_with("a OK") {
                bail!("STARTTLS refused");
            }
        }
        "pop3" => {
            c.line().await?;
            c.send(b"STLS\r\n").await?;
            if !c.line().await?.starts_with("+OK") {
                bail!("STLS refused");
            }
        }
        _ => bail!("no STARTTLS for {name}"),
    }
    Ok(())
}

pub fn telnet_text(b: &[u8]) -> String {
    let (mut o, mut i) = (vec![], 0);
    while i < b.len() {
        if b[i] != 255 {
            o.push(b[i]);
            i += 1;
        } else if b.get(i + 1) == Some(&250) {
            i = b[i..]
                .windows(2)
                .position(|w| w == [255, 240])
                .map_or(b.len(), |e| i + e + 2);
        } else {
            i += 3;
        }
    }
    clean_bytes(&o, 200)
}

pub async fn vnc(c: &Ctx) -> Result<()> {
    let mut k = c.conn().await?;
    let v = k.exact(12).await?;
    let minor: u32 = std::str::from_utf8(&v[8..11])
        .ok()
        .and_then(|x| x.parse().ok())
        .unwrap_or(3);
    k.send(if minor >= 8 {
        b"RFB 003.008\n"
    } else if minor == 7 {
        b"RFB 003.007\n"
    } else {
        b"RFB 003.003\n"
    })
    .await?;
    let types: Vec<u8> = if minor >= 7 {
        let n = k.exact(1).await?[0] as usize;
        k.exact(n).await?
    } else {
        vec![Rd(&k.exact(4).await?).b32(0).context("bad VNC reply")? as u8]
    };
    if types.is_empty() || types == [0] {
        // Often "too many security failures". It says nothing about the real settings.
        let l = Rd(&k.exact(4).await?).b32(0).unwrap() as usize;
        bail!(
            "VNC refused: {}",
            clean_bytes(&k.exact(l.min(500)).await?, 200)
        );
    }
    let mut names: Vec<String> = types
        .iter()
        .map(|t| match t {
            1 => "None".into(),
            2 => "VNC Authentication".into(),
            16 => "Tight".into(),
            18 => "TLS".into(),
            19 => "VeNCrypt".into(),
            30 | 35 => "Apple".into(),
            x => format!("type {x}"),
        })
        .collect();
    let mut none = types.contains(&1);
    if types.contains(&19) && minor >= 8 {
        // VeNCrypt is a wrapper. What matters is the subtype inside.
        k.send(&[19]).await?;
        k.exact(2).await?;
        k.send(&[0, 2]).await?;
        if k.exact(1).await? == [0] {
            let n = k.exact(1).await?[0] as usize;
            for s in k.exact(n * 4).await?.chunks_exact(4) {
                let s = u32::from_be_bytes(s.try_into().unwrap());
                let l = match s {
                    256 => "Plain",
                    257 => "TLSNone",
                    258 => "TLSVnc",
                    259 => "TLSPlain",
                    260 => "X509None",
                    261 => "X509Vnc",
                    262 => "X509Plain",
                    _ => "other",
                };
                none |= matches!(s, 257 | 260);
                names.push(format!("VeNCrypt {l}"));
            }
        }
    }
    c.set("vnc.security_types", names);
    c.set("vnc.no_auth", none);
    c.set("vnc.classic_auth", types.contains(&2));
    Ok(())
}
