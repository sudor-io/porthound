//! SMB: dialects, signing, host information and anonymous (null) sessions.
use super::{Rd, dcerpc, ntlm, utf16, winrpc};
use crate::{
    creds::Login,
    crypto,
    engine::Ctx,
    model::Service,
    net::{Conn, Net},
};
use anyhow::{Context, Result, anyhow, bail};
use std::net::IpAddr;

/// Windows without SMB1 wants its real name here, which we may not know.
const REFUSED_NAME: &str = "NetBIOS session refused";
const MORE: u32 = 0xc000_0016;

async fn open(net: &Net, ip: IpAddr, port: u16) -> Result<Conn> {
    let mut c = net.tcp(ip, port).await?;
    if port == 139 {
        let enc = |n: &str, last: u8| {
            let mut b: Vec<u8> = format!("{n:<15}").into_bytes();
            b.push(last);
            let mut o = vec![32];
            o.extend(b.iter().flat_map(|x| [b'A' + (x >> 4), b'A' + (x & 15)]));
            o.push(0);
            o
        };
        let mut m = vec![0x81, 0, 0, 68];
        m.extend(enc("*SMBSERVER", 0x20));
        m.extend(enc("PORTHOUND", 0));
        c.send(&m).await?;
        match c.exact(4).await?[0] {
            0x82 => {}
            0x83 => bail!(REFUSED_NAME),
            _ => bail!("not NetBIOS"),
        }
    }
    Ok(c)
}

async fn xfer(c: &mut Conn, m: &[u8]) -> Result<Vec<u8>> {
    let mut b = (m.len() as u32).to_be_bytes().to_vec();
    b.extend(m);
    c.send(&b).await?;
    loop {
        let h = c.exact(4).await?;
        if h[0] == 0x85 {
            continue; // keep-alive
        }
        if h[0] != 0 {
            bail!("not SMB");
        }
        let r = c
            .exact(u32::from_be_bytes([0, h[1], h[2], h[3]]) as usize)
            .await?;
        // STATUS_PENDING: the real answer follows.
        if r.starts_with(b"\xfeSMB") && Rd(&r).u32(8) == Some(0x103) {
            continue;
        }
        return Ok(r);
    }
}

fn smb1_negotiate() -> Vec<u8> {
    let mut m = b"\xffSMB\x72".to_vec();
    m.extend([0, 0, 0, 0, 0x18, 0x01, 0xc8]);
    m.extend([0; 12]);
    m.extend([0xff, 0xff, 0xfe, 0xff, 0, 0, 0, 0]);
    let d = b"\x02NT LM 0.12\0";
    m.push(0);
    m.extend((d.len() as u16).to_le_bytes());
    m.extend(d);
    m
}

/// The server answered, and said no.
#[derive(Debug)]
pub struct Refused(pub String);
impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Refused {}

pub struct Session {
    c: Conn,
    id: u64,
    tree: u32,
    msg: u64,
    dialect: u16,
    /// Set after a login. Every later message is signed with it.
    key: Option<[u8; 16]>,
    /// SMB 3.1.1 ties the signing key to every message of the handshake.
    hash: Vec<u8>,
}

impl Session {
    fn new(c: Conn) -> Self {
        Session {
            c,
            id: 0,
            tree: 0,
            msg: 0,
            dialect: 0,
            key: None,
            hash: vec![0; 64],
        }
    }

    async fn call(&mut self, cmd: u16, body: &[u8]) -> Result<(u32, Vec<u8>)> {
        let mut m = b"\xfeSMB\x40\0\x01\0\0\0\0\0".to_vec();
        m.extend(cmd.to_le_bytes());
        m.extend(31u16.to_le_bytes());
        m.extend((if self.key.is_some() { 8u32 } else { 0 }).to_le_bytes());
        m.extend([0; 4]);
        m.extend(self.msg.to_le_bytes());
        m.extend([0; 4]);
        m.extend(self.tree.to_le_bytes());
        m.extend(self.id.to_le_bytes());
        m.extend([0; 16]);
        m.extend(body);
        if let Some(k) = &self.key {
            let sig = if self.dialect >= 0x300 {
                crypto::aes_cmac(k, &m)
            } else {
                crypto::hmac_sha256(k, &m)
            };
            m[48..64].copy_from_slice(&sig[..16]);
        }
        self.msg += 1;
        let r = xfer(&mut self.c, &m).await?;
        if !r.starts_with(b"\xfeSMB") || r.len() < 64 {
            bail!("not SMB2");
        }
        let h = Rd(&r);
        let st = h.u32(8).unwrap();
        if self.key.is_none() && cmd < 2 {
            self.hash = crypto::sha512(&[&self.hash[..], &m].concat());
            // The final answer to a login is not part of the hash.
            if cmd == 0 || st == MORE {
                self.hash = crypto::sha512(&[&self.hash[..], &r].concat());
            }
        }
        // Slow answers are "async" and carry other data where the tree ID normally is,
        // so take each ID only from the reply that creates it.
        match cmd {
            1 => self.id = h.u64(40).unwrap(),
            3 => self.tree = h.u32(36).unwrap(),
            _ => {}
        }
        Ok((st, r))
    }

    async fn share(&mut self, host: &str, name: &str) -> Result<()> {
        let path = utf16(&format!("\\\\{host}\\{name}"));
        let mut b = vec![9, 0, 0, 0, 72, 0];
        b.extend((path.len() as u16).to_le_bytes());
        b.extend(path);
        ok(self.call(3, &b).await?.0, name)
    }

    /// Opens a named pipe on IPC$ and binds it to an RPC interface.
    pub async fn pipe(&mut self, name: &str, i: ([u8; 16], u16)) -> Result<Pipe<'_>> {
        let n = utf16(name);
        let mut b = vec![57, 0, 0, 0, 2, 0, 0, 0];
        b.extend([0; 16]);
        for v in [0x0012_019fu32, 0, 7, 1, 0] {
            b.extend(v.to_le_bytes());
        }
        b.extend([120, 0]);
        b.extend((n.len() as u16).to_le_bytes());
        b.extend([0; 8]);
        b.extend(n);
        let mut last = Ok(());
        // Windows starts some of these services on the first request.
        for wait in [0, 1, 2] {
            tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
            let (st, r) = self.call(5, &b).await?;
            last = ok(st, "pipe");
            if last.is_ok() {
                let fid = Rd(&r).at(64 + 64, 16).context("short reply")?.to_vec();
                let mut p = Pipe { s: self, fid };
                p.send(&dcerpc::bind(i)).await?;
                if !dcerpc::is_bind_reply(&p.read().await?) {
                    bail!("{name}: bind refused");
                }
                return Ok(p);
            }
            if matches!(st, 0xc000_0022 | 0xc000_0203) {
                break;
            }
        }
        Err(last.unwrap_err())
    }
}

pub struct Pipe<'a> {
    s: &'a mut Session,
    fid: Vec<u8>,
}

impl Pipe<'_> {
    async fn send(&mut self, m: &[u8]) -> Result<()> {
        let mut b = vec![49, 0, 112, 0];
        b.extend((m.len() as u32).to_le_bytes());
        b.extend([0; 8]);
        b.extend(&self.fid);
        b.extend([0; 16]);
        b.extend(m);
        ok(self.s.call(9, &b).await?.0, "write")
    }

    async fn read(&mut self) -> Result<Vec<u8>> {
        let mut b = vec![49, 0, 0x50, 0];
        b.extend(16384u32.to_le_bytes());
        b.extend([0; 8]);
        b.extend(&self.fid);
        b.extend([0; 17]);
        let (st, r) = self.s.call(8, &b).await?;
        if st != 0x8000_0005 {
            ok(st, "read")?; // the other code means "more to come"
        }
        let h = Rd(&r);
        let (o, n) = (
            h.u8(66).context("short")? as usize,
            h.u32(68).context("short")? as usize,
        );
        Ok(h.at(o, n).context("short read")?.to_vec())
    }

    /// Calls a function and returns its result data.
    pub async fn call(&mut self, op: u16, stub: &[u8]) -> Result<Vec<u8>> {
        self.send(&dcerpc::request(op, stub)).await?;
        let (mut raw, mut out) = (vec![], vec![]);
        loop {
            while raw.len() < 16 || raw.len() < Rd(&raw).u16(8).unwrap() as usize {
                let r = self.read().await?;
                if r.is_empty() || raw.len() > crate::net::MAX_READ {
                    bail!("bad RPC reply");
                }
                raw.extend(r);
            }
            let n = Rd(&raw).u16(8).unwrap() as usize;
            if n < 24 {
                bail!("bad RPC reply");
            }
            let p: Vec<u8> = raw.drain(..n).collect();
            match p[2] {
                2 => out.extend(&p[24..]),
                3 => match Rd(&p).u32(24) {
                    Some(5) => return Err(Refused("access denied".into()).into()),
                    x => bail!("RPC fault {:08x}", x.unwrap_or(0)),
                },
                _ => bail!("unexpected RPC reply"),
            }
            if p[3] & 2 != 0 {
                return Ok(out);
            }
            if out.len() > crate::net::MAX_READ {
                bail!("RPC reply too large");
            }
        }
    }
}

fn ok(st: u32, what: &str) -> Result<()> {
    match st {
        0 => Ok(()),
        // Access denied, logon failure, account restriction, name not found.
        0xc000_0022 | 0xc000_006d | 0xc000_006e | 0xc000_0034 | 0xc000_00cc => {
            Err(Refused(format!("{what}: status {st:08x}")).into())
        }
        _ => Err(anyhow!("{what}: status {st:08x}")),
    }
}

/// Logs in and connects to IPC$. Exactly one attempt, so it cannot lock the account by itself.
use crate::creds::BadLogin;

pub async fn login(c: &Ctx, l: &Login) -> Result<Session> {
    let mut s = Session::new(open(&c.net, c.t.ip, c.t.port).await?);
    let (dialect, _, _) = negotiate(&mut s, &[0x202, 0x210, 0x300, 0x302, 0x311])
        .await?
        .context("no common SMB version")?;
    s.dialect = dialect;
    let (st, r) = s.call(1, &setup(&ntlm::negotiate())).await?;
    if st != MORE {
        bail!("the server did not offer an NTLM login");
    }
    let (m, key) = ntlm::authenticate(&r, l, None, true)?;
    let (st, r) = s.call(1, &setup(&m)).await?;
    match st {
        0 => {}
        0xc000_006d | 0xc000_006a | 0xc000_0064 => bail!(BadLogin("wrong user name or password")),
        0xc000_0234 => bail!(BadLogin("the account is locked")),
        0xc000_0071 | 0xc000_0224 => bail!(BadLogin("the password has expired")),
        0xc000_0072 => bail!(BadLogin("the account is disabled")),
        _ => bail!("login refused (status {st:08x})"),
    }
    let flags = Rd(&r).u16(66).unwrap_or(0);
    if flags & 3 != 0 {
        bail!(BadLogin(
            "the server treated the login as a guest, so the user name is probably wrong"
        ));
    }
    if flags & 4 != 0 {
        bail!("the server requires SMB encryption, which PortHound does not support yet");
    }
    let kdf = |label: &[u8], ctx: &[u8]| -> [u8; 16] {
        crypto::hmac_sha256(
            &key,
            &[&[0, 0, 0, 1], label, &[0], ctx, &[0, 0, 0, 128]].concat(),
        )[..16]
            .try_into()
            .unwrap()
    };
    s.key = Some(match dialect {
        0x311 => kdf(b"SMBSigningKey\0", &s.hash),
        0x300.. => kdf(b"SMB2AESCMAC\0", b"SmbSign\0"),
        _ => key,
    });
    s.share(&c.t.ip.to_string(), "IPC$").await?;
    Ok(s)
}

fn negotiate_body(dialects: &[u16]) -> Vec<u8> {
    let v311 = dialects.contains(&0x311);
    let mut b = vec![36, 0];
    b.extend((dialects.len() as u16).to_le_bytes());
    b.extend([1, 0, 0, 0]);
    b.extend((if v311 { 0x7fu32 } else { 0 }).to_le_bytes());
    b.extend(rand::random::<[u8; 16]>());
    let dl = dialects.len() * 2;
    let ctx = (64 + 36 + dl).next_multiple_of(8);
    if v311 {
        b.extend((ctx as u32).to_le_bytes());
        b.extend([1, 0, 0, 0]);
    } else {
        b.extend([0; 8]);
    }
    for d in dialects {
        b.extend(d.to_le_bytes());
    }
    if v311 {
        b.resize(ctx - 64, 0);
        b.extend([1, 0, 38, 0, 0, 0, 0, 0, 1, 0, 32, 0, 1, 0]);
        b.extend(rand::random::<[u8; 32]>());
    }
    b
}

/// Offers dialects; returns (dialect, signing required, server time).
async fn negotiate(s: &mut Session, d: &[u16]) -> Result<Option<(u16, bool, Option<u64>)>> {
    let (st, r) = s.call(0, &negotiate_body(d)).await?;
    if st != 0 {
        return Ok(None);
    }
    let b = Rd(&r[64..]);
    let (Some(mode), Some(dialect)) = (b.u16(2), b.u16(4)) else {
        bail!("short SMB reply")
    };
    Ok(Some((
        dialect,
        mode & 2 != 0,
        b.u64(40).and_then(super::filetime),
    )))
}

pub async fn probe(net: &Net, ip: IpAddr, port: u16) -> Result<Service> {
    let svc = Service {
        name: "smb".into(),
        ..Default::default()
    };
    let c = match open(net, ip, port).await {
        Err(e) if e.to_string() == REFUSED_NAME => {
            return Ok(Service {
                name: "netbios-ssn".into(),
                ..Default::default()
            });
        }
        c => c?,
    };
    let mut s = Session::new(c);
    if negotiate(&mut s, &[0x202, 0x210, 0x300, 0x302, 0x311])
        .await
        .is_ok()
    {
        return Ok(svc);
    }
    drop(s);
    let mut c = open(net, ip, port).await?;
    if xfer(&mut c, &smb1_negotiate())
        .await?
        .starts_with(b"\xffSMB")
    {
        return Ok(svc);
    }
    bail!("not SMB")
}

pub async fn run(c: &Ctx) -> Result<()> {
    let (net, ip, port) = (&c.net, c.t.ip, c.t.port);
    let mut names = vec![];
    for (d, n) in [
        (0x202, "2.0.2"),
        (0x210, "2.1"),
        (0x300, "3.0"),
        (0x302, "3.0.2"),
        (0x311, "3.1.1"),
    ] {
        let mut s = Session::new(open(net, ip, port).await?);
        if let Ok(Some((got, signing, time))) = negotiate(&mut s, &[d]).await {
            if got == d {
                names.push(n);
                c.set("smb.signing_required", signing);
                c.opt("smb.server_time", time);
            }
        }
    }
    let mut k = open(net, ip, port).await?;
    let v1 = match xfer(&mut k, &smb1_negotiate()).await {
        Ok(r) if r.starts_with(b"\xffSMB\x72") => {
            // Words present, no error, and our only dialect accepted.
            Some(Rd(&r).u32(5) == Some(0) && r.get(32) == Some(&17) && Rd(&r).u16(33) == Some(0))
        }
        // An SMB2 answer or a closed connection both mean SMB1 was refused.
        Ok(_) => Some(false),
        Err(e) if e.to_string().contains("closed") || e.to_string().contains("reset") => {
            Some(false)
        }
        Err(_) => None,
    };
    drop(k);
    c.opt("smb.v1_enabled", v1);
    if v1 == Some(true) {
        names.insert(0, "1.0");
        // After an error the fact stays unknown.
        if let Ok(v) = ms17_010(c).await {
            c.opt("smb.ms17_010", v)
        }
    }
    c.set("smb.dialects", names.clone());
    if names.iter().any(|n| *n != "1.0") {
        null_session(c).await.context("anonymous session test")?;
    }
    Ok(())
}

fn setup(token: &[u8]) -> Vec<u8> {
    let mut b = vec![25, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 88, 0];
    b.extend((token.len() as u16).to_le_bytes());
    b.extend([0; 8]);
    b.extend(token);
    b
}

async fn null_session(c: &Ctx) -> Result<()> {
    let mut s = Session::new(open(&c.net, c.t.ip, c.t.port).await?);
    let v2 = negotiate(&mut s, &[0x202, 0x210]).await?.is_some();
    if !v2 {
        drop(s);
        s = Session::new(open(&c.net, c.t.ip, c.t.port).await?);
        negotiate(&mut s, &[0x300, 0x302, 0x311])
            .await?
            .ok_or(anyhow!("no common dialect"))?;
    }
    let (st, r) = s.call(1, &setup(&ntlm::negotiate())).await?;
    if let Some(n) = ntlm::parse(&r) {
        ntlm::store(c, &n);
    }
    if st != MORE {
        c.set("smb.null_session", false);
        return Ok(());
    }
    let (st, r) = s.call(1, &setup(&ntlm::anonymous())).await?;
    if !accepted(c, st, &r) {
        return Ok(());
    }
    let shares = list_shares(&mut s, &c.t.ip.to_string()).await;
    match shares {
        Ok(x) => {
            c.set("smb.null_shares_listed", true);
            c.set("smb.shares", x);
        }
        // Only a refusal from the server proves that the list is protected.
        Err(e) if e.is::<Refused>() => {
            c.set("smb.null_shares_listed", false);
            c.set("smb.share_list_refusal", e.to_string())
        }
        Err(e) => return Err(e.context("share list")),
    }
    // Accounts are read through IPC$. If that is closed, so are they.
    if c.facts()
        .get("smb.share_list_refusal")
        .and_then(|v| v.as_str())
        .is_some_and(|r| r.starts_with("IPC$"))
    {
        c.set("smb.null_accounts_readable", false);
        return Ok(());
    }
    // Extra information only, so a refusal is not worth a note.
    if let Ok(sid) = winrpc::domain_sid(&mut s, &c.t.ip.to_string()).await {
        c.set("windows.domain_sid", sid);
    }
    match winrpc::accounts(&mut s, &c.t.ip.to_string()).await {
        Ok(a) => {
            c.set("smb.null_accounts_readable", true);
            c.set("smb.null_user_count", a.users);
            a.store(c);
        }
        Err(e) if e.is::<Refused>() => c.set("smb.null_accounts_readable", false),
        // Samba and Windows use several codes for "no"; the pipe itself worked.
        Err(e) => c.set("smb.null_accounts_error", format!("{e:#}")),
    }
    Ok(())
}

fn accepted(c: &Ctx, status: u32, r: &[u8]) -> bool {
    let flags = Rd(r).u16(66).unwrap_or(0);
    c.set("smb.null_session", status == 0);
    if status == 0 {
        c.set("smb.guest", flags & 1 != 0);
    }
    status == 0
}

async fn list_shares(s: &mut Session, host: &str) -> Result<Vec<String>> {
    s.share(host, "IPC$").await?;
    let r = s
        .pipe("srvsvc", dcerpc::SRVSVC)
        .await?
        .call(15, &dcerpc::share_request())
        .await?;
    dcerpc::shares(&r).context("could not read the share list")
}

/// Asks SMB1 a harmless question that systems without the MS17-010 update answer with one
/// special error. Nothing is written and no flaw is used.
async fn ms17_010(c: &Ctx) -> Result<Option<bool>> {
    let mut k = open(&c.net, c.t.ip, c.t.port).await?;
    let head = |cmd: u8, tree: u16, user: u16| {
        let mut m = b"\xffSMB".to_vec();
        m.push(cmd);
        m.extend([0, 0, 0, 0, 0x18, 0x01, 0x40]);
        m.extend([0; 12]);
        m.extend(tree.to_le_bytes());
        m.extend([0xfe, 0xff]);
        m.extend(user.to_le_bytes());
        m.extend([0, 0]);
        m
    };
    let mut m = head(0x72, 0, 0);
    let d = b"\x02NT LM 0.12\0";
    m.push(0);
    m.extend((d.len() as u16).to_le_bytes());
    m.extend(d);
    xfer(&mut k, &m).await?;
    let mut m = head(0x73, 0, 0);
    m.extend([
        13, 0xff, 0, 0, 0, 0x04, 0x11, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x40, 0, 0,
        0,
    ]);
    let d = b"\0\0Unix\0PortHound\0";
    m.extend((d.len() as u16).to_le_bytes());
    m.extend(d);
    let r = xfer(&mut k, &m).await?;
    if Rd(&r).u32(5) != Some(0) {
        return Ok(None); // no anonymous login, so the question cannot be asked
    }
    let user = Rd(&r).u16(28).context("short")?;
    let mut m = head(0x75, 0, user);
    m.extend([4, 0xff, 0, 0, 0, 0, 0, 1, 0]);
    let d = format!("\0\\\\{}\\IPC$\0?????\0", c.t.ip);
    m.extend((d.len() as u16).to_le_bytes());
    m.extend(d.as_bytes());
    let r = xfer(&mut k, &m).await?;
    if Rd(&r).u32(5) != Some(0) {
        return Ok(None);
    }
    let tree = Rd(&r).u16(24).context("short")?;
    let mut m = head(0x25, tree, user);
    m.push(16);
    for v in [
        0u16, 0, 0xffff, 0xffff, 0, 0, 0, 0, 0, 0, 0x4a, 0, 0x4a, 2, 0x23, 0,
    ] {
        m.extend(v.to_le_bytes());
    }
    m.extend([7, 0]);
    m.extend(b"\\PIPE\\\0");
    let r = xfer(&mut k, &m).await?;
    Ok(match Rd(&r).u32(5) {
        Some(0xc000_0205) => Some(true),
        Some(0xc000_0008 | 0xc000_0022) => Some(false),
        _ => None,
    })
}
