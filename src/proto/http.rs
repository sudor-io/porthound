//! A small HTTP/1.1 client, and the services that speak HTTP.
use super::ntlm;
use crate::{
    engine::Ctx,
    model::{Service, clean},
    net::Conn,
};
use anyhow::{Context, Result, bail};
use base64::Engine;
use std::{collections::BTreeMap, time::Duration};

pub struct Response {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    /// False when the end of the page may be missing.
    pub complete: bool,
}

fn one_line(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

pub async fn request(
    mut c: Conn,
    method: &str,
    host: &str,
    path: &str,
    extra: &[(String, String)],
) -> Result<Response> {
    let mut r = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: PortHound/{}\r\nAccept: */*\r\nConnection: close\r\n",
        one_line(method),
        one_line(path).replace(' ', "%20"),
        one_line(host),
        env!("CARGO_PKG_VERSION")
    );
    for (k, v) in extra {
        r += &format!("{}: {}\r\n", one_line(k), one_line(v));
    }
    r += "\r\n";
    c.send(r.as_bytes()).await?;
    let first = c.recv().await?;
    if !first.starts_with(b"HTTP/") {
        bail!("not HTTP");
    }
    let mut b = first;
    b.extend(
        c.drain(
            Duration::from_millis(1500),
            Duration::from_millis(500),
            256 * 1024,
        )
        .await,
    );
    parse(&b)
}

pub fn parse(b: &[u8]) -> Result<Response> {
    if !b.starts_with(b"HTTP/") {
        bail!("not HTTP");
    }
    let end = b.windows(4).position(|w| w == b"\r\n\r\n");
    let head = String::from_utf8_lossy(&b[..end.unwrap_or(b.len())]).to_string();
    let mut l = head.lines();
    let status = l
        .next()
        .and_then(|s| s.split_whitespace().nth(1)?.parse().ok())
        .context("bad HTTP status")?;
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in l.filter_map(|x| x.split_once(':')).take(100) {
        headers
            .entry(clean(k, 80).to_lowercase())
            .and_modify(|o| *o = format!("{o}, {}", clean(v, 1000)))
            .or_insert_with(|| clean(v, 1000));
    }
    let raw = end.map(|e| &b[e + 4..]).unwrap_or_default();
    let (body, ended) = if headers
        .get("transfer-encoding")
        .is_some_and(|t| t.to_lowercase().contains("chunked"))
    {
        let (body, ended) = dechunk(raw);
        (body, Some(ended))
    } else {
        let length = headers
            .get("content-length")
            .and_then(|n| n.parse::<usize>().ok());
        (raw.to_vec(), length.map(|n| raw.len() >= n))
    };
    let body = String::from_utf8_lossy(&body).to_string();
    Ok(Response {
        status,
        complete: end.is_some()
            && ended.unwrap_or_else(|| body.to_ascii_lowercase().contains("</html")),
        headers,
        body,
    })
}

/// The body, and whether its last chunk arrived.
fn dechunk(mut b: &[u8]) -> (Vec<u8>, bool) {
    let mut out = vec![];
    while let Some(i) = b.windows(2).position(|w| w == b"\r\n") {
        let n = std::str::from_utf8(&b[..i])
            .ok()
            .and_then(|s| usize::from_str_radix(s.split(';').next()?.trim(), 16).ok());
        if n == Some(0) {
            return (out, true);
        }
        let Some(n) = n else { break };
        let rest = &b[i + 2..];
        out.extend(&rest[..n.min(rest.len())]);
        match n.checked_add(2).and_then(|n| rest.get(n..)) {
            Some(r) => b = r,
            None => break,
        }
    }
    (out, false)
}

/// The ways to log in that the server offers with a 401 answer.
fn login_methods(r: &Response) -> Vec<&'static str> {
    let offer = r
        .headers
        .get("www-authenticate")
        .filter(|_| r.status == 401)
        .map(|a| a.to_lowercase())
        .unwrap_or_default();
    ["Negotiate", "NTLM", "Kerberos", "Basic", "Digest", "Bearer"]
        .into_iter()
        .filter(|m| {
            // Only at the start of an offer: a realm can have any text.
            offer
                .split(',')
                .any(|o| o.split_whitespace().next() == Some(&m.to_lowercase()))
        })
        .collect()
}

fn asks_windows(r: &Response) -> bool {
    r.status == 401
        && r.headers.get("www-authenticate").is_some_and(|a| {
            let a = a.to_lowercase();
            a.contains("ntlm") || a.contains("negotiate")
        })
}

/// Is the certificate enrollment site here? None when every page asks for a login, because
/// then this page asking for one says nothing.
fn enrollment(root: &Response, page: &Response, miss: Option<&Response>) -> Option<bool> {
    if !asks_windows(page) {
        return (page.status != 401 && page.status < 500).then_some(false);
    }
    (!asks_windows(root) && miss.is_some_and(|m| m.status == 404)).then_some(true)
}

/// Windows names from the login handshake, and the certificate enrollment site.
async fn windows_login(c: &Ctx, r: &Response, miss: Option<&Response>) {
    if !r.headers.get("server").is_some_and(|s| s.contains("IIS")) {
        c.set("http.certificate_enrollment", false);
        return;
    }
    let mut ask = asks_windows(r).then(|| "/".to_string());
    if let Ok(k) = c.conn().await {
        if let Ok(p) = request(k, "GET", &c.t.host, "/certsrv/", &[]).await {
            c.opt("http.certificate_enrollment", enrollment(r, &p, miss));
            if ask.is_none() && asks_windows(&p) {
                ask = Some("/certsrv/".into());
            }
        }
    }
    let Some(path) = ask else { return };
    let token = base64::engine::general_purpose::STANDARD.encode(ntlm::negotiate());
    let login = [("Authorization".to_string(), format!("NTLM {token}"))];
    let Ok(k) = c.conn().await else { return };
    let Ok(p) = request(k, "GET", &c.t.host, &path, &login).await else {
        return;
    };
    let names = p.headers.get("www-authenticate").and_then(|h| {
        let t = h.split("NTLM ").nth(1)?.split(',').next()?.trim();
        ntlm::parse(&base64::engine::general_purpose::STANDARD.decode(t).ok()?)
    });
    if let Some(n) = names {
        ntlm::store(c, &n);
    }
}

fn asks_basic(r: &Response) -> bool {
    r.status == 401
        && r.headers
            .get("www-authenticate")
            .is_some_and(|a| a.to_lowercase().contains("basic"))
}

/// Does the page have a password field? Forms that a script builds are not seen.
fn has_password_field(body: &str) -> bool {
    body.to_ascii_lowercase()
        .split("<input")
        .skip(1)
        .any(|rest| {
            let tag = rest.split('>').next().unwrap_or_default();
            let tag = tag.replace(['"', '\''], " ");
            let words: Vec<&str> = tag.split('=').map(str::trim).collect();
            words.windows(2).any(|w| {
                w[0].split_whitespace().last() == Some("type")
                    && w[1]
                        .split_whitespace()
                        .next()
                        .is_some_and(|v| v.trim_end_matches('/') == "password")
            })
        })
}

#[derive(Debug, PartialEq)]
enum Next {
    /// Another page on this same port.
    Here(String),
    /// The server sends visitors to HTTPS.
    Encrypted,
    /// Another machine or port, which may be out of scope.
    Elsewhere,
}

fn redirect(location: &str, host: &str, port: u16, path: &str) -> Next {
    let l = location.split('#').next().unwrap_or_default().trim();
    let low = l.to_ascii_lowercase();
    if low.starts_with("https://") {
        return Next::Encrypted;
    }
    let rest = if low.starts_with("http://") {
        Some(&l[7..])
    } else {
        l.strip_prefix("//")
    };
    if let Some(rest) = rest {
        let (site, tail) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        let bare = host.trim_matches(['[', ']']);
        let name = if bare.contains(':') {
            format!("[{bare}]")
        } else {
            bare.to_string()
        };
        let same = site.eq_ignore_ascii_case(&format!("{name}:{port}"))
            || port == 80 && site.eq_ignore_ascii_case(&name);
        return match (same, tail.starts_with('/')) {
            (false, _) => Next::Elsewhere,
            (true, true) => Next::Here(tail.into()),
            (true, false) => Next::Here(format!("/{tail}")),
        };
    }
    let page = path.split('?').next().unwrap_or("/");
    Next::Here(if l.starts_with('/') {
        l.into()
    } else if l.is_empty() || l.starts_with('?') {
        format!("{page}{l}")
    } else if low
        .split(['/', '?'])
        .next()
        .is_some_and(|x| x.contains(':'))
    {
        return Next::Elsewhere;
    } else {
        format!("{}/{l}", page.rsplit_once('/').map_or("", |x| x.0))
    })
}

/// Follows the start page to a login. An unclear answer leaves the fact unset.
async fn login_without_tls(c: &Ctx, mut r: Response) {
    const FACT: &str = "http.login_without_tls";
    if c.service().tls {
        c.set(FACT, false);
        return;
    }
    let mut path = "/".to_string();
    for left in (0..=3).rev() {
        let kind = if asks_basic(&r) {
            Some("basic")
        } else if has_password_field(&r.body) {
            Some("form")
        } else {
            None
        };
        if let Some(kind) = kind {
            c.set("http.login_type", kind);
            c.set("http.login_path", clean(&path, 200));
            c.set(FACT, true);
            return;
        }
        let location = r
            .headers
            .get("location")
            .filter(|_| matches!(r.status, 301 | 302 | 303 | 307 | 308));
        let Some(location) = location else {
            if r.complete && r.status < 500 {
                c.set(FACT, false);
            }
            return;
        };
        match redirect(location, &c.t.host, c.t.port, &path) {
            Next::Here(p) if left > 0 => path = p,
            Next::Encrypted => {
                c.set(FACT, false);
                return;
            }
            _ => return,
        }
        let Ok(conn) = c.conn().await else { return };
        match request(conn, "GET", &c.t.host, &path, &[]).await {
            Ok(n) => r = n,
            Err(_) => return,
        }
    }
}

pub async fn probe(c: Conn, host: &str, port: u16) -> Result<Service> {
    let r = request(c, "GET", host, "/", &[]).await?;
    let server = r.headers.get("server").cloned();
    let mut s = Service {
        name: "http".into(),
        banner: server.clone(),
        ..Default::default()
    };
    let json: Option<serde_json::Value> = serde_json::from_str(&r.body).ok();
    let field = |p: &str| {
        json.as_ref()
            .and_then(|j| j.pointer(p)?.as_str())
            .map(|v| clean(v, 80))
    };
    if r.headers.contains_key("x-elastic-product")
        || field("/tagline").is_some_and(|t| t.contains("for Search"))
    {
        s.name = "elasticsearch".into();
        s.product = Some("Elasticsearch".into());
        s.version = field("/version/number");
        s.cpe = Some("elastic:elasticsearch".into());
    } else if r.headers.contains_key("api-version")
        || server.as_deref().is_some_and(|x| x.starts_with("Docker/"))
    {
        s.name = "docker".into();
        s.product = Some("Docker Engine".into());
        s.version = server.as_deref().and_then(|x| {
            x.strip_prefix("Docker/")?
                .split_whitespace()
                .next()
                .map(String::from)
        });
        s.cpe = Some("mobyproject:moby".into());
    } else if field("/couchdb").is_some() {
        s.name = "couchdb".into();
        s.product = Some("Apache CouchDB".into());
        s.version = field("/version");
        s.cpe = Some("apache:couchdb".into());
    } else if matches!(port, 5985 | 5986 | 47001)
        && server
            .as_deref()
            .is_some_and(|x| x.contains("Microsoft-HTTPAPI"))
    {
        s.name = "winrm".into();
    }
    Ok(s)
}

/// Web servers are identified, not tested: that is a web scanner's job.
pub async fn run(c: &Ctx) -> Result<()> {
    let r = request(c.conn().await?, "GET", &c.t.host, "/", &[]).await?;
    c.set("http.status", r.status);
    c.set("http.basic_login", asks_basic(&r));
    c.opt("http.server", r.headers.get("server").cloned());
    c.set("http.login_methods", login_methods(&r));
    c.opt("http.powered_by", r.headers.get("x-powered-by").cloned());
    // Software behind the web server, when it says its name and version.
    let mut parts: Vec<(String, String)> = vec![];
    let word = |t: &str, k: &str| {
        t.find(k)
            .map(|i| {
                t[i + k.len()..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '.')
                    .take(30)
                    .collect::<String>()
            })
            .filter(|v| v.starts_with(|c: char| c.is_ascii_digit()))
    };
    for (h, k, n) in [
        ("server", "OpenSSL/", "OpenSSL"),
        ("server", "PHP/", "PHP"),
        ("x-powered-by", "PHP/", "PHP"),
        ("x-jenkins", "", "Jenkins"),
        ("server", "Nexus/", "Nexus Repository"),
    ] {
        parts.extend(
            r.headers
                .get(h)
                .and_then(|t| word(t, k))
                .map(|v| (n.to_string(), v)),
        );
    }
    if r.headers.contains_key("kbn-name") {
        parts.extend(
            r.headers
                .get("kbn-version")
                .map(|v| ("Kibana".to_string(), clean(v, 30))),
        );
    }
    c.opt(
        "http.aspnet",
        r.headers.get("x-aspnet-version").map(|v| clean(v, 40)),
    );
    let miss = request(
        c.conn().await?,
        "GET",
        &c.t.host,
        "/porthound-no-such-page",
        &[],
    )
    .await
    .ok();
    windows_login(c, &r, miss.as_ref()).await;
    parts.extend(
        miss.and_then(|m| word(&m.body, "Apache Tomcat/"))
            .map(|v| ("Apache Tomcat".to_string(), v)),
    );
    if r.headers
        .get("location")
        .is_some_and(|l| l.ends_with("/login"))
        || r.body.contains("grafanaBootData")
    {
        if let Ok(h) = request(c.conn().await?, "GET", &c.t.host, "/api/health", &[]).await {
            let v = serde_json::from_str::<serde_json::Value>(&h.body)
                .ok()
                .filter(|j| j.get("database").is_some())
                .and_then(|j| j["version"].as_str().map(|v| clean(v, 30)));
            parts.extend(v.map(|v| ("Grafana".to_string(), v)));
        }
    }
    parts.sort();
    parts.dedup();
    c.set(
        "http.components",
        parts
            .iter()
            .map(|(n, v)| format!("{n} {v}"))
            .collect::<Vec<_>>(),
    );
    *c.apps.lock().unwrap() = parts;
    let low = r.body.to_ascii_lowercase();
    if let Some(i) = low.find("<title") {
        let t = low[i..].find('>').map(|j| i + j + 1);
        let e = low[i..].find("</title").map(|j| i + j);
        if let (Some(t), Some(e)) = (t, e) {
            c.opt("http.title", r.body.get(t..e.max(t)).map(|x| clean(x, 200)));
        }
    }
    login_without_tls(c, r).await;
    Ok(())
}

pub async fn winrm(c: &Ctx) -> Result<()> {
    let auth = base64::engine::general_purpose::STANDARD.encode(ntlm::negotiate());
    let extra = |a: Option<String>| {
        let mut v = vec![
            ("Content-Length".to_string(), "0".to_string()),
            (
                "Content-Type".into(),
                "application/soap+xml;charset=UTF-8".into(),
            ),
        ];
        v.extend(a.map(|a| ("Authorization".to_string(), a)));
        v
    };
    let r = request(c.conn().await?, "POST", &c.t.host, "/wsman", &extra(None)).await?;
    let a = r
        .headers
        .get("www-authenticate")
        .cloned()
        .unwrap_or_default();
    c.set("winrm.auth", a.clone());
    c.set("winrm.basic", a.to_lowercase().contains("basic"));
    if a.contains("Negotiate") {
        let r = request(
            c.conn().await?,
            "POST",
            &c.t.host,
            "/wsman",
            &extra(Some(format!("Negotiate {auth}"))),
        )
        .await?;
        let t = r.headers.get("www-authenticate").and_then(|h| {
            h.split("Negotiate ")
                .nth(1)?
                .split(',')
                .next()
                .map(|s| s.trim().to_string())
        });
        if let Some(n) = t
            .and_then(|t| base64::engine::general_purpose::STANDARD.decode(t).ok())
            .and_then(|b| ntlm::parse(&b))
        {
            ntlm::store(c, &n);
        }
    }
    Ok(())
}

async fn json(c: &Ctx, path: &str) -> Result<(u16, Option<serde_json::Value>)> {
    let r = request(c.conn().await?, "GET", &c.t.host, path, &[]).await?;
    Ok((r.status, serde_json::from_str(&r.body).ok()))
}

pub async fn elasticsearch(c: &Ctx) -> Result<()> {
    let (st, j) = json(c, "/").await?;
    c.opt(
        "elasticsearch.cluster",
        j.as_ref()
            .and_then(|j| j["cluster_name"].as_str())
            .map(|s| clean(s, 100)),
    );
    let (st2, j) = json(c, "/_cat/indices?format=json&h=index").await?;
    c.set("elasticsearch.no_auth", st == 200 && st2 == 200);
    if let Some(serde_json::Value::Array(a)) = j {
        c.set("elasticsearch.index_count", a.len());
    }
    Ok(())
}

pub async fn docker(c: &Ctx) -> Result<()> {
    let (st, j) = json(c, "/version").await?;
    c.set(
        "docker.no_auth",
        st == 200 && j.as_ref().is_some_and(|j| j["ApiVersion"].is_string()),
    );
    if let Some(j) = j {
        for (k, f) in [
            ("docker.os", "Os"),
            ("docker.kernel", "KernelVersion"),
            ("docker.version", "Version"),
        ] {
            c.opt(k, j[f].as_str().map(|s| clean(s, 100)));
        }
        c.update(|s| {
            s.version = s
                .version
                .take()
                .or(j["Version"].as_str().map(|v| clean(v, 40)))
        });
    }
    Ok(())
}

pub async fn couchdb(c: &Ctx) -> Result<()> {
    let r = request(c.conn().await?, "GET", &c.t.host, "/_all_dbs", &[]).await?;
    c.set("http.basic_login", r.status == 401);
    let (st, j) = json(c, "/_all_dbs").await?;
    c.set(
        "couchdb.no_auth",
        st == 200 && matches!(j, Some(serde_json::Value::Array(_))),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses() {
        let r = super::parse(b"HTTP/1.1 200 OK\r\nServer: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n").unwrap();
        assert_eq!(
            (r.status, r.body.as_str(), r.headers["server"].as_str()),
            (200, "abcde", "x")
        );
        let bad = super::parse(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nabc",
        )
        .unwrap();
        assert_eq!(bad.body, "abc");
        assert!(super::parse(b"HTTP/1.1").is_err());
    }

    #[test]
    fn knows_when_a_page_is_cut_off() {
        let complete = |b: &[u8]| super::parse(b).unwrap().complete;
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
        assert!(complete(chunked));
        assert!(!complete(&chunked[..chunked.len() - 5]));
        assert!(complete(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nab"));
        assert!(!complete(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nab"));
        assert!(complete(b"HTTP/1.0 200 OK\r\n\r\n<html></html>"));
        assert!(!complete(b"HTTP/1.0 200 OK\r\n\r\n<html>"));
    }

    #[test]
    fn finds_enrollment_site() {
        let page = |s: &str| super::parse(format!("HTTP/1.1 {s}\r\n\r\n").as_bytes()).unwrap();
        let (ok, gone) = (page("200 OK"), page("404 X"));
        let login = page("401 X\r\nWWW-Authenticate: Negotiate\r\nWWW-Authenticate: NTLM");
        assert_eq!(super::login_methods(&login), ["Negotiate", "NTLM"]);
        let realm = page("401 X\r\nWWW-Authenticate: Basic realm=\"digest ntlm\"");
        assert_eq!(super::login_methods(&realm), ["Basic"]);
        assert!(super::login_methods(&ok).is_empty());
        let f = super::enrollment;
        assert_eq!(f(&ok, &login, Some(&gone)), Some(true));
        assert_eq!(f(&ok, &gone, Some(&gone)), Some(false));
        // Everything asks for a login, or we could not compare.
        assert_eq!(f(&login, &login, Some(&login)), None);
        assert_eq!(f(&ok, &login, Some(&login)), None);
        assert_eq!(f(&ok, &login, None), None);
        assert_eq!(f(&ok, &page("503 X"), Some(&gone)), None);
    }

    #[test]
    fn finds_password_fields() {
        for yes in [
            r#"<input type="password" name="p">"#,
            "<INPUT name=p TYPE = 'Password'/>",
            "<input id=a><input type=password/>",
        ] {
            assert!(super::has_password_field(yes), "{yes}");
        }
        for no in [
            r#"<input type="text" name="password">"#,
            r#"<input data-type="password">"#,
            "<p>type=password</p>",
            "<input",
            "",
        ] {
            assert!(!super::has_password_field(no), "{no}");
        }
    }

    #[test]
    fn follows_only_this_port() {
        use super::Next::*;
        let go = |l: &str| super::redirect(l, "10.0.0.5", 8080, "/a/b?x=1");
        assert_eq!(go("/login#top"), Here("/login".into()));
        assert_eq!(go("login"), Here("/a/login".into()));
        assert_eq!(go("?y=2"), Here("/a/b?y=2".into()));
        assert_eq!(go("HTTP://10.0.0.5:8080/in"), Here("/in".into()));
        assert_eq!(go("//10.0.0.5:8080?q"), Here("/?q".into()));
        assert_eq!(go("https://10.0.0.5/login"), Encrypted);
        for l in [
            "http://10.0.0.5/login",
            "http://10.0.0.5:8080@evil.test/",
            "//evil.test/login",
            "ftp://10.0.0.5/",
            "javascript:x",
        ] {
            assert_eq!(go(l), Elsewhere, "{l}");
        }
        let v6 = super::redirect("http://[::1]/x", "::1", 80, "/");
        assert_eq!(v6, Here("/x".into()));
    }
}
