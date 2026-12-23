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
    let body = if headers
        .get("transfer-encoding")
        .is_some_and(|t| t.to_lowercase().contains("chunked"))
    {
        dechunk(raw)
    } else {
        raw.to_vec()
    };
    Ok(Response {
        status,
        headers,
        body: String::from_utf8_lossy(&body).to_string(),
    })
}

fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = vec![];
    while let Some(i) = b.windows(2).position(|w| w == b"\r\n") {
        let n = std::str::from_utf8(&b[..i])
            .ok()
            .and_then(|s| usize::from_str_radix(s.split(';').next()?.trim(), 16).ok());
        let Some(n) = n.filter(|n| *n > 0) else { break };
        let rest = &b[i + 2..];
        out.extend(&rest[..n.min(rest.len())]);
        match n.checked_add(2).and_then(|n| rest.get(n..)) {
            Some(r) => b = r,
            None => break,
        }
    }
    out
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
    c.set(
        "http.basic_login",
        r.status == 401
            && r.headers
                .get("www-authenticate")
                .is_some_and(|a| a.to_lowercase().contains("basic")),
    );
    c.opt("http.server", r.headers.get("server").cloned());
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
    let miss = request(
        c.conn().await?,
        "GET",
        &c.t.host,
        "/porthound-no-such-page",
        &[],
    )
    .await;
    parts.extend(
        miss.ok()
            .and_then(|m| word(&m.body, "Apache Tomcat/"))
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
}
