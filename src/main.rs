use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use porthound::{
    advisory, banner, creds, engine, feed, input, model::*, net::Net, ports, report, template,
    vulndb,
};
use std::{
    io::{IsTerminal, Read, Write},
    path::PathBuf,
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

#[derive(Parser)]
#[command(
    version,
    about = "Assess the services behind open ports. Scan only systems you are allowed to test."
)]
struct Cli {
    /// Do not show the logo
    #[arg(long, global = true)]
    no_banner: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Assess open ports found by RustScan, Nmap or Masscan
    Scan(Box<Scan>),
    /// List or check templates
    Templates {
        #[command(subcommand)]
        cmd: TemplateCmd,
    },
    /// Manage the local vulnerability database
    Db {
        #[command(subcommand)]
        cmd: DbCmd,
    },
    /// Get or publish signed template updates
    Feed {
        #[command(subcommand)]
        cmd: FeedCmd,
    },
    /// Compare two JSON reports
    Diff { old: PathBuf, new: PathBuf },
}

#[derive(Subcommand)]
enum TemplateCmd {
    /// List every template that would be used
    List {
        #[arg(short, long)]
        templates: Vec<PathBuf>,
    },
    /// Check template files and run their tests
    Test { files: Vec<PathBuf> },
}

#[derive(Subcommand)]
enum DbCmd {
    /// Download vulnerability data. Without --system: CVEs for network services (takes several minutes)
    Update {
        /// Update data for logged-in checks: debian:13, ubuntu:24.04, rocky:9, windows and others
        #[arg(long)]
        system: Vec<String>,
    },
    /// Show what is in the database
    Info,
}

#[derive(Subcommand)]
enum FeedCmd {
    /// Use a feed: its https address and its public key
    Add { url: String, public_key: String },
    /// Download and install the newest signed templates and data
    Update,
    /// Publishers: make a signing key
    Keygen { folder: PathBuf },
    /// Publishers: check and sign a folder (templates/, systems/, vulndb.json)
    Build {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        from: PathBuf,
        #[arg(long)]
        to: PathBuf,
    },
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
enum Format {
    Text,
    Json,
    Html,
    Sarif,
}

#[derive(clap::Args)]
struct Scan {
    /// Targets such as 10.0.0.5:22 or 10.0.0.5:22,445 or 10.0.0.5:161/udp. For a host without
    /// ports, a port scanner that is installed looks for open ones first
    targets: Vec<String>,
    /// Program that finds open ports for hosts given without any (default: ask which one)
    #[arg(long, value_enum)]
    port_scanner: Option<ports::Scanner>,
    /// File from RustScan (-g), Nmap (-oX, -oG), Masscan (-oJ, -oL) or a list; '-' reads standard input
    #[arg(short, long)]
    input: Option<PathBuf>,
    #[arg(short, long, value_enum, default_value = "text")]
    format: Format,
    /// Write the report to a file
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Also try well-known default passwords and other checks that leave traces
    #[arg(long)]
    intrusive: bool,
    /// Treat all targets as exposed to the internet, even private addresses
    #[arg(long)]
    external: bool,
    /// Extra template file or folder
    #[arg(short, long)]
    templates: Vec<PathBuf>,
    /// Run only these check IDs
    #[arg(long, value_delimiter = ',')]
    only: Vec<String>,
    /// Addresses or networks that must not be contacted
    #[arg(long, value_delimiter = ',')]
    exclude: Vec<String>,
    /// File with logins for checks inside the machines; see docs/LOGIN.md
    #[arg(long)]
    credentials: Option<PathBuf>,
    /// SSH known_hosts file to verify machines before a login (default: ~/.ssh/known_hosts)
    #[arg(long)]
    known_hosts: Vec<PathBuf>,
    /// Kerberos realm, for --users
    #[arg(long, requires = "users")]
    realm: Option<String>,
    /// File with user names to look up in Kerberos, one on each line
    #[arg(long, requires = "realm")]
    users: Option<PathBuf>,
    /// DNS zone to test for open zone transfer
    #[arg(long)]
    zone: Vec<String>,
    /// Seconds to wait for each answer
    #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u64).range(1..=60))]
    timeout: u64,
    /// Seconds allowed for each host
    #[arg(long, default_value_t = 900)]
    host_time: u64,
    /// Hosts assessed at the same time
    #[arg(long, default_value_t = 32)]
    hosts: usize,
    /// Connections at the same time, in total
    #[arg(long, default_value_t = 256)]
    connections: usize,
    /// Connections at the same time, to one host
    #[arg(long, default_value_t = 8)]
    host_connections: usize,
    /// Exit with code 2 when a finding is at least this severe
    #[arg(long, value_enum)]
    fail_on: Option<Severity>,
    /// No progress messages
    #[arg(short, long)]
    quiet: bool,
}

fn main() -> ExitCode {
    // Output cut short by a program such as `head` is normal, not a crash.
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |p| {
        if p.payload()
            .downcast_ref::<String>()
            .is_some_and(|m| m.starts_with("failed printing to stdout"))
        {
            std::process::exit(0);
        }
        hook(p)
    }));
    // Before the arguments are read, so that --help shows it too. Never in piped output.
    let skip = ["-q", "--quiet", "--no-banner", "-V", "--version"];
    if std::io::stderr().is_terminal() && !std::env::args().any(|a| skip.contains(&a.as_str())) {
        eprint!(
            "{}",
            banner::banner(banner::blue(|n| std::env::var(n).ok()))
        );
    }
    match run(Cli::parse().cmd) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(1)
        }
    }
}

fn templates(extra: &[PathBuf]) -> Result<Vec<template::Template>> {
    let mut t = template::builtin()?;
    let f = feed::templates();
    if f.is_dir() {
        // A newer version of a built-in check replaces it.
        let l = template::load(&f)?;
        t.retain(|t| !l.iter().any(|x| x.id == t.id));
        t.extend(l);
    }
    for p in extra {
        t.extend(template::load(p)?);
    }
    template::unique(&t)?;
    Ok(t)
}

fn run(c: Cmd) -> Result<ExitCode> {
    match c {
        Cmd::Scan(s) => return scan(*s),
        Cmd::Templates {
            cmd: TemplateCmd::List { templates: x },
        } => {
            for t in templates(&x)? {
                println!(
                    "{:<36} {:<9} {:<10} {}",
                    t.id,
                    t.info.severity.name(),
                    format!("{:?}", t.info.safety).to_lowercase(),
                    t.info.name
                );
            }
        }
        Cmd::Templates {
            cmd: TemplateCmd::Test { files },
        } => {
            if files.is_empty() {
                bail!("give at least one template file or folder");
            }
            let mut n = 0;
            for f in files {
                n += template::load(&f)?.len();
            }
            if n == 0 {
                bail!("no templates found");
            }
            println!("{n} templates are valid and pass their tests");
        }
        Cmd::Db {
            cmd: DbCmd::Update { system },
        } if system.is_empty() => vulndb::update(&vulndb::default_path())?,
        Cmd::Db {
            cmd: DbCmd::Update { system },
        } => advisory::update(&advisory::folder(), &system)?,
        Cmd::Feed { cmd } => match cmd {
            FeedCmd::Add { url, public_key } => feed::add(&url, &public_key)?,
            FeedCmd::Update => feed::update()?,
            FeedCmd::Keygen { folder } => feed::keygen(&folder)?,
            FeedCmd::Build { key, from, to } => feed::build(&key, &from, &to)?,
        },
        Cmd::Db { cmd: DbCmd::Info } => {
            match vulndb::VulnDb::load(&vulndb::default_path())? {
                None => println!("No database yet. Run 'porthound db update'."),
                Some(d) => {
                    println!("Built {} days ago", (now().saturating_sub(d.built)) / 86400);
                    d.products
                        .iter()
                        .for_each(|(p, c)| println!("{p:<44} {}", c.len()));
                }
            }
            advisory::info(&advisory::folder())
                .iter()
                .for_each(|l| println!("{l}"));
        }
        Cmd::Diff { old, new } => {
            let load = |p: &PathBuf| -> Result<Report> {
                serde_json::from_slice(&std::fs::read(p).with_context(|| p.display().to_string())?)
                    .with_context(|| format!("{} is not a PortHound JSON report", p.display()))
            };
            print!("{}", report::diff(&load(&old)?, &load(&new)?));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn scan(s: Scan) -> Result<ExitCode> {
    let mut entries = vec![];
    if let Some(p) = &s.input {
        let mut b = vec![];
        if p.as_os_str() == "-" {
            std::io::stdin().read_to_end(&mut b)?;
        } else {
            b = std::fs::read(p).with_context(|| p.display().to_string())?;
        }
        entries.extend(input::parse(&String::from_utf8_lossy(&b))?);
    }
    let (given, no_ports) = input::targets(&s.targets)?;
    entries.extend(given);
    if entries.is_empty() && no_ports.is_empty() {
        bail!("nothing to scan: give targets or use --input");
    }
    let exclude = s
        .exclude
        .iter()
        .map(|x| {
            x.parse()
                .or_else(|_| x.parse::<std::net::IpAddr>().map(ipnet::IpNet::from))
                .with_context(|| format!("bad --exclude '{x}'"))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut t = templates(&s.templates)?;
    if !s.only.is_empty() {
        if let Some(x) = s.only.iter().find(|x| !t.iter().any(|t| t.id == **x)) {
            bail!("no check has the id '{x}'");
        }
        t.retain(|t| s.only.contains(&t.id));
    }
    let creds = s
        .credentials
        .as_deref()
        .map(creds::Creds::load)
        .transpose()?
        .unwrap_or_default();
    let mut known_hosts = s.known_hosts.clone();
    if known_hosts.is_empty() {
        known_hosts
            .extend(std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".ssh/known_hosts")));
        known_hosts.push("/etc/ssh/ssh_known_hosts".into());
    }
    let users: Vec<String> = match &s.users {
        Some(p) => std::fs::read_to_string(p)
            .with_context(|| p.display().to_string())?
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect(),
        None => vec![],
    };
    let db = if s.only.is_empty() {
        vulndb::VulnDb::load(&vulndb::default_path())?
    } else {
        None
    };
    let rt = tokio::runtime::Runtime::new()?;
    let r = rt.block_on(async {
        let (mut targets, mut notes) = input::resolve(entries, &exclude).await;
        let hosts = no_ports.into_iter().map(|h| (h, 0, Proto::Tcp)).collect();
        let (hosts, more) = input::resolve(hosts, &exclude).await;
        notes.extend(more);
        if !hosts.is_empty() {
            let can_ask = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
            targets.extend(ports::find(
                hosts,
                s.port_scanner,
                can_ask,
                s.quiet,
                &mut notes,
            )?);
            targets.sort();
            targets.dedup();
        }
        if targets.is_empty() {
            bail!("no targets left to scan. {}", notes.join("; "));
        }
        if let Some(d) = db
            .as_ref()
            .filter(|d| now().saturating_sub(d.built) > 30 * 86400)
        {
            notes.push(format!(
                "the vulnerability database is {} days old; run 'porthound db update'",
                (now() - d.built) / 86400
            ));
        }
        let net = Arc::new(Net::new(
            &targets,
            Duration::from_secs(s.timeout),
            s.connections,
            s.host_connections,
        ));
        let o = Arc::new(engine::Opts {
            intrusive: s.intrusive,
            external: s.external,
            zones: s.zone.clone(),
            host_time: Duration::from_secs(s.host_time),
            hosts_at_once: s.hosts,
            ports_at_once: 16,
            creds,
            known_hosts,
            advisories: advisory::Store::new(advisory::folder()),
            realm: s.realm.clone(),
            users,
        });
        Ok(engine::scan(targets, net, o, t, db, notes, !s.quiet).await)
    })?;
    rt.shutdown_timeout(Duration::from_millis(200));
    let out = match s.format {
        Format::Text => report::text(&r),
        Format::Json => serde_json::to_string_pretty(&r)? + "\n",
        Format::Html => report::html(&r),
        Format::Sarif => report::sarif(&r)? + "\n",
    };
    match &s.output {
        Some(p) => std::fs::write(p, out).with_context(|| p.display().to_string())?,
        None => {
            let mut w = std::io::stdout();
            // A closed pipe (for example "| head") is not an error.
            if let Err(e) = w.write_all(out.as_bytes())
                && e.kind() != std::io::ErrorKind::BrokenPipe
            {
                return Err(e.into());
            }
        }
    }
    if s.output.is_some() && std::io::stderr().is_terminal() && !s.quiet {
        eprintln!("Report saved");
    }
    let bad = s
        .fail_on
        .is_some_and(|m| r.findings.iter().any(|f| f.severity >= m));
    Ok(ExitCode::from(if bad { 2 } else { 0 }))
}
