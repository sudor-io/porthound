//! Finds open ports for hosts given without any. A port scanner that is already installed
//! does the work: PortHound starts it and reads its output. None of their code is included.
use crate::{
    input,
    model::{Proto, Target},
};
use anyhow::{Context, Result, bail};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{BufRead, Write},
    net::IpAddr,
    path::PathBuf,
    process::{Command, Stdio},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Scanner {
    Rustscan,
    Naabu,
    Nmap,
    Masscan,
}
use Scanner::*;
/// Best choice first.
const ALL: [Scanner; 4] = [Rustscan, Naabu, Nmap, Masscan];

const RUSTSCAN_HOME: &str = "https://github.com/bee-san/RustScan";

impl Scanner {
    pub fn name(self) -> &'static str {
        match self {
            Rustscan => "RustScan",
            Naabu => "Naabu",
            Nmap => "Nmap",
            Masscan => "Masscan",
        }
    }

    fn home(self) -> &'static str {
        match self {
            Rustscan => RUSTSCAN_HOME,
            Naabu => "https://github.com/projectdiscovery/naabu",
            Nmap => "https://nmap.org",
            Masscan => "https://github.com/robertdavidgraham/masscan",
        }
    }

    /// What to know before choosing it.
    fn about(self) -> &'static str {
        match self {
            Rustscan => " (recommended: the fastest)",
            Masscan => " (works only as root)",
            _ => "",
        }
    }

    fn path(self) -> Option<PathBuf> {
        program(&self.name().to_lowercase())
    }

    /// Careful settings: a port that was missed is never checked for flaws.
    fn args(self, ips: &[IpAddr]) -> Vec<String> {
        let words = match self {
            // Prints only the ports, and does not start Nmap. Ignores the user's own
            // settings file, which could change the output.
            Rustscan => {
                "--no-config --greppable --scripts none --batch-size 1500 --timeout 1500 --tries 2 --ulimit 5000 --range 1-65535 --addresses"
            }
            // JSON, because its plain text is unclear for IPv6 addresses.
            Naabu => {
                "-silent -json -no-stdin -disable-update-check -Pn -scan-type c -retries 3 -p 1-65535 -host"
            }
            Nmap if ips.iter().any(|i| i.is_ipv6()) => {
                "-6 -Pn -n -p- -T4 --max-retries 3 --open -oG -"
            }
            Nmap => "-Pn -n -p- -T4 --max-retries 3 --open -oG -",
            Masscan => "-p1-65535 --rate 1000 --retries 2 --wait 5 -oL -",
        };
        let mut a: Vec<String> = words.split(' ').map(String::from).collect();
        let l = ips.iter().map(|i| i.to_string());
        match self {
            Rustscan | Naabu => a.push(l.collect::<Vec<_>>().join(",")),
            Nmap | Masscan => a.extend(l),
        }
        a
    }
}

/// Look for a program in PATH, and where cargo puts programs.
fn program(name: &str) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    dirs.extend(std::env::home_dir().map(|h| h.join(".cargo/bin")));
    dirs.into_iter()
        // Never start something only because it lies in the current folder.
        .filter(|d| d.is_absolute())
        .map(|d| d.join(format!("{name}{}", std::env::consts::EXE_SUFFIX)))
        .find(|p| runs(p))
}

#[cfg(unix)]
fn runs(p: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    p.metadata()
        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn runs(p: &std::path::Path) -> bool {
    p.is_file()
}

/// How to get the ports of hosts that were given without any.
#[derive(Debug, PartialEq)]
pub enum Plan {
    Use(Scanner),
    Install,
    Ports(Vec<(u16, Proto)>),
}

/// Offer every port scanner that is installed. Enter takes the first one.
fn ask(found: &[Scanner], r: &mut impl BufRead, w: &mut impl Write) -> Result<Plan> {
    writeln!(
        w,
        "No ports were given. Which program should find the open ones?"
    )?;
    if found.is_empty() {
        writeln!(w, "No port scanner was found on this machine.")?;
    }
    let mut l: Vec<(String, Plan)> = found
        .iter()
        .map(|s| (format!("{}{}", s.name(), s.about()), Plan::Use(*s)))
        .collect();
    if !found.contains(&Rustscan) {
        l.push((
            format!("Install RustScan{}", Rustscan.about()),
            Plan::Install,
        ));
    }
    l.push((
        "None: I will type the ports, and PortHound checks only those".into(),
        Plan::Ports(vec![]),
    ));
    for (i, (t, _)) in l.iter().enumerate() {
        writeln!(w, "  {}. {t}", i + 1)?;
    }
    let enter = found.first().map_or(String::new(), |s| {
        format!(", or press Enter for {}", s.name())
    });
    let n = answer(&format!("Choose 1 to {}{enter}: ", l.len()), r, w, |a| {
        if a.is_empty() && !found.is_empty() {
            return Ok(1);
        }
        a.parse::<usize>()
            .ok()
            .filter(|n| (1..=l.len()).contains(n))
            .context("that is not one of the choices")
    })?;
    match l.swap_remove(n - 1).1 {
        Plan::Ports(_) => Ok(Plan::Ports(answer(
            "Ports, such as 22,80,443 or 161/udp: ",
            r,
            w,
            input::ports,
        )?)),
        p => Ok(p),
    }
}

/// Ask until the answer makes sense, but not forever.
fn answer<T>(
    q: &str,
    r: &mut impl BufRead,
    w: &mut impl Write,
    read: impl Fn(&str) -> Result<T>,
) -> Result<T> {
    for _ in 0..5 {
        write!(w, "{q}")?;
        w.flush()?;
        let mut s = String::new();
        if r.read_line(&mut s)? == 0 {
            break;
        }
        match read(s.trim()) {
            Ok(v) => return Ok(v),
            Err(e) => writeln!(w, "{e:#}")?,
        }
    }
    bail!("no answer, so nothing was scanned")
}

/// RustScan's own ways to install, using a package manager that is already here.
fn install() -> Result<()> {
    let (p, args) = if let Some(p) = program("cargo") {
        (p, ["install", "rustscan", "--locked"].as_slice())
    } else if let Some(p) = program("brew") {
        (p, ["install", "rustscan"].as_slice())
    } else {
        bail!(
            "PortHound can install RustScan only with cargo or Homebrew, and found neither. \
             Get it from {RUSTSCAN_HOME}/releases, then run the same command again"
        );
    };
    eprintln!("Running: {} {}", p.display(), args.join(" "));
    // Its messages must not end up in a report on standard output.
    let ok = Command::new(&p)
        .args(args)
        .stdin(Stdio::null())
        .stdout(std::io::stderr())
        .status()?
        .success();
    if !ok || Rustscan.path().is_none() {
        bail!("RustScan was not installed. See {RUSTSCAN_HOME}");
    }
    Ok(())
}

/// Ports for `hosts`, which come from `input::resolve` and have no real port yet.
pub fn find(
    hosts: Vec<Target>,
    wanted: Option<Scanner>,
    can_ask: bool,
    quiet: bool,
    notes: &mut Vec<String>,
) -> Result<Vec<Target>> {
    let found: Vec<Scanner> = ALL.into_iter().filter(|s| s.path().is_some()).collect();
    let plan = match (wanted, found.first()) {
        (Some(s), _) if found.contains(&s) => Plan::Use(s),
        (Some(s), _) => bail!("{} is not installed. See {}", s.name(), s.home()),
        (None, _) if can_ask => ask(&found, &mut std::io::stdin().lock(), &mut std::io::stderr())?,
        // A script cannot answer.
        (None, Some(s)) => Plan::Use(*s),
        (None, None) => bail!(
            "no ports were given for {0}, and no port scanner was found. Give ports, such as \
             {0}:22,80, or install RustScan: {RUSTSCAN_HOME}",
            hosts[0].host
        ),
    };
    let s = match plan {
        Plan::Ports(l) => {
            return Ok(hosts
                .iter()
                .flat_map(|t| l.iter().map(|(port, proto)| at(t, *port, *proto)))
                .collect());
        }
        Plan::Install => {
            install()?;
            Rustscan
        }
        Plan::Use(s) => s,
    };
    let path = s.path().context("the port scanner is gone")?;
    let ips: BTreeSet<IpAddr> = hosts.iter().map(|t| t.ip).collect();
    if !quiet {
        eprintln!(
            "Port discovery by {} ({}). This can take several minutes.",
            s.name(),
            s.home()
        );
    }
    let mut open: BTreeMap<IpAddr, BTreeSet<u16>> = BTreeMap::new();
    // Nmap takes only one kind of address at a time.
    let (six, four): (Vec<IpAddr>, Vec<IpAddr>) = ips.iter().partition(|i| i.is_ipv6());
    for l in [four, six].iter().filter(|l| !l.is_empty()) {
        let o = Command::new(&path)
            .args(s.args(l))
            .stdin(Stdio::null())
            .stderr(if quiet {
                Stdio::null()
            } else {
                Stdio::inherit()
            })
            .output()
            .with_context(|| format!("could not start {}", path.display()))?;
        if !o.status.success() {
            let hint = if s == Masscan {
                ". It works only as root"
            } else {
                ""
            };
            bail!("{} failed ({}){hint}", s.name(), o.status);
        }
        for (ip, p) in read(&String::from_utf8_lossy(&o.stdout)) {
            // Only what we asked for: --exclude must hold whatever the program prints.
            if ips.contains(&ip) {
                open.entry(ip).or_default().insert(p);
            }
        }
    }
    notes.push(format!(
        "open TCP ports found by {}; UDP ports were not looked for",
        s.name()
    ));
    for ip in ips.iter().filter(|i| !open.contains_key(i)) {
        notes.push(format!(
            "{ip}: {} found no open TCP ports, so nothing was checked",
            s.name()
        ));
    }
    Ok(hosts
        .iter()
        .flat_map(|t| {
            open.get(&t.ip)
                .into_iter()
                .flatten()
                .map(|p| at(t, *p, Proto::Tcp))
        })
        .collect())
}

fn at(t: &Target, port: u16, proto: Proto) -> Target {
    Target {
        port,
        proto,
        ..t.clone()
    }
}

/// Lines that are not results, such as warnings, are left out.
fn read(out: &str) -> Vec<(IpAddr, u16)> {
    out.lines()
        .filter_map(|l| input::parse(l).ok())
        .flatten()
        .filter(|e| e.2 == Proto::Tcp)
        .filter_map(|e| Some((e.0.parse().ok()?, e.1)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use Proto::*;

    #[test]
    fn asks() {
        let f = |found: &[Scanner], typed: &str| {
            let mut shown = vec![];
            let p = ask(found, &mut typed.as_bytes(), &mut shown);
            (p, String::from_utf8(shown).unwrap())
        };
        let two = [Nmap, Masscan];
        let (p, shown) = f(&two, "1\n");
        assert_eq!(p.unwrap(), Plan::Use(Nmap));
        for l in [
            "1. Nmap",
            "2. Masscan (works only as root)",
            "3. Install RustScan",
            "4. None",
        ] {
            assert!(shown.contains(l), "{l}: {shown}");
        }
        assert_eq!(f(&two, "\n").0.unwrap(), Plan::Use(Nmap));
        assert_eq!(f(&two, "2\n").0.unwrap(), Plan::Use(Masscan));
        assert_eq!(f(&two, "3\n").0.unwrap(), Plan::Install);
        // Nothing to install when RustScan is here.
        let (p, shown) = f(&ALL, "\n");
        assert_eq!(p.unwrap(), Plan::Use(Rustscan));
        assert!(shown.contains("1. RustScan (recommended") && !shown.contains("Install"));
        let ports = Plan::Ports(vec![(22, Tcp), (161, Udp)]);
        assert_eq!(f(&two, "4\n22,161/udp\n").0.unwrap(), ports);
        // Wrong answers are asked again. Enter means nothing when there is no scanner.
        assert_eq!(f(&[], "9\nx\n\n2\nabc\n22, 161/udp\n").0.unwrap(), ports);
        for typed in ["", "4\n", "7\n7\n7\n7\n7\n1\n"] {
            assert!(f(&two, typed).0.is_err(), "{typed}");
        }
    }

    #[test]
    fn reads_output() {
        let t = "[~] a warning\n10.0.0.1 -> [80,22]\nfe80::1 -> [443]\nname -> [1]\n\
                 Host: 10.0.0.2 ()\tStatus: Up\n\
                 Host: 10.0.0.2 ()\tPorts: 25/open/tcp//smtp///, 26/open|filtered/tcp/////\n\
                 #masscan\nopen tcp 81 10.0.0.3 1700000000\nopen udp 53 10.0.0.3 1700000000\n# end\n\
                 {\"host\":\"10.0.0.4\",\"ip\":\"10.0.0.4\",\"port\":82,\"protocol\":\"tcp\",\"tls\":false}\n\
                 {\"ip\":\"fe80::2\",\"port\":83,\"protocol\":\"tcp\"}\n";
        let want = [
            ("10.0.0.1", 22),
            ("10.0.0.1", 80),
            ("fe80::1", 443),
            ("10.0.0.2", 25),
            ("10.0.0.3", 81),
            ("10.0.0.4", 82),
            ("fe80::2", 83),
        ];
        assert_eq!(read(t), want.map(|(i, p)| (i.parse().unwrap(), p)));
    }
}
