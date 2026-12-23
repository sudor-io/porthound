//! The logo shown when PortHound starts in a terminal.
use std::fmt::Write;

/// Two rows here make one line of text. `#` is the text colour, `b` is the logo's blue.
const LOGO: [&str; 14] = [
    "....bb.bb.bb.bb.............................##..............................##",
    "###.bb.bb.bb.bb.##.....................##...##..............................##",
    "##.bb.bb.bb.bb.###.....................##...##..............................##",
    "##.bb.bb.bb.bb.###...####...####...###.####.#####...####..##..##..####...#####",
    "##..............##..######.######.####.####.######.######.##..##.######.######",
    "##..............##..##..##.##..##.##...##...##..##.##..##.##..##.##..##.##..##",
    "##..............##..##..##.##..##.##...##...##..##.##..##.##..##.##..##.##..##",
    "##..............##..##..##.##..##.##...##...##..##.##..##.##..##.##..##.##..##",
    "#####........#####..######.######.##...####.##..##.######.######.##..##.######",
    "#####........#####..#####...####..##....###.##..##..####...####..##..##..####",
    "...####....####.....##",
    "...############.....##",
    "......######........##",
    "",
];

/// `color` is None for plain text, or the terminal code for the logo's blue.
pub fn banner(color: Option<&str>) -> String {
    let mut out = String::from("\n");
    let at = |y: usize, x: usize| LOGO[y].as_bytes().get(x).copied().unwrap_or(b'.');
    for y in (0..LOGO.len()).step_by(2) {
        let mut line = String::from("  ");
        let mut blue = false;
        for x in 0..LOGO[y].len().max(LOGO[y + 1].len()) {
            let (up, down) = (at(y, x), at(y + 1, x));
            // No cell holds both colours: the stripes never touch the frame.
            if let Some(code) = color.filter(|_| (up == b'b' || down == b'b') != blue) {
                blue = !blue;
                line.push_str(if blue { code } else { "\x1b[0m" });
            }
            line.push(match (up != b'.', down != b'.') {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                _ => ' ',
            });
        }
        if blue {
            line.push_str("\x1b[0m");
        }
        let _ = writeln!(out, "{}", line.trim_end());
    }
    let (dim, end) = if color.is_some() {
        ("\x1b[2m", "\x1b[0m")
    } else {
        ("", "")
    };
    let _ = writeln!(
        out,
        "\n  network vulnerability scanner  {dim}v{}{end}",
        env!("CARGO_PKG_VERSION")
    );
    let _ = writeln!(
        out,
        "  {dim}scan only systems you are allowed to test{end}\n"
    );
    out
}

/// The logo's blue, #00ADF4, or the nearest one that an older terminal has.
pub fn blue(env: impl Fn(&str) -> Option<String>) -> Option<&'static str> {
    if env("NO_COLOR").is_some_and(|v| !v.is_empty()) || env("TERM").is_some_and(|t| t == "dumb") {
        return None;
    }
    let full = env("COLORTERM").is_some_and(|c| c == "truecolor" || c == "24bit");
    Some(if full {
        "\x1b[38;2;0;173;244m"
    } else {
        "\x1b[38;5;39m"
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logo_fits_and_never_mixes_colours_in_one_cell() {
        assert!(
            LOGO.iter()
                .all(|r| r.len() <= 78 && r.bytes().all(|b| b".#b".contains(&b)))
        );
        for y in (0..LOGO.len()).step_by(2) {
            for (a, b) in LOGO[y].bytes().zip(LOGO[y + 1].bytes()) {
                assert!(!matches!((a, b), (b'#', b'b') | (b'b', b'#')), "row {y}");
            }
        }
        assert!(!banner(None).contains('\x1b'));
    }

    #[test]
    fn colour_follows_the_terminal() {
        let with =
            |k: &'static str, v: &'static str| blue(move |n| (n == k).then(|| v.to_string()));
        assert_eq!(with("NO_COLOR", "1"), None);
        assert_eq!(with("TERM", "dumb"), None);
        assert_eq!(with("COLORTERM", "truecolor"), Some("\x1b[38;2;0;173;244m"));
        assert_eq!(with("TERM", "xterm"), Some("\x1b[38;5;39m"));
    }
}
