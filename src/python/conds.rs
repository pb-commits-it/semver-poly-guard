//! Static evaluation of module-level conditions (`sys.version_info`, `sys.platform`, `TYPE_CHECKING`) over a fixed
//! grid of supported interpreter configurations.

use super::syntax::Expr;

/// Supported CPython minor versions (3.x).
pub const MINORS: [u8; 6] = [9, 10, 11, 12, 13, 14];
/// Supported platforms (`sys.platform` values).
pub const PLATFORMS: [&str; 3] = ["linux", "darwin", "win32"];
/// Number of configurations in the grid.
pub const N: usize = MINORS.len() * PLATFORMS.len();
/// Mask with every configuration set.
pub const ALL: u32 = (1 << N) - 1;

fn idx(minor_i: usize, plat_i: usize) -> usize {
    minor_i * PLATFORMS.len() + plat_i
}

/// Tri-state evaluation of a condition: configurations where it is certainly true and certainly false.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Truth {
    /// Certainly true.
    pub t: u32,
    /// Certainly false.
    pub f: u32,
}

impl Truth {
    /// Unknown everywhere.
    pub const UNKNOWN: Truth = Truth { t: 0, f: 0 };
    /// True everywhere.
    pub const TRUE: Truth = Truth { t: ALL, f: 0 };
    /// False everywhere.
    pub const FALSE: Truth = Truth { t: 0, f: ALL };

    fn not(self) -> Truth {
        Truth { t: self.f, f: self.t }
    }
    fn and(self, o: Truth) -> Truth {
        Truth {
            t: self.t & o.t,
            f: self.f | o.f,
        }
    }
    fn or(self, o: Truth) -> Truth {
        Truth {
            t: self.t | o.t,
            f: self.f & o.f,
        }
    }
}

/// Names that refer to modules relevant for conditions, as seen in the module being evaluated.
#[derive(Clone, Debug, Default)]
pub struct Aliases {
    /// Local names bound to `sys`.
    pub sys: Vec<String>,
    /// Local names bound to `os`.
    pub os: Vec<String>,
    /// Local names bound to `typing` / `typing_extensions`.
    pub typing: Vec<String>,
    /// Local names bound directly to `TYPE_CHECKING`.
    pub type_checking: Vec<String>,
    /// Local names bound directly to `sys.version_info` / `sys.platform`.
    pub version_info: Vec<String>,
    /// Local names bound to `sys.platform`.
    pub platform: Vec<String>,
}

/// Evaluate a condition. `typing` selects the value of `TYPE_CHECKING`.
pub fn eval(e: &Expr, al: &Aliases, typing: bool) -> Truth {
    match e {
        Expr::Bool(b) => {
            if *b {
                Truth::TRUE
            } else {
                Truth::FALSE
            }
        }
        Expr::Int(n) => {
            if n == "0" {
                Truth::FALSE
            } else {
                Truth::TRUE
            }
        }
        Expr::Not(inner) => eval(inner, al, typing).not(),
        Expr::BoolOp(op, vals) => {
            let mut it = vals.iter().map(|v| eval(v, al, typing));
            let first = it.next().unwrap_or(Truth::UNKNOWN);
            if *op == "and" {
                it.fold(first, Truth::and)
            } else {
                it.fold(first, Truth::or)
            }
        }
        Expr::Name(n) if al.type_checking.iter().any(|a| a == n) => {
            if typing {
                Truth::TRUE
            } else {
                Truth::FALSE
            }
        }
        Expr::Attr(base, attr) if attr == "TYPE_CHECKING" => match &**base {
            Expr::Name(b) if al.typing.iter().any(|a| a == b) => {
                if typing {
                    Truth::TRUE
                } else {
                    Truth::FALSE
                }
            }
            _ => Truth::UNKNOWN,
        },
        Expr::Compare(lhs, ops) if ops.len() == 1 => compare(lhs, ops[0].0, &ops[0].1, al),
        Expr::Call(func, args, kws) if kws.is_empty() && args.len() == 1 => {
            // sys.platform.startswith("linux")
            if let Expr::Attr(base, m) = &**func
                && m == "startswith"
                && is_platform(base, al)
                && let Expr::Str(prefix) = &args[0]
            {
                return platform_truth(|p| p.starts_with(prefix.as_str()));
            }
            Truth::UNKNOWN
        }
        _ => Truth::UNKNOWN,
    }
}

fn is_sys(e: &Expr, al: &Aliases) -> bool {
    matches!(e, Expr::Name(n) if al.sys.iter().any(|a| a == n))
}

fn is_platform(e: &Expr, al: &Aliases) -> bool {
    match e {
        Expr::Attr(b, a) => a == "platform" && is_sys(b, al),
        Expr::Name(n) => al.platform.iter().any(|a| a == n),
        _ => false,
    }
}

fn is_version_info(e: &Expr, al: &Aliases) -> bool {
    match e {
        Expr::Attr(b, a) => a == "version_info" && is_sys(b, al),
        Expr::Name(n) => al.version_info.iter().any(|a| a == n),
        _ => false,
    }
}

fn platform_truth(pred: impl Fn(&str) -> bool) -> Truth {
    let mut t = 0u32;
    for mi in 0..MINORS.len() {
        for (pi, p) in PLATFORMS.iter().enumerate() {
            if pred(p) {
                t |= 1 << idx(mi, pi);
            }
        }
    }
    Truth { t, f: ALL & !t }
}

fn version_truth(pred: impl Fn(u8) -> bool) -> Truth {
    let mut t = 0u32;
    for (mi, m) in MINORS.iter().enumerate() {
        if pred(*m) {
            for pi in 0..PLATFORMS.len() {
                t |= 1 << idx(mi, pi);
            }
        }
    }
    Truth { t, f: ALL & !t }
}

/// Like [`version_truth`], but the predicate may be undecided (`None`) for some minors.
fn version_truth3(pred: impl Fn(u8) -> Option<bool>) -> Truth {
    let (mut t, mut f) = (0u32, 0u32);
    for (mi, m) in MINORS.iter().enumerate() {
        for pi in 0..PLATFORMS.len() {
            match pred(*m) {
                Some(true) => t |= 1 << idx(mi, pi),
                Some(false) => f |= 1 << idx(mi, pi),
                None => {}
            }
        }
    }
    Truth { t, f }
}

/// Compare `sys.version_info` (or its first `len` fields; `None` = the whole 5-field tuple) on CPython 3.`m`, whose
/// micro version is unknown, with an integer tuple. `None` when the micro version decides.
fn version_info_cmp(m: u8, len: Option<usize>, op: &str, t: &[u32]) -> Option<bool> {
    let known = [3, u32::from(m)];
    let n = len.unwrap_or(5);
    // Fields beyond the first two are (micro, releaselevel, serial): unknown, but the tuple has `n` of them.
    let k = n.min(2);
    let head = &known[..k];
    let tk = &t[..t.len().min(k)];
    let ord = match head.cmp(tk) {
        std::cmp::Ordering::Equal if t.len() > k => {
            if n <= k {
                // The slice is a proper prefix of the target: shorter tuples sort first.
                std::cmp::Ordering::Less
            } else if t.len() == 3 && t[2] == 0 && n > 3 {
                // (3, m, micro, ...) against (3, m, 0): micro >= 0 and the interpreter tuple is longer.
                std::cmp::Ordering::Greater
            } else {
                return None;
            }
        }
        std::cmp::Ordering::Equal => n.cmp(&t.len()),
        o => o,
    };
    cmp_versions_ord(ord, op)
}

fn cmp_versions_ord(ord: std::cmp::Ordering, op: &str) -> Option<bool> {
    Some(match op {
        "<" => ord.is_lt(),
        "<=" => ord.is_le(),
        ">" => ord.is_gt(),
        ">=" => ord.is_ge(),
        "==" => ord.is_eq(),
        "!=" => ord.is_ne(),
        _ => return None,
    })
}

fn tuple_version(e: &Expr) -> Option<Vec<u32>> {
    match e {
        Expr::Tuple(items) => items
            .iter()
            .map(|i| match i {
                Expr::Int(n) => n.parse().ok(),
                _ => None,
            })
            .collect(),
        _ => None,
    }
}

fn cmp_versions(a: &[u32], op: &str, b: &[u32]) -> Option<bool> {
    // Python tuple comparison; a is the interpreter (3, minor, 0 ...), padded as needed.
    let ord = a.cmp(b);
    Some(match op {
        "<" => ord.is_lt(),
        "<=" => ord.is_le(),
        ">" => ord.is_gt(),
        ">=" => ord.is_ge(),
        "==" => ord.is_eq(),
        "!=" => ord.is_ne(),
        _ => return None,
    })
}

fn compare(lhs: &Expr, op: &str, rhs: &Expr, al: &Aliases) -> Truth {
    // sys.platform == "win32" / != / os.name == "nt"
    if let Expr::Str(s) = rhs {
        if is_platform(lhs, al) {
            return match op {
                "==" => platform_truth(|p| p == s),
                "!=" => platform_truth(|p| p != s),
                _ => Truth::UNKNOWN,
            };
        }
        if let Expr::Attr(b, a) = lhs
            && a == "name"
            && matches!(&**b, Expr::Name(n) if al.os.iter().any(|x| x == n))
        {
            let nt = |p: &str| p == "win32";
            return match (op, s.as_str()) {
                ("==", "nt") => platform_truth(nt),
                ("!=", "nt") => platform_truth(|p| !nt(p)),
                ("==", "posix") => platform_truth(|p| !nt(p)),
                ("!=", "posix") => platform_truth(nt),
                _ => Truth::UNKNOWN,
            };
        }
        return Truth::UNKNOWN;
    }
    // sys.version_info >= (3, 10), sys.version_info[:2] >= (3, 10), sys.version_info[0] == 3,
    // sys.version_info.major / .minor comparisons.
    let target = tuple_version(rhs);
    // 0: the tuple or a slice of it (with its length), 1: major, 2: minor.
    let mut slice_len: Option<usize> = None;
    let lhs_kind = if is_version_info(lhs, al) {
        Some(0)
    } else if let Expr::Subscript(v, idxs) = lhs
        && is_version_info(v, al)
        && idxs.len() == 1
    {
        match &idxs[0] {
            Expr::Int(i) if i == "0" => Some(1),
            Expr::Int(i) if i == "1" => Some(2),
            Expr::Other(sl) => {
                let body = sl.strip_prefix('0').unwrap_or(sl);
                match body.strip_prefix(':').and_then(|k| k.parse::<usize>().ok()) {
                    Some(k) if k >= 1 => {
                        slice_len = Some(k.min(5));
                        Some(0)
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    } else if let Expr::Attr(v, a) = lhs
        && is_version_info(v, al)
    {
        match a.as_str() {
            "major" => Some(1),
            "minor" => Some(2),
            _ => None,
        }
    } else {
        None
    };
    match (lhs_kind, target, rhs) {
        (Some(0), Some(t), _) => {
            let op = op.to_string();
            version_truth3(move |m| version_info_cmp(m, slice_len, &op, &t))
        }
        (Some(1), _, Expr::Int(n)) => {
            let n: u32 = n.parse().unwrap_or(0);
            version_truth(|_| cmp_versions(&[3], op, &[n]).unwrap_or(false))
        }
        (Some(2), _, Expr::Int(n)) => {
            let n: u32 = n.parse().unwrap_or(0);
            version_truth(|m| cmp_versions(&[u32::from(m)], op, &[n]).unwrap_or(false))
        }
        _ => Truth::UNKNOWN,
    }
}

/// Human description of a configuration mask, e.g. `CPython 3.9-3.10 on win32`.
pub fn describe(mask: u32) -> String {
    if mask & ALL == ALL {
        return "all supported interpreters".into();
    }
    let mut parts = Vec::new();
    for (pi, p) in PLATFORMS.iter().enumerate() {
        let minors: Vec<u8> = MINORS
            .iter()
            .enumerate()
            .filter(|(mi, _)| mask & (1 << idx(*mi, pi)) != 0)
            .map(|(_, m)| *m)
            .collect();
        if minors.is_empty() {
            continue;
        }
        // Contiguous runs of supported minors: `3.9, 3.11-3.14`.
        let mut runs: Vec<(u8, u8)> = Vec::new();
        for m in &minors {
            let pos = MINORS.iter().position(|x| x == m).unwrap_or(0);
            match runs.last_mut() {
                Some((_, end)) if MINORS.iter().position(|x| x == end).is_some_and(|e| e + 1 == pos) => *end = *m,
                _ => runs.push((*m, *m)),
            }
        }
        let range = runs
            .iter()
            .map(|(a, b)| {
                if a == b {
                    format!("3.{a}")
                } else {
                    format!("3.{a}-3.{b}")
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        parts.push((range, *p));
    }
    // Merge identical ranges across platforms.
    let all_same = parts.windows(2).all(|w| w[0].0 == w[1].0);
    if all_same && parts.len() == PLATFORMS.len() {
        return format!("CPython {}", parts[0].0);
    }
    parts
        .iter()
        .map(|(r, p)| format!("CPython {r} on {p}"))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::python::parse::parse;
    use crate::python::syntax::StmtKind;

    fn cond(src: &str) -> Truth {
        let f = parse(&format!("if {src}:\n    pass\n"), false);
        let al = Aliases {
            sys: vec!["sys".into()],
            os: vec!["os".into()],
            typing: vec!["typing".into()],
            type_checking: vec!["TYPE_CHECKING".into()],
            ..Aliases::default()
        };
        match &f.stmts[0].kind {
            StmtKind::If { test, .. } => eval(test, &al, false),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn version_conditions() {
        let t = cond("sys.version_info >= (3, 11)");
        assert_eq!(describe(t.t), "CPython 3.11-3.14");
        assert_eq!(describe(t.f), "CPython 3.9-3.10");
        let t = cond("sys.version_info[:2] < (3, 10)");
        assert_eq!(describe(t.t), "CPython 3.9");
        let t = cond("sys.version_info.minor >= 12");
        assert_eq!(describe(t.t), "CPython 3.12-3.14");
        // Slices compare only the fields they keep; the full tuple has five.
        let t = cond("sys.version_info[:2] == (3, 10)");
        assert_eq!(describe(t.t), "CPython 3.10");
        assert_eq!(cond("sys.version_info == (3, 10)"), Truth::FALSE);
        // Micro versions are unknown: (3, 10, 1) is undecided on 3.10 only.
        let t = cond("sys.version_info >= (3, 10, 1)");
        assert_eq!(describe(t.t), "CPython 3.11-3.14");
        assert_eq!(describe(t.f), "CPython 3.9");
        assert_eq!(describe(cond("sys.version_info >= (3, 10, 0)").t), "CPython 3.10-3.14");
        // A three-field slice equals (3, 10, 0) only on 3.10.0: undecided on 3.10, false elsewhere.
        let t = cond("sys.version_info[:3] == (3, 10, 0)");
        assert_eq!(t.t, 0);
        assert_eq!(describe(t.f), "CPython 3.9, 3.11-3.14");
        assert_eq!(cond("sys.version_info[:1] == (3,)"), Truth::TRUE);
    }

    #[test]
    fn platform_and_typing_conditions() {
        let t = cond("sys.platform == 'win32'");
        assert_eq!(describe(t.t), "CPython 3.9-3.14 on win32");
        let t = cond("os.name != 'nt' and sys.version_info >= (3, 13)");
        assert_eq!(describe(t.t), "CPython 3.13-3.14 on linux, CPython 3.13-3.14 on darwin");
        assert_eq!(cond("TYPE_CHECKING"), Truth::FALSE);
        assert_eq!(cond("not typing.TYPE_CHECKING"), Truth::TRUE);
        assert_eq!(cond("some_flag"), Truth::UNKNOWN);
    }
}
