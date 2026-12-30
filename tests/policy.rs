//! The exit-code truth table, through the CLI.

mod common;
use common::*;

fn pkg(dir: &std::path::Path, side: &str, body: &str) -> String {
    let root = dir.join(side);
    std::fs::create_dir_all(root.join("lib")).unwrap();
    std::fs::write(root.join("lib/__init__.py"), body).unwrap();
    root.to_string_lossy().into_owned()
}

struct Case {
    old_body: &'static str,
    new_body: &'static str,
    old_v: &'static str,
    new_v: &'static str,
    extra: &'static [&'static str],
    exit: i32,
}

const BREAK: (&str, &str) = ("def f():\n    pass\ndef g():\n    pass\n", "def f():\n    pass\n");
const ADD: (&str, &str) = ("def f():\n    pass\n", "def f():\n    pass\ndef g():\n    pass\n");
const SAME: (&str, &str) = ("def f():\n    pass\n", "def f():\n    pass\n");
const INCOMPLETE: (&str, &str) = ("def f():\n    pass\n", "def f():\n    pass\ndef g(:\n    pass\n");

#[test]
fn truth_table() {
    let cases = [
        Case {
            old_body: BREAK.0,
            new_body: BREAK.1,
            old_v: "1.2.3",
            new_v: "1.3.0",
            extra: &[],
            exit: 1,
        },
        Case {
            old_body: BREAK.0,
            new_body: BREAK.1,
            old_v: "1.2.3",
            new_v: "2.0.0",
            extra: &[],
            exit: 0,
        },
        Case {
            old_body: ADD.0,
            new_body: ADD.1,
            old_v: "1.2.3",
            new_v: "1.2.4",
            extra: &[],
            exit: 1,
        },
        Case {
            old_body: ADD.0,
            new_body: ADD.1,
            old_v: "1.2.3",
            new_v: "1.3.0",
            extra: &[],
            exit: 0,
        },
        Case {
            old_body: BREAK.0,
            new_body: BREAK.1,
            old_v: "0.3.1",
            new_v: "0.3.2",
            extra: &[],
            exit: 1,
        },
        Case {
            old_body: BREAK.0,
            new_body: BREAK.1,
            old_v: "0.3.1",
            new_v: "0.4.0",
            extra: &[],
            exit: 0,
        },
        Case {
            old_body: BREAK.0,
            new_body: BREAK.1,
            old_v: "0.0.3",
            new_v: "0.0.4",
            extra: &[],
            exit: 0,
        },
        Case {
            old_body: BREAK.0,
            new_body: BREAK.1,
            old_v: "0.3.1",
            new_v: "0.3.2",
            extra: &["--pre1", "anything-goes"],
            exit: 0,
        },
        Case {
            old_body: SAME.0,
            new_body: SAME.1,
            old_v: "2.0.0",
            new_v: "1.9.0",
            extra: &[],
            exit: 2,
        },
        Case {
            old_body: SAME.0,
            new_body: SAME.1,
            old_v: "1!1.0",
            new_v: "2.0",
            extra: &[],
            exit: 2,
        },
        Case {
            old_body: SAME.0,
            new_body: SAME.1,
            old_v: "2.1",
            new_v: "2.1.0.post1",
            extra: &[],
            exit: 0,
        },
        Case {
            old_body: SAME.0,
            new_body: SAME.1,
            old_v: "1.0rc2",
            new_v: "1.0rc1",
            extra: &[],
            exit: 2,
        },
        Case {
            old_body: INCOMPLETE.0,
            new_body: INCOMPLETE.1,
            old_v: "1.0.0",
            new_v: "2.0.0",
            extra: &[],
            exit: 3,
        },
        Case {
            old_body: INCOMPLETE.0,
            new_body: INCOMPLETE.1,
            old_v: "1.0.0",
            new_v: "2.0.0",
            extra: &["--allow-incomplete"],
            exit: 0,
        },
        Case {
            old_body: BREAK.0,
            new_body: BREAK.1,
            old_v: "1.0.0",
            new_v: "1.1.0",
            extra: &["--fail-on", "never"],
            exit: 0,
        },
    ];
    for (i, c) in cases.iter().enumerate() {
        let dir = std::env::temp_dir().join(format!("spg-policy-{}-{i}", std::process::id()));
        let o = pkg(&dir, "old", c.old_body);
        let n = pkg(&dir, "new", c.new_body);
        let mut args = vec!["check", &o, &n, "--old-version", c.old_v, "--new-version", c.new_v];
        args.extend_from_slice(c.extra);
        let r = run(&args);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            r.code, c.exit,
            "case {i} ({} -> {} {:?}):\n{}{}",
            c.old_v, c.new_v, c.extra, r.stdout, r.stderr
        );
    }
}

#[test]
fn unrelated_distributions_are_refused() {
    let dir = std::env::temp_dir().join(format!("spg-unrelated-{}", std::process::id()));
    let o = pkg(&dir, "old", "X = 1\n");
    let n = pkg(&dir, "new", "X = 1\n");
    std::fs::write(
        dir.join("old/pyproject.toml"),
        "[project]\nname = \"alpha\"\nversion = \"1.0\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("new/pyproject.toml"),
        "[project]\nname = \"beta\"\nversion = \"1.1\"\n",
    )
    .unwrap();
    let r = run(&["check", &o, &n]);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(r.code, 2, "{}{}", r.stdout, r.stderr);
    assert!(r.stderr.contains("unrelated"), "{}", r.stderr);
}
