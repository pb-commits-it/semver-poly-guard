//! Regressions found while triaging control pairs (consecutive patch releases of widely used packages).

mod common;
use common::*;

fn pair(tag: &str, files: &[(&str, &str, &str)]) -> (i32, serde_json::Value) {
    let dir = std::env::temp_dir().join(format!("spg-reg-{}-{tag}", std::process::id()));
    for (path, old, new) in files {
        for (side, body) in [("old", old), ("new", new)] {
            let p = dir.join(side).join(path);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, body).unwrap();
        }
    }
    let r = check_json(
        dir.join("old").to_str().unwrap(),
        dir.join("new").to_str().unwrap(),
        &[],
    );
    let _ = std::fs::remove_dir_all(&dir);
    r
}

#[test]
fn incidental_imports_in_submodules_are_review() {
    let (_, v) = pair(
        "pep8",
        &[
            (
                "lib/__init__.py",
                "from .core import Engine\nfrom .util import helper\n",
                "from .core import Engine\n",
            ),
            ("lib/core.py", "class Engine:\n    pass\n", "class Engine:\n    pass\n"),
            ("lib/util.py", "def helper():\n    pass\n", "def helper():\n    pass\n"),
            (
                "lib/view.py",
                "from .core import Engine\n\ndef show():\n    pass\n",
                "def show():\n    pass\n",
            ),
            (
                "lib/api.py",
                "from .core import Engine\n__all__ = ['run']\n\ndef run():\n    pass\n",
                "__all__ = ['run']\n\ndef run():\n    pass\n",
            ),
        ],
    );
    // A package `__init__` re-exports on purpose: breaking.
    assert!(
        has(&v, "breaking", "PY-REMOVED-EXPORT", "lib.helper"),
        "{:#?}",
        triples(&v)
    );
    // PEP 8: imported names in other modules are implementation details, as are names left out of `__all__`.
    assert!(
        has(&v, "review", "PY-REMOVED-EXPORT", "lib.view.Engine"),
        "{:#?}",
        triples(&v)
    );
    assert!(
        has(&v, "review", "PY-REMOVED-EXPORT", "lib.api.Engine"),
        "{:#?}",
        triples(&v)
    );
}

#[test]
fn unchanged_python_overloads_with_optional_parameters_are_silent() {
    let src = "from typing import overload\n\n@overload\ndef f(x: int = ...) -> int: ...\n@overload\ndef f(x: str = ...) -> str: ...\ndef f(x=0):\n    return x\n";
    let (code, v) = pair("pyover", &[("typed/__init__.py", src, src), ("typed/py.typed", "", "")]);
    assert_eq!(code, 0, "{:#?}", triples(&v));
    assert!(v["findings"].as_array().unwrap().is_empty(), "{:#?}", triples(&v));
}

#[test]
fn unchanged_typescript_overloads_with_optional_parameters_are_silent() {
    let pkg = "{\"name\":\"ov\",\"version\":\"1.0.0\",\"types\":\"index.d.ts\"}";
    let dts = "export declare class H {\n    get(parser?: RegExp): RegExpExecArray | null;\n    get(matcher?: string): string;\n}\n";
    let (code, v) = pair("tsover", &[("package.json", pkg, pkg), ("index.d.ts", dts, dts)]);
    assert_eq!(code, 0, "{:#?}", triples(&v));
    assert!(v["findings"].as_array().unwrap().is_empty(), "{:#?}", triples(&v));
}

#[test]
fn positional_parameter_made_keyword_only_with_its_slot_reused_is_semantic() {
    let old = "class C:\n    def __init__(self, s, registry, fc=None):\n        pass\n";
    let new = "class C:\n    def __init__(self, s, resolver=None, fc=None, *, registry=None):\n        pass\n";
    let (code, v) = pair("displaced", &[("disp/__init__.py", old, new)]);
    assert_eq!(code, 1, "{:#?}", triples(&v));
    assert!(
        has(&v, "semantic", "PY-PARAM-REORDERED", "disp.C"),
        "{:#?}",
        triples(&v)
    );
}

#[test]
fn a_typescript_package_with_python_scripts_is_analysed_as_typescript() {
    let pkg = "{\"name\":\"mixed\",\"version\":\"1.0.0\",\"types\":\"index.d.ts\"}";
    let (code, v) = pair(
        "tsmixed",
        &[
            ("package.json", pkg, pkg),
            (
                "index.d.ts",
                "export declare function a(): void;\nexport declare function b(): void;\n",
                "export declare function a(): void;\n",
            ),
            ("scripts/build.py", "print('build')\n", "print('build')\n"),
        ],
    );
    assert_eq!(v["language"], "typescript", "{v:#}");
    assert_eq!(code, 1, "{:#?}", triples(&v));
    assert!(
        has(&v, "breaking", "TS-REMOVED-EXPORT", "mixed#b"),
        "{:#?}",
        triples(&v)
    );
}

#[test]
fn a_tree_with_both_ecosystems_is_incomplete() {
    let pkg = "{\"name\":\"both\",\"version\":\"1.0.0\",\"types\":\"index.d.ts\"}";
    let (code, v) = pair(
        "both",
        &[
            (
                "pyproject.toml",
                "[project]\nname = \"both\"\nversion = \"1.0.0\"\n",
                "[project]\nname = \"both\"\nversion = \"1.0.1\"\n",
            ),
            ("both/__init__.py", "def f():\n    pass\n", "def f():\n    pass\n"),
            ("package.json", pkg, pkg),
            (
                "index.d.ts",
                "export declare function a(): void;\n",
                "export declare function a(): void;\n",
            ),
        ],
    );
    assert_eq!(code, 3, "{v:#}");
    assert!(
        v["notes"].to_string().contains("TypeScript declaration package"),
        "{v:#}"
    );
}

#[test]
fn removing_kwargs_is_found_even_if_a_parameter_has_the_probe_name() {
    let (code, v) = pair(
        "probe",
        &[(
            "probe/__init__.py",
            "def f(**kwargs):\n    pass\n",
            "def f(*, any_other_keyword=None):\n    pass\n",
        )],
    );
    assert_eq!(code, 1, "{:#?}", triples(&v));
    assert!(has(&v, "breaking", "PY-VARKW-REMOVED", "probe.f"), "{:#?}", triples(&v));
}

#[test]
fn a_definition_under_a_micro_version_guard_is_not_silently_dropped() {
    let old = "import sys\n\nif sys.version_info[:3] == (3, 10, 0):\n    def legacy():\n        pass\n\ndef keep():\n    pass\n";
    let new = "import sys\n\ndef keep():\n    pass\n";
    let (_, v) = pair("micro", &[("micro/__init__.py", old, new)]);
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["symbol"] == "micro.legacy"),
        "{:#?}",
        triples(&v)
    );
}

#[test]
fn a_python_package_next_to_declarations_without_metadata_is_incomplete() {
    let pkg = "{\"name\":\"dual\",\"version\":\"1.0.0\",\"types\":\"index.d.ts\"}";
    let (code, v) = pair(
        "dual",
        &[
            ("package.json", pkg, pkg),
            (
                "index.d.ts",
                "export declare function a(): void;\n",
                "export declare function a(): void;\n",
            ),
            ("dual/__init__.py", "def f():\n    pass\n", "def g():\n    pass\n"),
        ],
    );
    assert_eq!(code, 3, "{v:#}");
    assert!(
        v["notes"]
            .to_string()
            .contains("Python files without Python packaging metadata"),
        "{v:#}"
    );
}

#[test]
fn a_src_layout_python_package_next_to_declarations_is_incomplete() {
    let pkg = "{\"name\":\"srcdual\",\"version\":\"1.0.0\",\"types\":\"index.d.ts\"}";
    let (code, v) = pair(
        "srcdual",
        &[
            ("package.json", pkg, pkg),
            (
                "index.d.ts",
                "export declare function a(): void;\n",
                "export declare function a(): void;\n",
            ),
            (
                "src/dual/__init__.py",
                "def legacy():\n    pass\n",
                "def replacement():\n    pass\n",
            ),
        ],
    );
    assert_eq!(code, 3, "{v:#}");
}

#[test]
fn a_namespace_package_next_to_declarations_is_incomplete() {
    let pkg = "{\"name\":\"nsdual\",\"version\":\"1.0.0\",\"types\":\"index.d.ts\"}";
    let (code, v) = pair(
        "nsdual",
        &[
            ("package.json", pkg, pkg),
            (
                "index.d.ts",
                "export declare function a(): void;\n",
                "export declare function a(): void;\n",
            ),
            (
                "dual/api.py",
                "def legacy():\n    pass\n",
                "def replacement():\n    pass\n",
            ),
        ],
    );
    assert_eq!(code, 3, "{v:#}");
}

#[test]
fn a_package_named_like_a_tooling_directory_is_still_a_package() {
    let pkg = "{\"name\":\"tooldual\",\"version\":\"1.0.0\",\"types\":\"index.d.ts\"}";
    let (code, v) = pair(
        "tooldual",
        &[
            ("package.json", pkg, pkg),
            (
                "index.d.ts",
                "export declare function a(): void;\n",
                "export declare function a(): void;\n",
            ),
            (
                "dual/tools/__init__.py",
                "def legacy():\n    pass\n",
                "def replacement():\n    pass\n",
            ),
            ("dual/scripts/run.py", "def go():\n    pass\n", "def go():\n    pass\n"),
        ],
    );
    assert_eq!(code, 3, "{v:#}");
}

#[test]
fn any_python_next_to_declarations_without_metadata_is_incomplete() {
    let pkg = "{\"name\":\"tl\",\"version\":\"1.0.0\",\"types\":\"index.d.ts\"}";
    let (code, v) = pair(
        "toplevel-tools",
        &[
            ("package.json", pkg, pkg),
            (
                "index.d.ts",
                "export declare function a(): void;\n",
                "export declare function a(): void;\n",
            ),
            (
                "tools/api.py",
                "def legacy():\n    pass\n",
                "def replacement():\n    pass\n",
            ),
        ],
    );
    assert_eq!(code, 3, "{v:#}");
}

#[test]
fn only_a_real_node_modules_component_is_excluded() {
    let pkg = "{\"name\":\"nm\",\"version\":\"1.0.0\",\"types\":\"index.d.ts\"}";
    for path in ["my_node_modules/api.py", "my_node_modules/__init__.py"] {
        let (code, v) = pair(
            &format!("nm-{}", path.replace('/', "_")),
            &[
                ("package.json", pkg, pkg),
                (
                    "index.d.ts",
                    "export declare function a(): void;\n",
                    "export declare function a(): void;\n",
                ),
                (path, "def legacy():\n    pass\n", "def replacement():\n    pass\n"),
            ],
        );
        assert_eq!(code, 3, "{path}: {v:#}");
    }
}
