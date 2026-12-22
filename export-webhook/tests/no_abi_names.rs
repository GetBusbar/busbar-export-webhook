// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Ensures plugin sources reference no raw `busbar_plugin_sdk` wire paths, whether written out,
//! reached through a name a `use` or `extern crate` binds in any file of either crate, or brought
//! into scope by a glob.

use std::collections::BTreeSet;

const ROOT: &str = "busbar_plugin_sdk";

const MODULES: &[&str] = &[
    "__wire", "records", "ffi", "types", "call", "wire", "bridge", "kinds",
];

const PAIRS: &[(&str, &str)] = &[
    ("need", "need"),
    ("need", "ChainBytes"),
    ("host", "Host"),
    ("host", "HostFns"),
    ("secret", "tag"),
    ("auth", "tag"),
    ("hook", "tag"),
    ("export", "tag"),
    ("store", "tag"),
    ("plane", "tag"),
    ("transport", "tag"),
];

const ITEMS: &[&str] = &["Call", "RawOut", "Status", "HostFns"];

#[derive(PartialEq)]
enum Tok {
    Word(String),
    Path,
    Open,
    Close,
    Comma,
    Glob,
}

/// A bound name and the SDK path it stands for: the root or one module under it, the only paths a
/// later `name::...` can extend into a banned one.
type Bindings = BTreeSet<(String, Vec<String>)>;

/// What a walk of a path tree saw: each banned path with its line, and the names its leaves bind.
#[derive(Default)]
struct Walk {
    found: Vec<(usize, String)>,
    bound: Bindings,
}

fn scan(src: &str) -> Vec<(usize, String)> {
    findings(&[src])
}

/// The banned SDK paths in each of `sources`. Bindings are gathered across all of them to a fixed
/// point first, so an alias or re-export in one file counts in another.
fn scan_sources(sources: &[&str]) -> Vec<Vec<(usize, String)>> {
    let toks: Vec<_> = sources.iter().map(|src| tokens(src)).collect();
    let mut bound = Bindings::new();
    loop {
        let before = bound.len();
        for t in &toks {
            bind_uses(t, &mut bound);
        }
        if bound.len() == before {
            break;
        }
    }
    toks.iter().map(|t| scan_tokens(t, &bound)).collect()
}

fn scan_tokens(toks: &[(usize, Tok)], bound: &Bindings) -> Vec<(usize, String)> {
    let mut walk = Walk::default();
    for (i, (_, tok)) in toks.iter().enumerate() {
        let Tok::Word(word) = tok else { continue };
        if toks.get(i + 1).is_some_and(|t| t.1 == Tok::Path) {
            for mut prefix in rooted(word, bound) {
                walk_tree(toks, i + 2, &mut prefix, &mut walk);
            }
        }
    }
    walk.found
}

/// The SDK paths `word` stands for: the root's own name, and every path it is bound to.
fn rooted(word: &str, bound: &Bindings) -> BTreeSet<Vec<String>> {
    let mut roots: BTreeSet<Vec<String>> = bound
        .iter()
        .filter(|(name, _)| name == word)
        .map(|(_, path)| path.clone())
        .collect();
    if word == ROOT {
        roots.insert(vec![ROOT.to_owned()]);
    }
    roots
}

/// Adds to `bound` the names the `use` and `extern crate` items in `toks` bind to SDK paths, read
/// through what `bound` already holds.
fn bind_uses(toks: &[(usize, Tok)], bound: &mut Bindings) {
    for (i, (_, tok)) in toks.iter().enumerate() {
        let tree = match (tok, toks.get(i + 1).map(|t| &t.1)) {
            (Tok::Word(kw), _) if kw == "use" => i + 1,
            (Tok::Word(kw), Some(Tok::Word(krate))) if kw == "extern" && krate == "crate" => i + 2,
            _ => continue,
        };
        let mut walk = Walk::default();
        use_tree(toks, tree, bound, &mut walk);
        bound.append(&mut walk.bound);
    }
}

/// The use-tree at `toks[at..]`; segments before the root or a bound name (`::`, `crate`, a local
/// module) are passed over. Returns the index past it.
fn use_tree(toks: &[(usize, Tok)], at: usize, bound: &Bindings, walk: &mut Walk) -> usize {
    match toks.get(at) {
        Some((_, Tok::Path)) => use_tree(toks, at + 1, bound, walk),
        Some((_, Tok::Open)) => {
            let mut i = at + 1;
            while let Some((_, t)) = toks.get(i) {
                match t {
                    Tok::Close => return i + 1,
                    Tok::Comma => i += 1,
                    _ => i = use_tree(toks, i, bound, walk).max(i + 1),
                }
            }
            i
        }
        Some((_, Tok::Word(word))) => {
            let then_path = toks.get(at + 1).is_some_and(|t| t.1 == Tok::Path);
            let roots = rooted(word, bound);
            if roots.is_empty() && then_path {
                return use_tree(toks, at + 2, bound, walk);
            }
            let mut end = at + 1;
            for mut prefix in roots {
                end = if then_path {
                    walk_tree(toks, at + 2, &mut prefix, walk)
                } else {
                    leaf(toks, at, &prefix, walk)
                };
            }
            end
        }
        _ => at,
    }
}

/// The path tree at `toks[at..]` under `prefix`, which starts at the root; returns the index past it.
fn walk_tree(toks: &[(usize, Tok)], at: usize, prefix: &mut Vec<String>, walk: &mut Walk) -> usize {
    match toks.get(at) {
        // `self` in a group names the group's own path.
        Some((_, Tok::Word(seg))) if seg == "self" => leaf(toks, at, prefix, walk),
        Some((line, Tok::Word(seg))) => {
            prefix.push(seg.clone());
            if banned(&prefix[1..]) {
                walk.found.push((*line, prefix.join("::")));
            }
            let end = if toks.get(at + 1).is_some_and(|t| t.1 == Tok::Path) {
                walk_tree(toks, at + 2, prefix, walk)
            } else {
                leaf(toks, at, prefix, walk)
            };
            prefix.pop();
            end
        }
        Some((line, Tok::Glob)) => {
            if globbed(&prefix[1..]) {
                let path = format!("{}::*", prefix.join("::"));
                walk.found.push((*line, path));
            }
            at + 1
        }
        Some((_, Tok::Open)) => {
            let mut i = at + 1;
            while let Some((_, t)) = toks.get(i) {
                match t {
                    Tok::Close => return i + 1,
                    Tok::Comma => i += 1,
                    _ => {
                        let next = walk_tree(toks, i, prefix, walk);
                        i = next.max(i + 1);
                    }
                }
            }
            i
        }
        _ => at,
    }
}

/// Binds the path ending at `toks[at]`, under its last segment or the `as` alias after it; returns
/// the index past it. Only the root and its modules are kept, and `_` binds nothing.
fn leaf(toks: &[(usize, Tok)], at: usize, prefix: &[String], walk: &mut Walk) -> usize {
    let alias = match (toks.get(at + 1), toks.get(at + 2)) {
        (Some((_, Tok::Word(kw))), Some((_, Tok::Word(alias)))) if kw == "as" => Some(alias),
        _ => None,
    };
    if let Some(name) = alias.or(prefix.last()) {
        if name != "_" && prefix.len() <= 2 {
            walk.bound.insert((name.clone(), prefix.to_vec()));
        }
    }
    if alias.is_some() {
        at + 3
    } else {
        at + 1
    }
}

fn banned(path: &[String]) -> bool {
    match path {
        [first] => MODULES.contains(&first.as_str()) || ITEMS.contains(&first.as_str()),
        [first, second] => PAIRS.contains(&(first.as_str(), second.as_str())),
        _ => false,
    }
}

/// Whether `path::*` brings a banned name into scope: under the root, or under a module `PAIRS`
/// lists.
fn globbed(path: &[String]) -> bool {
    match path {
        [] => true,
        [first] => PAIRS.iter().any(|(module, _)| *module == first.as_str()),
        _ => false,
    }
}

fn tokens(src: &str) -> Vec<(usize, Tok)> {
    let mut out = Vec::new();
    let (mut line, mut chars) = (1, src.chars().peekable());
    while let Some(c) = chars.next() {
        let mut look = chars.clone();
        match (c, look.next(), look.next()) {
            ('\n', _, _) => line += 1,
            ('/', Some('/'), _) => skip_to(&mut chars, &mut line, "\n"),
            ('/', Some('*'), _) => {
                chars.next();
                skip_block_comment(&mut chars, &mut line);
            }
            ('"', _, _) => skip_string(&mut chars, &mut line, 0),
            ('\'', Some('\\'), _) => skip_to(&mut chars, &mut line, "'"),
            ('\'', Some(_), Some('\'')) => {
                chars.nth(1);
            }
            (':', Some(':'), _) => {
                chars.next();
                out.push((line, Tok::Path));
            }
            ('{', _, _) => out.push((line, Tok::Open)),
            ('}', _, _) => out.push((line, Tok::Close)),
            (',', _, _) => out.push((line, Tok::Comma)),
            ('*', _, _) => out.push((line, Tok::Glob)),
            (c, _, _) if c.is_alphabetic() || c == '_' => {
                let mut word = String::from(c);
                while let Some(c) = chars.next_if(|c| c.is_alphanumeric() || *c == '_') {
                    word.push(c);
                }
                if matches!(word.as_str(), "r" | "br") && matches!(chars.peek(), Some('#' | '"')) {
                    let mut look = chars.clone();
                    let mut hashes = 0;
                    while look.next_if_eq(&'#').is_some() {
                        hashes += 1;
                    }
                    if look.peek() == Some(&'"') {
                        look.next();
                        chars = look;
                        skip_string(&mut chars, &mut line, hashes);
                        continue;
                    }
                    if hashes == 1
                        && word == "r"
                        && look.peek().is_some_and(|c| c.is_alphabetic() || *c == '_')
                    {
                        chars.next();
                        word.clear();
                        while let Some(c) = chars.next_if(|c| c.is_alphanumeric() || *c == '_') {
                            word.push(c);
                        }
                    }
                }
                out.push((line, Tok::Word(word)));
            }
            _ => {}
        }
    }
    out
}

type Chars<'a> = std::iter::Peekable<std::str::Chars<'a>>;

fn skip_to(chars: &mut Chars<'_>, line: &mut usize, end: &str) {
    let mut tail = String::new();
    for c in chars.by_ref() {
        if c == '\n' {
            *line += 1;
        }
        tail.push(c);
        if tail.ends_with(end) {
            return;
        }
    }
}

fn skip_block_comment(chars: &mut Chars<'_>, line: &mut usize) {
    let mut depth = 1usize;
    while let Some(c) = chars.next() {
        match c {
            '\n' => *line += 1,
            '/' if chars.next_if_eq(&'*').is_some() => depth += 1,
            '*' if chars.next_if_eq(&'/').is_some() => {
                depth -= 1;
                if depth == 0 {
                    return;
                }
            }
            _ => {}
        }
    }
}

fn skip_string(chars: &mut Chars<'_>, line: &mut usize, hashes: usize) {
    while let Some(c) = chars.next() {
        match c {
            '\\' if hashes == 0 => {
                chars.next();
            }
            '\n' => *line += 1,
            '"' if (0..hashes).all(|_| chars.next_if_eq(&'#').is_some()) => return,
            _ => {}
        }
    }
}

fn sources_in(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
    for entry in std::fs::read_dir(dir).expect("src is readable") {
        let path = entry.expect("an entry").path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        if path.is_dir() {
            if name != "tests" {
                sources_in(&path, out);
            }
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            let src = std::fs::read_to_string(&path).expect("a source file");
            out.push((path.display().to_string(), src));
        }
    }
}

#[test]
fn the_source_names_no_sdk_wire_path() {
    let mut sources = Vec::new();
    for krate in [
        env!("CARGO_MANIFEST_DIR"),
        concat!(env!("CARGO_MANIFEST_DIR"), "-plugin"),
    ] {
        sources_in(&std::path::Path::new(krate).join("src"), &mut sources);
    }
    let texts: Vec<&str> = sources.iter().map(|(_, src)| src.as_str()).collect();
    let mut found = Vec::new();
    for ((name, _), paths) in sources.iter().zip(scan_sources(&texts)) {
        for (line, sdk_path) in paths {
            found.push(format!("{name}:{line}: names `{sdk_path}`"));
        }
    }
    assert!(
        found.is_empty(),
        "the typed interface hides the wire:\n{}",
        found.join("\n")
    );
}

#[test]
fn nested_block_comments_and_raw_identifiers_scan_cleanly() {
    let hidden = scan("/* /* inner */ use busbar_plugin_sdk::records::Reply; */\n");
    assert!(hidden.is_empty(), "{hidden:?}");
    let exposed = scan("/* outer /* inner */ still */ use busbar_plugin_sdk::records::Reply;\n");
    assert_eq!(exposed.len(), 1, "{exposed:?}");
    let raw_ident = scan("let r#type = 1;\nuse busbar_plugin_sdk::records::Reply;\n");
    assert_eq!(raw_ident.len(), 1, "{raw_ident:?}");
}

/// Every finding in `files`, scanned together as one plugin's sources.
fn findings(files: &[&str]) -> Vec<(usize, String)> {
    scan_sources(files).concat()
}

#[test]
fn the_scan_finds_a_wire_path_however_it_is_named() {
    let cases: &[&[&str]] = &[
        &["use busbar_plugin_sdk::records::Reply;"],
        &["use ::busbar_plugin_sdk::bridge;"],
        &["use busbar_plugin_sdk::{fail::Fail, secret::tag};"],
        &["fn f() { let _ = busbar_plugin_sdk::Status::Ok; }"],
        &["use busbar_plugin_sdk as sdk; use sdk::records::Reply;"],
        &["use busbar_plugin_sdk::{self as sdk}; fn f(_: sdk::records::Reply) {}"],
        &["use busbar_plugin_sdk::*; fn f(_: records::Reply) {}"],
        &["use busbar_plugin_sdk::{fail::Fail, *};"],
        &["use busbar_plugin_sdk::need::*;"],
        &["extern crate busbar_plugin_sdk as sdk; use sdk::host::HostFns;"],
        &["use busbar_plugin_sdk::secret as kind; fn f() { let _ = kind::tag::CONFIG; }"],
        &["use busbar_plugin_sdk::secret as kind; use kind::*;"],
        &["use busbar_plugin_sdk::need; fn f(_: need::need::NeedErr) {}"],
        &["use busbar_plugin_sdk::need::{self}; fn f(_: need::ChainBytes) {}"],
        &["use busbar_plugin_sdk as sdk; use sdk as again; use again::ffi;"],
        &[
            "use crate::sdk::{wire};",
            "pub use busbar_plugin_sdk as sdk;",
        ],
        &[
            "use crate::a::sdk as k; fn f(_: k::records::Reply) {}",
            "pub mod a { pub use busbar_plugin_sdk as sdk; }",
        ],
    ];
    let missed: Vec<_> = cases
        .iter()
        .filter(|files| findings(files).is_empty())
        .collect();
    assert!(missed.is_empty(), "no finding for: {missed:#?}");
}

#[test]
fn the_typed_surface_and_local_names_scan_cleanly() {
    let cases: &[&[&str]] = &[
        &["use busbar_plugin_sdk::typed::{Settled as Out, *};"],
        &["use busbar_plugin_sdk::fail::{failed::{F_LIMIT}, refused::*, Fail};"],
        &["use busbar_plugin_sdk::secure as guarded; fn f(_: guarded::SecureVec) {}"],
        &["mod records { pub struct Reply; } fn f(_: records::Reply) {}"],
        &["use super::*; fn f(x: u8) -> u8 { x * 2 }"],
        &[
            "use busbar_plugin_sdk::json; mod records { pub mod tag {} }",
            "use crate::records::tag; use crate::json::parse;",
        ],
    ];
    for files in cases {
        let found = findings(files);
        assert!(found.is_empty(), "{files:?}: {found:?}");
    }
}
