//! Every signal id a feature can emit must be registered in
//! `shared::signal_registry`, or `traur signals` hides it and `traur ignore`
//! rejects it. The SA-PIPE-* signals shipped unregistered for a whole release;
//! this runs every corpus package through the analysers and checks each id.

use std::collections::BTreeSet;
use traur::coordinator;
use traur::shared::{local_scan, signal_registry};

#[test]
fn every_emitted_signal_is_registered() {
    let mut unknown = BTreeSet::new();
    for kind in ["benign", "malicious"] {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus").join(kind);
        for entry in std::fs::read_dir(&root).unwrap().flatten() {
            let dir = entry.path();
            if !dir.join("PKGBUILD").exists() {
                continue;
            }
            let name = dir.file_name().unwrap().to_string_lossy().to_string();
            let Ok(loaded) = local_scan::load_dir(&name, &dir) else { continue };
            let result = coordinator::run_analysis(&loaded.context);
            for s in &result.signals {
                if !signal_registry::is_known_signal(&s.id) {
                    unknown.insert(format!("{} (from {name})", s.id));
                }
            }
        }
    }
    assert!(unknown.is_empty(), "unregistered signal ids:\n  {}", unknown.into_iter().collect::<Vec<_>>().join("\n  "));
}

/// Ids written in the source but emitted by no corpus case are checked too:
/// every `"X-..."` / `"{prefix}X-..."` string literal under `src/` that looks
/// like a signal id must be registered.
#[test]
fn every_signal_id_literal_in_source_is_registered() {
    // Fixtures used only inside unit tests.
    const TEST_FIXTURES: &[&str] = &["P-A", "P-B", "SA-FOO"];
    let re = regex::Regex::new(r#""(?:\{[a-z_]+\})?((?:SA|P|T|B|M|G)-[A-Z0-9-]*[A-Z0-9])""#).unwrap();
    let mut unknown = BTreeSet::new();
    let mut stack = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                for cap in re.captures_iter(&text) {
                    let id = &cap[1];
                    if !TEST_FIXTURES.contains(&id) && !signal_registry::is_known_signal(id) {
                        unknown.insert(format!("{id} ({})", path.display()));
                    }
                }
            }
        }
    }
    assert!(unknown.is_empty(), "unregistered signal ids:\n  {}", unknown.into_iter().collect::<Vec<_>>().join("\n  "));
}
