//! Dependency policy (Aikido 66266449): no lockfile of this repository may resolve
//! `pin-project-lite` below 0.2.19.

// Compare only against a stable SemVer floor. Build metadata has no precedence, and a
// prerelease sorts below the stable version with the same major, minor and patch.
fn meets_minimum(version: &str) -> bool {
    fn valid_identifiers(s: &str, prerelease: bool) -> bool {
        s.split('.').all(|id| {
            !id.is_empty()
                && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !(prerelease
                    && id.len() > 1
                    && id.starts_with('0')
                    && id.bytes().all(|b| b.is_ascii_digit()))
        })
    }

    let version = match version.split_once('+') {
        Some((v, build)) if valid_identifiers(build, false) => v,
        Some(_) => return false,
        None => version,
    };
    let (core, release) = match version.split_once('-') {
        Some((v, pre)) if valid_identifiers(pre, true) => (v, false),
        Some(_) => return false,
        None => (version, true),
    };
    let mut parts = core.split('.');
    let mut numbers = [0_u64; 3];
    for n in &mut numbers {
        let Some(part) = parts.next() else {
            return false;
        };
        if part.len() > 1 && part.starts_with('0') {
            return false;
        }
        let Ok(value) = part.parse() else {
            return false;
        };
        *n = value;
    }
    parts.next().is_none() && (numbers, release) >= ([0, 2, 19], true)
}

#[test]
fn minimum_uses_semver_precedence_and_rejects_malformed_versions() {
    for version in ["0.2.19", "0.2.19+build.01", "0.2.20-rc.1"] {
        assert!(meets_minimum(version), "{version}");
    }
    for version in [
        "0.2.18",
        "0.2.19-rc.1",
        "0.2.19-rc.1+build",
        "1.0",
        "1.0.x",
        "1.0.0.1",
        "1.00.0",
        "1.0.0-01",
        "1.0.0-",
        "1.0.0+bad..build",
        "1.0.0+!",
    ] {
        assert!(!meets_minimum(version), "{version}");
    }
}

#[test]
fn lockfiles_resolve_pin_project_lite_at_0_2_19_or_newer() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
    let mut checked = 0;
    for rel in ["Cargo.lock", "fuzz/Cargo.lock"] {
        let path = format!("{root}/{rel}");
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let mut lines = text.lines();
        while let Some(line) = lines.next() {
            if line.trim() != "name = \"pin-project-lite\"" {
                continue;
            }
            let version = lines
                .next()
                .unwrap_or("")
                .trim()
                .strip_prefix("version = \"")
                .and_then(|s| s.strip_suffix('"'))
                .expect("a quoted lockfile version");
            assert!(
                meets_minimum(version),
                "{rel} resolves pin-project-lite {version}; 0.2.19 or newer is required"
            );
            checked += 1;
        }
    }
    assert!(
        checked > 0,
        "no pin-project-lite entry found in any lockfile"
    );
}
