// SPDX-License-Identifier: GPL-3.0-only
//! Build the pinned upstream modules without the execution client or network stack.
use std::{env, fs, path::Path, process::Command};

// Git blob IDs from lambdaclass/ethrex bf2962772cfb218d11bd0379dc0b3415a99244d0.
fn source(root: &Path, name: &str, blob: &str) -> String {
    let path = root.join(name);
    println!("cargo:rerun-if-changed={}", path.display());
    let id = Command::new("git")
        .args(["hash-object", "--no-filters"])
        .arg(&path)
        .output()
        .expect("git hash-object");
    assert!(id.status.success(), "cannot hash {name}");
    assert_eq!(String::from_utf8(id.stdout).unwrap().trim(), blob, "{name}");
    fs::read_to_string(path).unwrap()
}

fn section<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let part = &text[text.find(start).expect("missing section")..];
    part.split_once(end).expect("missing section end").0
}

fn main() {
    println!("cargo:rerun-if-env-changed=ETHREX_SRC");
    let root = env::var_os("ETHREX_SRC").expect("set ETHREX_SRC to the pinned Ethrex checkout");
    let root = Path::new(&root).canonicalize().unwrap();
    let out = env::var_os("OUT_DIR").unwrap();
    let out = Path::new(&out);
    let light = root.join("tooling/partial/src/light_client");
    let mut modules = String::new();
    for (file, id) in [
        ("bls.rs", "de12524637724c8d6c136c304f6d0b2ba35bfbdd"),
        ("merkle.rs", "0e70e5a12705ccfb5d239693161e5861032fca97"),
        ("sync.rs", "55cf1620b2b7964b826c9781336b34a7d90504e4"),
        ("types.rs", "a2c18867b0c1532fa6cfe96ce380205c80e60757"),
    ] {
        let path = out.join(file);
        fs::write(&path, source(&light, file, id)).unwrap();
        let name = file.strip_suffix(".rs").unwrap();
        modules.push_str(&format!("#[path = {path:?}] pub mod {name};\n"));
    }
    fs::write(out.join("modules.rs"), modules).unwrap();

    let common = source(
        &root,
        "crates/common/types/stateless_ssz.rs",
        "39046e5bbd3bc81a4cb2984c7c7930c4c3da4d4f",
    );
    let address = section(&common, "/// A 20-byte value", "// ── LogsBloom");
    fs::write(out.join("address.rs"), address).unwrap();

    let api = source(&light, "beacon_api.rs", "84f32ecd9f47cd768d065432ad9ab09510b2c84d");
    let constant = section(&api, "const FAR_FUTURE_EPOCH:", "/// A beacon API request");
    let spec = section(&api, "pub fn light_client_spec_from(", "#[cfg(test)]");
    fs::write(out.join("spec.rs"), format!("{constant}{spec}")).unwrap();
}
