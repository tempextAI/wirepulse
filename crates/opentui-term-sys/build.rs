use std::env;
use std::path::{Path, PathBuf};
use std::process;

fn lib_filename(target: &str) -> &'static str {
    if target.contains("windows-msvc") {
        "opentui_term_abi.lib"
    } else {
        "libopentui_term_abi.a"
    }
}

fn find_lib_dir(target: &str, filename: &str) -> Option<PathBuf> {
    if let Some(raw) = env::var_os("OPENTUI_TERM_ABI_DIR") {
        let base = PathBuf::from(raw);
        for candidate in [base.join(target), base.clone()] {
            if candidate.join(filename).is_file() {
                return Some(candidate);
            }
        }
        eprintln!(
            "error: OPENTUI_TERM_ABI_DIR={} does not contain {} (checked root and {}/).",
            base.display(),
            filename,
            target
        );
        process::exit(1);
    }

    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap_or_default());
    let mut search_roots = vec![manifest_dir.join("prebuilt").join(target)];
    if let Some(ws_root) = manifest_dir.parent().and_then(Path::parent) {
        search_roots.push(ws_root.join("vendor").join("opentui-term-abi").join(target));
        search_roots.push(
            ws_root
                .join("prebuilt")
                .join("opentui-term-abi")
                .join(target),
        );
    }

    search_roots
        .into_iter()
        .find(|dir| dir.join(filename).is_file())
}

fn main() {
    println!("cargo:rerun-if-env-changed=OPENTUI_TERM_ABI_DIR");

    let target = env::var("TARGET").unwrap_or_default();
    let filename = lib_filename(&target);

    let Some(lib_dir) = find_lib_dir(&target, filename) else {
        eprintln!(
            "\nerror: prebuilt OpenTUI C-ABI static library ({filename}) not found for target `{target}`.\n\n\
             To build WirePulse with the interactive terminal dashboard:\n  \
               1. Download `opentui-term-abi-v1.0.0-{target}.tar.gz` (or `.zip` on Windows) from the WirePulse release.\n  \
               2. Verify its SHA-256 digest against `SHA256SUMS.txt` and extract it.\n  \
               3. Build with `OPENTUI_TERM_ABI_DIR=/path/to/extracted cargo build --release`.\n\n\
             Or build the pure-source headless CLI (zero binary dependencies) with:\n  \
               cargo build --release --no-default-features\n"
        );
        process::exit(1);
    };

    println!(
        "cargo:rerun-if-changed={}",
        lib_dir.join(filename).display()
    );
    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    println!("cargo:rustc-link-lib=static=opentui_term_abi");
}
