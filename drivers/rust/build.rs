// Record the compiler that built the driver and the passauf checkout it links, for the run artifact's provenance.
// The same build script serves drivers/rust (passauf v0.2.0) and drivers/rust-v0.2.1, so the checkout is read from
// the building package's Cargo.toml.
use std::path::Path;

fn main() {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let v = std::process::Command::new(rustc)
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .unwrap_or_default();
    println!("cargo:rustc-env=DRIVER_RUSTC_VERSION={}", v.trim());

    let dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    let manifest = std::fs::read_to_string(Path::new(&dir).join("Cargo.toml")).expect("Cargo.toml");
    let rel = manifest
        .lines()
        .find(|l| l.trim_start().starts_with("passauf = "))
        .and_then(|l| l.split("path = \"").nth(1))
        .and_then(|rest| rest.split('"').next())
        .expect("Cargo.toml names the passauf checkout as a path dependency");
    let src = Path::new(&dir).join(rel);
    let src = src.canonicalize().unwrap_or(src);
    println!("cargo:rustc-env=DRIVER_PASSAUF_SRC={}", src.display());
}
