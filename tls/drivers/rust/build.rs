// Records the resolved rustls version from Cargo.lock into the binary.
fn main() {
    let lock = std::fs::read_to_string("Cargo.lock").unwrap_or_default();
    let mut v = String::from("rustls unknown");
    let mut it = lock.lines();
    while let Some(l) = it.next() {
        if l.trim() == "name = \"rustls\"" {
            if let Some(n) = it.next() {
                v = format!("rustls {}", n.trim().trim_start_matches("version = ").trim_matches('"'));
            }
        }
    }
    println!("cargo:rustc-env=HUSHPROBE_RUSTLS_VERSION={}", v);
    println!("cargo:rerun-if-changed=Cargo.lock");
}
