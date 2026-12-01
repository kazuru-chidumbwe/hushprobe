// rustls client driver (ring provider, root store with the test root only). One arm: default.
// rustls exposes no verification result after a completed handshake, so no field is counted.
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

fn q(s: &str) -> String {
    serde_json::to_string(s).unwrap()
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() != 5 || a[1] != "default" {
        eprintln!("usage: driver default PORT NAME CAFILE");
        std::process::exit(2);
    }
    let (port, name, cafile) = (&a[2], a[3].clone(), &a[4]);
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(cafile).expect("ca") {
        roots.add(c.expect("ca pem")).expect("add root");
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let sn = ServerName::try_from(name).expect("name");
    let conn = ClientConnection::new(Arc::new(cfg), sn).expect("conn");
    let sock = TcpStream::connect(format!("127.0.0.1:{}", port)).expect("tcp");
    sock.set_read_timeout(Some(Duration::from_secs(30))).ok();
    sock.set_write_timeout(Some(Duration::from_secs(30))).ok();
    let mut tls = StreamOwned::new(conn, sock);

    let mut err = String::new();
    let mut done = false;
    let mut app = false;
    let mut ver = String::new();
    let mut hs: Result<(), std::io::Error> = Ok(());
    while tls.conn.is_handshaking() {
        if let Err(e) = tls.conn.complete_io(&mut tls.sock) {
            hs = Err(e);
            break;
        }
    }
    match hs {
        Err(e) => err = format!("{}", e),
        Ok(()) => {
            done = true;
            ver = format!("{:?}", tls.conn.protocol_version());
            if tls.write_all(b"ping\n").is_ok() && tls.flush().is_ok() {
                let mut line = String::new();
                let mut r = BufReader::new(&mut tls);
                if r.read_line(&mut line).is_ok() {
                    app = line.trim() == "pong";
                }
            }
        }
    }
    println!(
        "{{\"arm\":\"default\",\"lib_version\":{},\"returned_error\":{},\"error\":{},\"handshake_done\":{},\"status_signal\":false,\"status\":{{}},\"app_ok\":{},\"version\":{}}}",
        q(env!("HUSHPROBE_RUSTLS_VERSION")),
        !done,
        q(&err),
        done,
        app,
        q(&ver)
    );
}
