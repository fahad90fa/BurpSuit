//! FreeBurp - a free, open-source web application security testing proxy.
//!
//! Use only against systems you are explicitly authorised to test.

mod api;
mod ca;
mod comparer;
mod decoder;
mod http_util;
mod intruder;
mod models;
mod proxy;
mod scanner;
mod state;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use ca::{CertAuthority, DynamicCertResolver};
use state::AppState;
use tokio_rustls::TlsAcceptor;

struct Config {
    proxy_host: String,
    proxy_port: u16,
    web_port: u16,
    ca_dir: PathBuf,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            proxy_host: "127.0.0.1".to_string(),
            proxy_port: 8080,
            web_port: 8081,
            ca_dir: PathBuf::from(".freeburp"),
        }
    }
}

fn parse_args() -> Config {
    let mut cfg = Config::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--proxy-host" => {
                if let Some(v) = args.next() {
                    cfg.proxy_host = v;
                }
            }
            "--proxy-port" | "-p" => {
                if let Some(v) = args.next().and_then(|v| v.parse().ok()) {
                    cfg.proxy_port = v;
                }
            }
            "--web-port" | "-w" => {
                if let Some(v) = args.next().and_then(|v| v.parse().ok()) {
                    cfg.web_port = v;
                }
            }
            "--ca-dir" => {
                if let Some(v) = args.next() {
                    cfg.ca_dir = PathBuf::from(v);
                }
            }
            "--help" | "-h" => {
                print_help();
                std::process::exit(0);
            }
            other => {
                eprintln!("unknown argument: {other}");
                print_help();
                std::process::exit(1);
            }
        }
    }
    cfg
}

fn print_help() {
    println!(
        "FreeBurp - free web security testing proxy\n\n\
         USAGE:\n    freeburp [OPTIONS]\n\n\
         OPTIONS:\n\
         \x20   --proxy-host <HOST>   Interface for the proxy (default 127.0.0.1; use 0.0.0.0 for other devices)\n\
         \x20   -p, --proxy-port <N>  Proxy port (default 8080)\n\
         \x20   -w, --web-port <N>    Control panel port, localhost only (default 8081)\n\
         \x20   --ca-dir <DIR>        Where to store the CA cert/key (default ./.freeburp)\n\
         \x20   -h, --help            Show this help"
    );
}

#[tokio::main]
async fn main() {
    // Install the ring crypto provider as the process default for rustls.
    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();

    let cfg = parse_args();

    let ca = match CertAuthority::load_or_generate(&cfg.ca_dir) {
        Ok(ca) => Arc::new(ca),
        Err(e) => {
            eprintln!("fatal: could not initialise CA: {e}");
            std::process::exit(1);
        }
    };

    // Build the MITM TLS acceptor with a resolver that mints certs per host.
    let resolver = Arc::new(DynamicCertResolver::new(ca.clone()));
    let mut server_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls_acceptor = TlsAcceptor::from(Arc::new(server_config));

    let tls_connector = http_util::build_tls_connector();

    let state = Arc::new(AppState::new(
        ca.clone(),
        tls_acceptor,
        tls_connector,
        cfg.proxy_port,
        cfg.web_port,
    ));

    let proxy_addr: SocketAddr = format!("{}:{}", cfg.proxy_host, cfg.proxy_port)
        .parse()
        .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], cfg.proxy_port)));
    let web_addr = SocketAddr::from(([127, 0, 0, 1], cfg.web_port));

    print_banner(&cfg);

    tokio::select! {
        r = proxy::run(state.clone(), proxy_addr) => {
            if let Err(e) = r { eprintln!("[proxy] fatal: {e}"); }
        }
        r = api::run(state.clone(), web_addr) => {
            if let Err(e) = r { eprintln!("[web] fatal: {e}"); }
        }
    }
}

fn print_banner(cfg: &Config) {
    println!(
        "\n\
        ███████╗██████╗ ███████╗███████╗██████╗ ██╗   ██╗██████╗ ██████╗ \n\
        ██╔════╝██╔══██╗██╔════╝██╔════╝██╔══██╗██║   ██║██╔══██╗██╔══██╗\n\
        █████╗  ██████╔╝█████╗  █████╗  ██████╔╝██║   ██║██████╔╝██████╔╝\n\
        ██╔══╝  ██╔══██╗██╔══╝  ██╔══╝  ██╔══██╗██║   ██║██╔══██╗██╔═══╝ \n\
        ██║     ██║  ██║███████╗███████╗██████╔╝╚██████╔╝██║  ██║██║     \n\
        ╚═╝     ╚═╝  ╚═╝╚══════╝╚══════╝╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝     \n\
        Free web application security testing proxy\n"
    );
    println!("  Proxy:        http://{}:{}", cfg.proxy_host, cfg.proxy_port);
    println!("  Control panel: http://127.0.0.1:{}", cfg.web_port);
    println!();
    println!("  Setup:");
    println!(
        "   1. Point your browser's HTTP/HTTPS proxy at {}:{}",
        cfg.proxy_host, cfg.proxy_port
    );
    println!(
        "   2. Install the CA cert: http://127.0.0.1:{}/freeburp-ca.pem",
        cfg.web_port
    );
    println!("      (or browse to http://freeburp through the proxy)");
    println!("   3. Open the control panel and start testing.");
    println!();
    println!("  Only test systems you are authorised to assess.\n");
}
