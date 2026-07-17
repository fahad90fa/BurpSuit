//! FreeBurp - a free, open-source web application security testing proxy.
//!
//! Use only against systems you are explicitly authorised to test.

mod api;
mod ca;
mod comparer;
mod decoder;
mod gui;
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
use http_util::Upstream;
use state::AppState;
use tokio_rustls::TlsAcceptor;

struct Config {
    proxy_host: String,
    proxy_port: u16,
    web_port: u16,
    ca_dir: PathBuf,
    headless: bool,
    selftest: bool,
    upstream: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            proxy_host: "127.0.0.1".to_string(),
            proxy_port: 8080,
            web_port: 8081,
            ca_dir: PathBuf::from(".freeburp"),
            headless: false,
            selftest: false,
            upstream: None,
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
            "--upstream" => {
                cfg.upstream = args.next();
            }
            "--headless" => cfg.headless = true,
            "--selftest" => cfg.selftest = true,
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
         By default a native desktop window opens. Use --headless on servers\n\
         with no display to run the browser-based control panel instead.\n\n\
         OPTIONS:\n\
         \x20   --proxy-host <HOST>   Interface for the proxy (default 127.0.0.1; use 0.0.0.0 for other devices)\n\
         \x20   -p, --proxy-port <N>  Proxy port (default 8080)\n\
         \x20   -w, --web-port <N>    Control panel port for --headless, localhost only (default 8081)\n\
         \x20   --upstream <HOST:PORT> Route outbound traffic through another proxy\n\
         \x20   --ca-dir <DIR>        Where to store the CA cert/key (default ./.freeburp)\n\
         \x20   --headless            Run the web control panel instead of the desktop GUI\n\
         \x20   -h, --help            Show this help"
    );
}

fn main() {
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

    let resolver = Arc::new(DynamicCertResolver::new(ca.clone()));
    let mut server_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls_acceptor = TlsAcceptor::from(Arc::new(server_config));
    let tls_connector = http_util::build_tls_connector();

    let proxy_exposed = !matches!(
        cfg.proxy_host.as_str(),
        "127.0.0.1" | "localhost" | "::1"
    );
    let state = Arc::new(AppState::new(
        ca,
        tls_acceptor,
        tls_connector,
        cfg.proxy_port,
        cfg.web_port,
        proxy_exposed,
    ));

    if let Some(u) = &cfg.upstream {
        match Upstream::parse(u) {
            Some(up) => state.set_upstream(Some(up)),
            None => eprintln!("warning: could not parse --upstream '{u}', ignoring"),
        }
    }

    let proxy_addr: SocketAddr = format!("{}:{}", cfg.proxy_host, cfg.proxy_port)
        .parse()
        .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], cfg.proxy_port)));
    let web_addr = SocketAddr::from(([127, 0, 0, 1], cfg.web_port));

    // Multi-threaded tokio runtime drives the proxy + all outbound requests.
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("fatal: could not start async runtime: {e}");
            std::process::exit(1);
        }
    };

    if cfg.selftest {
        gui::selftest(state, rt);
        return;
    }

    rt.spawn(proxy::run(state.clone(), proxy_addr));

    print_banner(&cfg);

    if cfg.headless {
        rt.spawn(api::run(state.clone(), web_addr));
        println!("  Running headless. Open the control panel in your browser.\n");
        rt.block_on(std::future::pending::<()>());
    } else {
        // Desktop GUI owns the runtime so background tasks stay alive.
        if let Err(e) = gui::run(state, rt) {
            eprintln!("could not open the desktop window: {e}");
            eprintln!("If this machine has no display, run with --headless to use the web panel.");
            std::process::exit(1);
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
    if cfg.headless {
        println!("  Control panel: http://127.0.0.1:{}", cfg.web_port);
    } else {
        println!("  Desktop GUI:  opening window…");
    }
    println!();
    println!("  Setup:");
    println!(
        "   1. Point your browser/system HTTP+HTTPS proxy at {}:{}",
        cfg.proxy_host, cfg.proxy_port
    );
    println!("   2. Install the CA certificate from the .freeburp dir (or http://freeburp via the proxy)");
    println!("   3. Browse your authorised target and start testing.");
    println!();
    println!("  Only test systems you are authorised to assess.\n");
}
