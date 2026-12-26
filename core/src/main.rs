use jooony_core::{config::Config, profiles, proxy, VERSION};

fn usage() -> ! {
    eprintln!(
        "jooony-core {VERSION}\n\n\
         USAGE:\n  \
           jooony-core run -c <config.json>\n  \
           jooony-core genkey\n  \
           jooony-core version\n  \
           jooony-core --list-profiles\n\n\
         Config (JSON): role=entry|exit, mode=direct|reverse, transport=tcp|tls|httpupgrade|kcp|quic|ws|auto,\n\
         profile=adaptive|balanced|gaming|throughput|stealth (aliases: fast, extreme), listen, peer, key, peer_key, psk,\n\
         fwd_ports=8080,8000-8005, fwd_listen, sni, ws_path, alpn, tls_cert, tls_key,\n\
         health_listen, chain=[tcp,tls,httpupgrade,ws], state_dir, overrides={{...}}"
    );
    std::process::exit(2)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("");
    match cmd {
        "version" | "--version" | "-v" => println!("{VERSION}"),
        "--list-profiles" | "list-profiles" => println!("{}", profiles::list_json()),
        "genkey" => match jooony_core::keygen() {
            Ok(v) => println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default()),
            Err(e) => {
                eprintln!("genkey failed: {e}");
                std::process::exit(1);
            }
        },
        "run" => {
            let mut cfg_path: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "-c" | "--config" => {
                        cfg_path = args.get(i + 1).cloned();
                        i += 1;
                    }
                    other => {
                        eprintln!("unknown argument '{other}'");
                        usage();
                    }
                }
                i += 1;
            }
            let path = match cfg_path {
                Some(p) => p,
                None => {
                    eprintln!("run requires -c <config.json>");
                    usage();
                }
            };
            if let Err(e) = run_config(&path) {
                eprintln!("jooony-core: {e:#}");
                std::process::exit(1);
            }
        }
        _ => usage(),
    }
}

fn run_config(path: &str) -> anyhow::Result<()> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("read {path}: {e}"))?;
    let cfg: Config = serde_json::from_str(&raw)
        .map_err(|e| anyhow::anyhow!("parse {path}: {e}"))?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        tokio::select! {
            r = proxy::run(cfg) => r,
            _ = tokio::signal::ctrl_c() => Ok(()),
        }
    })
}