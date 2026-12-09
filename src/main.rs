#[macro_use]
mod logger;
mod ca;
mod menu;
mod cf_tunnel;
mod fragment;
mod config;
mod relay;
mod scanner;
mod socks5;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ca::{CertAuthority, CA_COMMON_NAME};
use cf_tunnel::CfTunnelClient;
use config::{CfTransport, Config, ProxyMode, RelayBackend, ScannerProvider};
use relay::{decode_body, RelayClient, RelayItem};
use scanner::{detect_url_provider, run_smart_scanner, ScanMode, ScanTarget};
use socks5::handle_socks5;
use std::collections::HashMap;
use std::io::{self, ErrorKind, Write};
use std::sync::Arc;
use tokio::io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

struct CliOptions {
    config_path: String,
    backend: Option<RelayBackend>,
    cf_url: Option<String>,
    cf_sni: Option<String>,
    vercel_url: Option<String>,
    vercel_sni: Option<String>,
    netlify_url: Option<String>,
    netlify_sni: Option<String>,
    enable_fragment: bool,
    mode: Option<ProxyMode>,
    host: Option<String>,
    port: Option<u16>,
    socks_port: Option<u16>,
    script_id: Option<String>,
    auth_key: Option<String>,
    no_prompt: bool,
    open_menu: bool,
    install_cert: bool,
    scan_ip: bool,
    scan_cf: bool,
    scan_fastly: bool,
    scan_vercel: bool,
    scan_mode: ScanMode,
    scan_count: Option<usize>,
    scan_concurrency: Option<usize>,
    save_scan: bool,
    log_level: Option<String>,
    show_help: bool,
    show_version: bool,
}

fn parse_cli() -> Result<CliOptions, Box<dyn std::error::Error + Send + Sync>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut opts = CliOptions {
        config_path: "config.json".to_string(),
        backend: None,
        cf_url: None,
        cf_sni: None,
        vercel_url: None,
        vercel_sni: None,
        netlify_url: None,
        netlify_sni: None,
        enable_fragment: false,
        mode: None,
        host: None,
        port: None,
        socks_port: None,
        script_id: None,
        auth_key: None,
        no_prompt: false,
        open_menu: false,
        install_cert: false,
        scan_ip: false,
        scan_cf: false,
        scan_fastly: false,
        scan_vercel: false,
        scan_mode: ScanMode::Standard,
        scan_count: None,
        scan_concurrency: None,
        save_scan: false,
        log_level: None,
        show_help: false,
        show_version: false,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => opts.show_help = true,
            "-V" | "--version" => opts.show_version = true,
            "--install-cert" => opts.install_cert = true,
            "--no-prompt" => opts.no_prompt = true,
            "--menu" => opts.open_menu = true,
            "--scan-ip" => opts.scan_ip = true,
            "--scan-cf" => opts.scan_cf = true,
            "--scan-fastly" => opts.scan_fastly = true,
            "--scan-vercel" => opts.scan_vercel = true,
            "--scan-mode" => {
                i += 1;
                opts.scan_mode = ScanMode::from_str(args.get(i).ok_or("Missing value for --scan-mode")?);
            }
            "--save" => opts.save_scan = true,
            "--log-level" => {
                i += 1;
                opts.log_level = Some(args.get(i).ok_or("Missing value for --log-level")?.clone());
            }
            "--backend" | "-b" => {
                i += 1;
                let val = args.get(i).ok_or("Missing value for --backend")?;
                opts.backend = Some(RelayBackend::from_str(val)?);
            }
            "--cf-url" => {
                i += 1;
                opts.cf_url = Some(args.get(i).ok_or("Missing value for --cf-url")?.clone());
            }
            "--cf-sni" => {
                i += 1;
                opts.cf_sni = Some(args.get(i).ok_or("Missing value for --cf-sni")?.clone());
            }
            "--vercel-url" => {
                i += 1;
                opts.vercel_url = Some(args.get(i).ok_or("Missing value for --vercel-url")?.clone());
            }
            "--vercel-sni" => {
                i += 1;
                opts.vercel_sni = Some(args.get(i).ok_or("Missing value for --vercel-sni")?.clone());
            }
            "--netlify-url" => {
                i += 1;
                opts.netlify_url = Some(args.get(i).ok_or("Missing value for --netlify-url")?.clone());
            }
            "--netlify-sni" => {
                i += 1;
                opts.netlify_sni = Some(args.get(i).ok_or("Missing value for --netlify-sni")?.clone());
            }
            "--fragment" => opts.enable_fragment = true,
            "--scan-count" => {
                i += 1;
                let val = args.get(i).ok_or("Missing value for --scan-count")?;
                opts.scan_count = Some(val.parse()?);
            }
            "--scan-concurrency" => {
                i += 1;
                let val = args.get(i).ok_or("Missing value for --scan-concurrency")?;
                opts.scan_concurrency = Some(val.parse()?);
            }
            "--config" | "-c" => {
                i += 1;
                opts.config_path = args.get(i).ok_or("Missing value for --config")?.clone();
            }
            "--mode" | "-m" => {
                i += 1;
                let val = args.get(i).ok_or("Missing value for --mode")?;
                opts.mode = Some(ProxyMode::from_str(val)?);
            }
            "--host" => {
                i += 1;
                opts.host = Some(args.get(i).ok_or("Missing value for --host")?.clone());
            }
            "--port" | "-p" => {
                i += 1;
                let val = args.get(i).ok_or("Missing value for --port")?;
                opts.port = Some(val.parse()?);
            }
            "--socks-port" => {
                i += 1;
                let val = args.get(i).ok_or("Missing value for --socks-port")?;
                opts.socks_port = Some(val.parse()?);
            }
            "--script-id" => {
                i += 1;
                opts.script_id = Some(args.get(i).ok_or("Missing value for --script-id")?.clone());
            }
            "--auth-key" => {
                i += 1;
                opts.auth_key = Some(args.get(i).ok_or("Missing value for --auth-key")?.clone());
            }
            arg if !arg.starts_with('-') => {
                opts.config_path = arg.to_string();
            }
            unknown => {
                return Err(format!("Unknown flag '{unknown}'. Run with --help for usage.").into());
            }
        }
        i += 1;
    }
    Ok(opts)
}

fn print_help() {
    println!();
    println!("  frontmux-relay v{} - Multi-Backend Proxy", env!("CARGO_PKG_VERSION"));
    println!("  ----------------------------------------------");
    println!("  USAGE: frontmux-relay [OPTIONS]");
    println!();
    println!("  OPTIONS:");
    println!("  -c, --config <FILE>   Config path (config.json)");
    println!("  -b, --backend <NAME>  Active relay backend:");
    println!("                        cloudflare|google|render|");
    println!("                        vercel|netlify|supabase|custom");
    println!("      --cf-url <URL>    Cloudflare Worker/Pages URL");
    println!("      --cf-sni <HOST>   Custom TLS SNI for CF");
    println!("      --vercel-url <U>  Vercel Relay URL");
    println!("      --vercel-sni <H>  Custom TLS SNI for Vercel");
    println!("      --netlify-url <U> Netlify Relay URL");
    println!("      --netlify-sni <H> Custom TLS SNI for Netlify");
    println!("      --fragment        Enable TLS Fragmentation");
    println!("  -m, --mode <MODE>     mixed | http | socks5 | dual");
    println!("      --host <IP>       Bind IP (default: 127.0.0.1)");
    println!("  -p, --port <PORT>     Main port (default: 8085)");
    println!("      --socks-port <P>  SOCKS5 port (default: 8086)");
    println!("      --script-id <ID>  Apps Script ID / URL");
    println!("      --auth-key <KEY>  Override AUTH_KEY");
    println!("      --menu            Open interactive menu");
    println!("      --no-prompt       Skip prompts & menu");
    println!("      --install-cert    Install/export Root CA");
    println!("      --scan-ip         Scan Google Clean IPs");
    println!("      --scan-cf         Scan Cloudflare Clean IPs");
    println!("      --scan-fastly     Scan Fastly Clean IPs");
    println!("      --scan-vercel     Scan Vercel Clean IPs");
    println!("      --scan-mode <M>   blink|quick|standard|deep|");
    println!("                        bathyal|abyssal");
    println!("      --scan-count <N>  Candidate IP count");
    println!("      --scan-concurrency <N>  Parallel scan workers");
    println!("      --save            Save scanned IPs to config");
    println!("      --log-level <L>   error|warn|info|debug|trace");
    println!("  -V, --version         Show version and exit");
    println!("  -h, --help            Show this help message");
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cli = parse_cli()?;
    if cli.show_help {
        print_help();
        return Ok(());
    }
    if cli.show_version {
        println!("frontmux-relay {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    if cli.scan_ip || cli.scan_cf || cli.scan_fastly || cli.scan_vercel {
        let cfg = Config::load(&cli.config_path).ok();
        let target = if cli.scan_cf {
            ScanTarget::Cloudflare
        } else if cli.scan_fastly {
            ScanTarget::Fastly
        } else if cli.scan_vercel {
            ScanTarget::Vercel
        } else {
            ScanTarget::Google
        };
        let frag = crate::config::TlsFragmentConfig::default();
        let (custom_cidrs, sni_pool) = match target {
            ScanTarget::Google => (
                cfg.as_ref().map(|c| c.scan_cidrs.clone()).unwrap_or_default(),
                cfg.as_ref().map(|c| c.sni_pool.clone()).unwrap_or_default(),
            ),
            ScanTarget::Cloudflare | ScanTarget::Fastly | ScanTarget::Vercel => {
                let snis = cfg.as_ref().map(|c| c.best_sni_for_target(target)).unwrap_or_else(|| vec![target.default_sni().to_string()]);
                (vec![], snis)
            }
        };

        let results = run_smart_scanner(
            target,
            cli.scan_mode,
            &custom_cidrs,
            &sni_pool,
            frag,
            cli.scan_count,
            cli.scan_concurrency,
        )
        .await;

        if results.is_empty() {
            println!("[Scan] No clean IPs found. Try --scan-mode deep or enable --fragment.");
            return Ok(());
        }

        println!();
        println!("Top Verified Clean {} IPs:", target.display_name());
        println!("----------------------------------------------");
        for (idx, r) in results.iter().take(10).enumerate() {
            println!(
                "  #{:<2} {:<15} | Colo: {:<4} | Avg: {:>4}ms | Jitter: {:>3}ms | HTTP {}",
                idx + 1,
                r.ip,
                r.colo,
                r.total_ms,
                r.jitter_ms,
                r.http_status
            );
        }
        println!("----------------------------------------------");

        let save_limit = cfg.as_ref().map(|c| c.clean_ip_count).unwrap_or(5).max(1);
        let top_ips: Vec<String> = if cli.scan_mode == ScanMode::Abyssal {
            results.iter().map(|r| r.ip.clone()).collect()
        } else {
            results.iter().take(save_limit).map(|r| r.ip.clone()).collect()
        };
        if cli.save_scan && cfg.is_some() {
            Config::save_provider_scanned_ips(&cli.config_path, target, &top_ips)?;
            println!("[OK] Saved {} {} Scanned Clean IPs to {}", top_ips.len(), target.display_name(), cli.config_path);
        } else {
            println!("Re-run with --save to write these top IPs into config.json.");
        }
        return Ok(());
    }

    if cli.install_cert {
        let ca = CertAuthority::load_or_create("ca")?;
        if ca.is_trusted_by_os() {
            println!("[OK] Local CA ({CA_COMMON_NAME}) is already trusted.");
            return Ok(());
        }
        if ca.install_to_os_store()? {
            println!("[OK] Local CA installed successfully.");
            return Ok(());
        }
        return Err("CA installation was declined or failed.".into());
    }

    let mut ran_from_menu = false;
    if cli.open_menu || (!cli.no_prompt && cli.backend.is_none()) {
        ran_from_menu = true;
        if !menu::run_interactive_menu(&cli.config_path).await? {
            return Ok(());
        }
    }

    let mut config = Config::load(&cli.config_path)?;
    if let Some(b) = cli.backend {
        config.relay_backend = b;
    }
    if let Some(u) = cli.cf_url {
        config.cf_worker_url = u;
    }
    if let Some(s) = cli.cf_sni {
        config.cf_sni = s;
    }
    if let Some(u) = cli.vercel_url {
        config.vercel_url = u;
    }
    if let Some(s) = cli.vercel_sni {
        config.vercel_sni = s;
    }
    if let Some(u) = cli.netlify_url {
        config.netlify_url = u;
    }
    if let Some(s) = cli.netlify_sni {
        config.netlify_sni = s;
    }
    if cli.enable_fragment {
        config.cf_fragment.enabled = true;
        config.vercel_fragment.enabled = true;
        config.netlify_fragment.enabled = true;
    }
    if let Some(m) = cli.mode {
        config.proxy_mode = m;
    }
    if let Some(h) = cli.host {
        config.bind_host = h;
    }
    if let Some(p) = cli.port {
        config.port = p;
    }
    if let Some(sp) = cli.socks_port {
        config.socks_port = sp;
    }
    if let Some(id) = cli.script_id {
        config.script_id = Some(serde_json::Value::String(id));
    }
    if let Some(key) = cli.auth_key {
        config.auth_key = key;
    }
    if let Some(lvl) = cli.log_level {
        config.log_level = lvl;
    }
    let parsed_lvl = logger::LogLevel::from_str(&config.log_level)?;
    logger::set_level(parsed_lvl);
    config.validate()?;
    if !ran_from_menu { ensure_smart_clean_ips(&mut config, &cli.config_path).await; } else { config.normalize_mux_flags(); }

    let config = Arc::new(config);
    let ca = CertAuthority::load_or_create(&config.ca_dir)?;

    let is_custom_http = config.relay_backend == RelayBackend::Custom
        && config
            .active_custom()
            .map(|c| c.protocol == CfTransport::Http)
            .unwrap_or(false);
    let needs_mitm_ca = config.relay_backend == RelayBackend::Google
        || config.relay_backend == RelayBackend::Vercel
        || config.relay_backend == RelayBackend::Netlify
        || config.relay_backend == RelayBackend::Supabase
        || is_custom_http
        || (config.relay_backend == RelayBackend::Cloudflare && config.cf_transport == CfTransport::Http)
        || (config.relay_backend == RelayBackend::Render && config.render_transport == CfTransport::Http);

    if needs_mitm_ca && !cli.no_prompt {
        ensure_ca_consent(&ca, &config.main_listen_addr());
    }
    if !cli.no_prompt
        && (needs_mitm_ca || cfg!(target_os = "android"))
        && matches!(config.proxy_mode, ProxyMode::Mixed | ProxyMode::Socks5 | ProxyMode::Dual)
    {
        print_vpn_fakedns_notice(needs_mitm_ca);
    }

    let (relay, cf_tunnel) = match config.relay_backend {
        RelayBackend::Google => (Some(RelayClient::new(config.clone())?), None),
        RelayBackend::Cloudflare => {
            if config.cf_transport == CfTransport::Websocket {
                (None, Some(CfTunnelClient::new(&config)?))
            } else {
                (Some(RelayClient::new_cloudflare(config.clone())?), None)
            }
        }
        RelayBackend::Vercel => (Some(RelayClient::new_vercel(config.clone())?), None),
        RelayBackend::Netlify => (Some(RelayClient::new_netlify(config.clone())?), None),
        RelayBackend::Supabase => (Some(RelayClient::new_supabase(config.clone())?), None),
        RelayBackend::Render => {
            if config.render_transport == CfTransport::Websocket {
                (None, Some(CfTunnelClient::new_render(&config)?))
            } else {
                (Some(RelayClient::new_render(config.clone())?), None)
            }
        }
        RelayBackend::Custom => {
            let c = config.active_custom()?;
            if c.protocol == CfTransport::Websocket {
                (None, Some(CfTunnelClient::new_custom(&config)?))
            } else {
                (Some(RelayClient::new_custom(config.clone())?), None)
            }
        }
    };

    let main_addr = config.main_listen_addr();
    let main_listener = TcpListener::bind(&main_addr).await?;

    println!();
    println!(
        "frontmux-relay started (backend: {}, mode: {}):",
        config.relay_backend.as_str(),
        config.proxy_mode.as_str()
    );
    match config.proxy_mode {
        ProxyMode::Mixed => {
            println!("  HTTP / SOCKS5 : {main_addr} (auto-detected on one port)");
        }
        ProxyMode::Http => {
            println!("  HTTP / HTTPS  : http://{main_addr}");
        }
        ProxyMode::Socks5 => {
            let socks_addr = config.socks_listen_addr();
            if config.socks_port != config.port {
                let socks_listener = TcpListener::bind(&socks_addr).await?;
                println!("  SOCKS5        : socks5://{socks_addr}");
                let ca_socks = ca.clone();
                let cfg_socks = config.clone();
                let relay_socks = relay.clone();
                let cf_socks = cf_tunnel.clone();
                tokio::spawn(async move {
                    loop {
                        match socks_listener.accept().await {
                            Ok((stream, _)) => {
                                let ca = ca_socks.clone();
                                let cfg = cfg_socks.clone();
                                let relay = relay_socks.clone();
                                let cf = cf_socks.clone();
                                tokio::spawn(async move {
                                    if let Err(e) = handle_socks5(stream, ca, cfg, relay, cf).await {
                                        if !is_benign_disconnect(&*e) {
                                            eprintln!("[socks5] {e}");
                                        }
                                    }
                                });
                            }
                            Err(e) => eprintln!("[socks5 accept] {e}"),
                        }
                    }
                });
            } else {
                println!("  SOCKS5        : socks5://{main_addr}");
            }
        }
        ProxyMode::Dual => {
            let socks_addr = config.socks_listen_addr();
            let socks_listener = TcpListener::bind(&socks_addr).await?;
            println!("  HTTP / HTTPS  : http://{main_addr}");
            println!("  SOCKS5        : socks5://{socks_addr}");

            let ca_socks = ca.clone();
            let cfg_socks = config.clone();
            let relay_socks = relay.clone();
            let cf_socks = cf_tunnel.clone();
            tokio::spawn(async move {
                loop {
                    match socks_listener.accept().await {
                        Ok((stream, _)) => {
                            let ca = ca_socks.clone();
                            let cfg = cfg_socks.clone();
                            let relay = relay_socks.clone();
                            let cf = cf_socks.clone();
                            tokio::spawn(async move {
                                if let Err(e) = handle_socks5(stream, ca, cfg, relay, cf).await {
                                    if !is_benign_disconnect(&*e) {
                                        eprintln!("[socks5] {e}");
                                    }
                                }
                            });
                        }
                        Err(e) => eprintln!("[socks5 accept] {e}"),
                    }
                }
            });
        }
    }

    match config.relay_backend {
        RelayBackend::Google => {
            if let Some(ref r) = relay {
                println!(
                    "  Script Pool   : {} active script(s) loaded (max 100)",
                    r.script_count()
                );
                println!(
                    "  Direct Google : {} domain pattern(s) bypass Apps Script (0 quota)",
                    config.direct_domains.len()
                );
                if r.is_fronting_enabled() {
                    println!(
                        "  Fronting      : ACTIVE ({} clean IP(s), {} SNI(s))",
                        config.clean_ips.len(),
                        config.sni_pool.len()
                    );
                } else {
                    println!("  Fronting      : DNS SNI mode ({} SNI(s))", config.sni_pool.len());
                }
            }
        }
        RelayBackend::Vercel => {
            println!("  Vercel URL    : {}", config.vercel_url);
            println!("  Vercel Mode   : HTTP/Batch JSON relay (MITM CA)");
            if !config.vercel_clean_ips.is_empty() {
                println!("  Vercel IPs    : {} configured", config.vercel_clean_ips.len());
            }
            if config.vercel_fragment.enabled {
                println!(
                    "  TLS Fragment  : ACTIVE ({}-{} bytes, {}-{} ms)",
                    config.vercel_fragment.min_len,
                    config.vercel_fragment.max_len,
                    config.vercel_fragment.min_delay_ms,
                    config.vercel_fragment.max_delay_ms
                );
            }
        }
        RelayBackend::Netlify => {
            println!("  Netlify URL   : {}", config.netlify_url);
            println!("  Netlify Mode  : Edge HTTP/Batch JSON relay (MITM CA)");
            if !config.netlify_clean_ips.is_empty() {
                println!("  Netlify IPs   : {} configured", config.netlify_clean_ips.len());
            }
            if config.netlify_fragment.enabled {
                println!(
                    "  TLS Fragment  : ACTIVE ({}-{} bytes, {}-{} ms)",
                    config.netlify_fragment.min_len,
                    config.netlify_fragment.max_len,
                    config.netlify_fragment.min_delay_ms,
                    config.netlify_fragment.max_delay_ms
                );
            }
        }
        RelayBackend::Render => {
            println!("  Render URL    : {}", config.render_url);
            println!(
                "  Render Mode   : {} ({})",
                config.render_transport.as_str(),
                if config.render_transport == CfTransport::Websocket {
                    "Zero-CA raw TCP passthrough"
                } else {
                    "HTTP/Batch JSON relay"
                }
            );
            if !config.render_clean_ips.is_empty() {
                println!("  Render IPs    : {} configured", config.render_clean_ips.len());
            }
            if config.render_fragment.enabled {
                println!(
                    "  TLS Fragment  : ACTIVE ({}-{} bytes, {}-{} ms)",
                    config.render_fragment.min_len,
                    config.render_fragment.max_len,
                    config.render_fragment.min_delay_ms,
                    config.render_fragment.max_delay_ms
                );
            }
        }
        RelayBackend::Custom => {
            if let Ok(c) = config.active_custom() {
                println!("  Custom Relay  : {} ({})", c.name, c.protocol.as_str());
                println!("  Custom URL    : {}", c.url);
                if !c.clean_ips.is_empty() {
                    println!("  Custom IPs    : {} configured", c.clean_ips.len());
                }
                if c.fragment.enabled {
                    println!(
                        "  TLS Fragment  : ACTIVE ({}-{} bytes, {}-{} ms)",
                        c.fragment.min_len,
                        c.fragment.max_len,
                        c.fragment.min_delay_ms,
                        c.fragment.max_delay_ms
                    );
                }
            }
        }
        RelayBackend::Supabase => {
            println!("  Supabase URL  : {}", config.supabase_url);
            println!("  Supabase Mode : Edge HTTP/Batch JSON relay (MITM CA)");
            if !config.supabase_clean_ips.is_empty() {
                println!("  Supabase IPs  : {} configured", config.supabase_clean_ips.len());
            }
            if config.supabase_fragment.enabled {
                println!(
                    "  TLS Fragment  : ACTIVE ({}-{} bytes, {}-{} ms)",
                    config.supabase_fragment.min_len,
                    config.supabase_fragment.max_len,
                    config.supabase_fragment.min_delay_ms,
                    config.supabase_fragment.max_delay_ms
                );
            }
        }
        RelayBackend::Cloudflare => {
            println!("  CF Endpoint   : {}", config.cf_worker_url);
            println!(
                "  CF Transport  : {} ({})",
                config.cf_transport.as_str(),
                if config.cf_transport == CfTransport::Websocket {
                    "Zero-CA raw TCP passthrough"
                } else {
                    "HTTP/Batch JSON relay"
                }
            );
            if !config.cf_clean_ips.is_empty() {
                println!("  CF Clean IPs  : {} configured", config.cf_clean_ips.len());
            }
            if config.cf_fragment.enabled {
                println!(
                    "  TLS Fragment  : ACTIVE ({}-{} bytes, {}-{} ms)",
                    config.cf_fragment.min_len,
                    config.cf_fragment.max_len,
                    config.cf_fragment.min_delay_ms,
                    config.cf_fragment.max_delay_ms
                );
            }
        }
    }
    println!("  Log Level     : {}", config.log_level);
    println!("  Status API    : http://{main_addr}/__frontmux_status");
    println!("Press Ctrl+C to stop.");
    println!();
    let _ = io::stdout().flush();

    loop {
        let (stream, _) = main_listener.accept().await?;
        let ca = ca.clone();
        let cfg = config.clone();
        let relay = relay.clone();
        let cf = cf_tunnel.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_main_conn(stream, cfg, ca, relay, cf).await {
                if !is_benign_disconnect(&*e) {
                    let err_s = format!("{e}");
                    eprintln!("[conn] {err_s}");
                }
            }
        });
    }
}

fn is_benign_disconnect(err: &(dyn std::error::Error + Send + Sync + 'static)) -> bool {
    if let Some(io_err) = err.downcast_ref::<io::Error>() {
        if matches!(
            io_err.kind(),
            ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
        ) {
            return true;
        }
    }
    let msg = err.to_string();
    msg.contains("close_notify") || msg.contains("tls handshake eof")
}

/// Forwards raw TCP directly to `host:port` without MITM, optionally fragmenting TLS ClientHello.
pub async fn tunnel_passthrough(
    mut client: TcpStream,
    host: &str,
    port: u16,
    frag: config::TlsFragmentConfig,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let target = format!("{host}:{port}");
    let mut upstream = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        TcpStream::connect(&target),
    )
    .await
    .map_err(|_| format!("Passthrough timeout connecting to {target}"))?
    .map_err(|e| format!("Passthrough TCP error on {target}: {e}"))?;
    let _ = upstream.set_nodelay(true);

    if frag.enabled {
        let mut first = [0u8; 4096];
        let n = client.read(&mut first).await?;
        if n == 0 {
            return Ok(());
        }
        if first[0] == 0x16 {
            fragment::write_fragmented(&mut upstream, &first[..n], frag).await?;
        } else {
            upstream.write_all(&first[..n]).await?;
            upstream.flush().await?;
        }
    }

    let _ = copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

fn print_vpn_fakedns_notice(needs_mitm_ca: bool) {
    println!();
    println!("  ----------------------------------------------");
    println!("  VPN / SOCKS5 Client Tips (Android & Desktop)");
    println!("  ----------------------------------------------");
    if needs_mitm_ca {
        println!("  HTTP-only relays need hostnames, not raw IPs.");
    }
    println!("  1. FakeDNS (Virtual DNS / Fake IP / Remote DNS):");
    println!("     Turn ON in NekoBox, v2rayNG, or Hiddify so");
    println!("     domain names reach frontmux-relay cleanly.");
    println!("  2. UDP Forwarding (UDP Relay / Forward UDP):");
    println!("     Enable if available. If OFF, QUIC & raw UDP");
    println!("     DNS drop while FakeDNS keeps TCP/DNS working.");
    println!("  3. Bypass Termux: add Termux to VPN Bypass list");
    println!("     so traffic does not loop back into itself.");
    println!("  ----------------------------------------------");
    print!("  Press Enter to continue...");
    let _ = io::stdout().flush();
    let mut line = String::new();
    let _ = io::stdin().read_line(&mut line);
}

fn ensure_ca_consent(ca: &CertAuthority, listen_addr: &str) {
    #[cfg(target_os = "android")]
    {
        let _ = listen_addr;
        println!(
            "[INFO] Android target: local CA stored at {}",
            ca.crt_path().display()
        );
        return;
    }

    #[cfg(not(target_os = "android"))]
    {
        let already_installed = ca.is_trusted_by_os() || ca.is_exported_to_downloads();
        if already_installed {
            println!("[OK] Local HTTPS certificate ({CA_COMMON_NAME}) is already installed.");
            print!("Do you want to reinstall this local certificate? [y/N]: ");
            let _ = io::stdout().flush();

            let mut answer = String::new();
            let _ = io::stdin().read_line(&mut answer);
            let trimmed = answer.trim().to_lowercase();
            if trimmed == "y" || trimmed == "yes" {
                match ca.install_to_os_store() {
                    Ok(true) => println!("[OK] Local CA reinstalled cleanly."),
                    _ => print_declined_notice(listen_addr),
                }
            }
            return;
        }

        println!("==============================================");
        println!(" HTTPS Certificate Setup (Local MITM Root CA)");
        println!("==============================================");
        println!("Why this is needed:");
        println!("  HTTP-only relays cannot tunnel raw encrypted TCP sockets.");
        println!("  To inspect HTTPS requests, this app creates a private Root CA");
        println!("  on YOUR PC ({}) to re-sign pages locally.", ca.crt_path().display());
        println!();
        println!("Privacy & Safety:");
        println!("  - Generated randomly on your device (never shared).");
        println!("  - Added only to your current user store (no Admin needed).");
        println!("  - You can remove \"{CA_COMMON_NAME}\" anytime via certmgr.msc.");
        println!();
        print!("Do you want to trust this local certificate now? [Y/n]: ");
        let _ = io::stdout().flush();

        let mut answer = String::new();
        let _ = io::stdin().read_line(&mut answer);
        let trimmed = answer.trim().to_lowercase();

        if trimmed.is_empty() || trimmed == "y" || trimmed == "yes" {
            match ca.install_to_os_store() {
                Ok(true) => {
                    println!("[OK] Local CA trusted. Both HTTP and HTTPS sites will work.");
                }
                _ => print_declined_notice(listen_addr),
            }
        } else {
            print_declined_notice(listen_addr);
        }
    }
}

fn print_declined_notice(listen_addr: &str) {
    println!();
    println!("[INFO] Certificate installation was skipped or declined.");
    println!("What will work right now:");
    println!("  - Plain HTTP websites (http://...) will work normally.");
    println!("  - Standard HTTPS websites (https://...) in normal browsers");
    println!("    will show a security warning and will NOT load.");
    println!();
    println!("Portable workaround (no certificate install needed):");
    println!("  msedge --proxy-server=\"http://{listen_addr}\" --ignore-certificate-errors --user-data-dir=\"%TEMP%\\frontmux-edge\"");
}

async fn handle_main_conn(
    stream: TcpStream,
    config: Arc<Config>,
    ca: Arc<CertAuthority>,
    relay: Option<RelayClient>,
    cf_tunnel: Option<Arc<CfTunnelClient>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    match config.proxy_mode {
        ProxyMode::Socks5 => {
            if config.port == config.socks_port {
                handle_socks5(stream, ca, config, relay, cf_tunnel).await
            } else {
                // Main port stays available for /__frontmux_status while SOCKS5 listens on socks_port
                handle_http_client(stream, ca, config, relay, cf_tunnel).await
            }
        }
        ProxyMode::Http | ProxyMode::Dual => {
            handle_http_client(stream, ca, config, relay, cf_tunnel).await
        }
        ProxyMode::Mixed => {
            let mut first = [0u8; 1];
            if stream.peek(&mut first).await? == 0 {
                return Ok(());
            }
            if first[0] == 0x05 {
                handle_socks5(stream, ca, config, relay, cf_tunnel).await
            } else {
                handle_http_client(stream, ca, config, relay, cf_tunnel).await
            }
        }
    }
}

async fn handle_http_client(
    mut stream: TcpStream,
    ca: Arc<CertAuthority>,
    config: Arc<Config>,
    relay: Option<RelayClient>,
    cf_tunnel: Option<Arc<CfTunnelClient>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut buf = vec![0u8; 16384];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    let status = req.parse(&buf[..n])?;
    let header_len = match status {
        httparse::Status::Complete(len) => len,
        httparse::Status::Partial => return Err("Incomplete HTTP request header".into()),
    };

    let method = req.method.unwrap_or("GET").to_uppercase();
    let path = req.path.unwrap_or("/");

    if method == "GET" && (path == "/__frontmux_status" || path == "/__gfront_status") {
        let json = if let Some(ref r) = relay {
            let report = r.status_report().await;
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "[]".to_string())
        } else {
            "[]".to_string()
        };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            json.len(),
            json
        );
        stream.write_all(resp.as_bytes()).await?;
        stream.flush().await?;
        return Ok(());
    }

    if method == "CONNECT" {
        let (host, port) = parse_host_port(path, 443);
        crate::log_info!("[http] CONNECT {host}:{port}");
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;

        // Cloudflare, Render, or Custom WebSocket mode tunnels raw TLS bytes directly without MITM or CA
        let is_custom_ws = config.relay_backend == RelayBackend::Custom
            && config
                .active_custom()
                .map(|c| c.protocol == CfTransport::Websocket)
                .unwrap_or(false);
        if (config.relay_backend == RelayBackend::Cloudflare
            && config.cf_transport == CfTransport::Websocket)
            || (config.relay_backend == RelayBackend::Render
                && config.render_transport == CfTransport::Websocket)
            || is_custom_ws
        {
            if let Some(cf) = cf_tunnel {
                return cf.tunnel_raw_tcp(stream, &host, port).await;
            }
            return Err("Cloudflare WebSocket client is not initialized".into());
        }

        if config.is_passthrough_host(&host) {
            crate::log_debug!("[passthrough] {host}:{port} -> direct TCP");
            return tunnel_passthrough(stream, &host, port, config.passthrough_fragment).await;
        }

        let relay = relay.ok_or("HTTP relay client is not initialized")?;
        let server_cfg = ca.server_config_for_host(&host).await?;
        let acceptor = TlsAcceptor::from(server_cfg);
        let mut tls_stream = acceptor.accept(stream).await?;

        if config.relay_backend == RelayBackend::Google && config.is_direct_domain(&host) {
            eprintln!("[direct] {host} -> Google Edge TLS (0 quota)");
            let mut upstream = relay.open_direct_tls().await?;
            let _ = copy_bidirectional(&mut tls_stream, &mut upstream).await;
            return Ok(());
        }

        serve_http_loop(&mut tls_stream, &host, true, &relay, config.follow_redirects).await?;
        return Ok(());
    }

    // Plain HTTP request
    let Some(relay) = relay else {
        write_error_response(
            &mut stream,
            502,
            "Plain HTTP is not supported in Cloudflare WebSocket passthrough mode; use HTTPS or cf_transport=http",
        )
        .await?;
        return Ok(());
    };

    let full_url = if path.starts_with("http://") || path.starts_with("https://") {
        path.to_string()
    } else {
        let host = extract_host(req.headers).unwrap_or_default();
        format!("http://{host}{path}")
    };

    let (hdr_map, content_type, content_len) = collect_headers(req.headers);
    let body = read_remaining_body(&mut stream, &buf[header_len..n], content_len).await?;
    forward_to_relay(
        &mut stream,
        &method,
        &full_url,
        hdr_map,
        content_type,
        body,
        &relay,
        config.follow_redirects,
    )
    .await
}

fn parse_host_port(authority: &str, default_port: u16) -> (String, u16) {
    if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.to_string(), port);
        }
    }
    (authority.to_string(), default_port)
}

pub async fn serve_http_loop<S>(
    stream: &mut S,
    default_host: &str,
    is_https: bool,
    relay: &RelayClient,
    follow_redirects: bool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = Vec::with_capacity(16384);
    let mut tmp = [0u8; 8192];

    loop {
        let header_end = loop {
            if let Some(pos) = find_header_end(&buf) {
                break pos;
            }
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Ok(());
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.len() > 131_072 {
                return Err("HTTP header too large".into());
            }
        };

        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut req = httparse::Request::new(&mut headers);
        match req.parse(&buf[..header_end])? {
            httparse::Status::Complete(_) => {}
            httparse::Status::Partial => return Err("Partial header after CRLFCRLF".into()),
        }

        let method = req.method.unwrap_or("GET").to_uppercase();
        let path = req.path.unwrap_or("/");
        let host = extract_host(req.headers).unwrap_or_else(|| default_host.to_string());
        let scheme = if is_https { "https" } else { "http" };
        let full_url = if path.starts_with("http://") || path.starts_with("https://") {
            path.to_string()
        } else {
            format!("{scheme}://{host}{path}")
        };

        let (hdr_map, content_type, content_len) = collect_headers(req.headers);
        buf.drain(..header_end);

        let body = if content_len > 0 {
            while buf.len() < content_len {
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let take = content_len.min(buf.len());
            buf.drain(..take).collect()
        } else {
            Vec::new()
        };

        forward_to_relay(
            stream,
            &method,
            &full_url,
            hdr_map,
            content_type,
            body,
            relay,
            follow_redirects,
        )
        .await?;
    }
}

#[allow(clippy::too_many_arguments)]
async fn forward_to_relay<S: AsyncWrite + Unpin>(
    stream: &mut S,
    method: &str,
    url: &str,
    headers: HashMap<String, String>,
    content_type: Option<String>,
    body: Vec<u8>,
    relay: &RelayClient,
    follow_redirects: bool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let encoded_body = if body.is_empty() {
        None
    } else {
        Some(B64.encode(&body))
    };

    let item = RelayItem {
        m: method.to_string(),
        u: url.to_string(),
        h: headers,
        b: encoded_body,
        ct: content_type,
        r: follow_redirects,
    };

    match relay.send(item).await {
        Ok(resp) => {
            if let Some(err) = resp.e {
                write_error_response(stream, 502, &err).await?;
                return Ok(());
            }
            let status = resp.s.unwrap_or(200);
            let raw_body = decode_body(&resp.b);

            let mut head = format!("HTTP/1.1 {status} OK\r\n");
            for (k, v) in resp.h {
                let lower = k.to_lowercase();
                if matches!(
                    lower.as_str(),
                    "transfer-encoding" | "content-length" | "connection" | "content-encoding"
                ) {
                    continue;
                }
                if let Some(s) = v.as_str() {
                    head.push_str(&format!("{k}: {s}\r\n"));
                } else if let Some(arr) = v.as_array() {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            head.push_str(&format!("{k}: {s}\r\n"));
                        }
                    }
                }
            }
            head.push_str(&format!("Content-Length: {}\r\n", raw_body.len()));
            head.push_str("Connection: keep-alive\r\n\r\n");

            stream.write_all(head.as_bytes()).await?;
            stream.write_all(&raw_body).await?;
            stream.flush().await?;
        }
        Err(err) => {
            write_error_response(stream, 502, &err).await?;
        }
    }

    Ok(())
}

async fn write_error_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    msg: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let body = msg.as_bytes();
    let resp = format!(
        "HTTP/1.1 {status} Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
}

fn extract_host(headers: &[httparse::Header<'_>]) -> Option<String> {
    headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("host"))
        .and_then(|h| std::str::from_utf8(h.value).ok())
        .map(|s| s.trim().to_string())
}

fn collect_headers(
    headers: &[httparse::Header<'_>],
) -> (HashMap<String, String>, Option<String>, usize) {
    let mut map = HashMap::new();
    let mut content_type = None;
    let mut content_len = 0usize;

    for h in headers {
        let name = h.name.to_string();
        let lower = name.to_lowercase();
        let val = String::from_utf8_lossy(h.value).trim().to_string();

        if lower == "content-length" {
            content_len = val.parse().unwrap_or(0);
            continue;
        }
        if lower == "content-type" {
            content_type = Some(val.clone());
        }
        if matches!(
            lower.as_str(),
            "host" | "connection" | "proxy-connection" | "transfer-encoding" | "accept-encoding"
        ) {
            continue;
        }
        map.insert(name, val);
    }

    (map, content_type, content_len)
}

async fn read_remaining_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    initial: &[u8],
    content_len: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    if content_len == 0 {
        return Ok(Vec::new());
    }
    let mut body = initial.to_vec();
    let mut tmp = [0u8; 8192];
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);
    Ok(body)
}

async fn ensure_smart_clean_ips(config: &mut Config, config_path: &str) {
    config.normalize_mux_flags();
    let backend = config.relay_backend;
    if !config.clean_ip_enabled_for(backend) {
        return;
    }

    if config.scanner_provider_for(backend) == ScannerProvider::Auto {
        let urls = config.engine_urls_for(backend);
        let key = config.engine_key_for(backend);
        let mut detected = Vec::with_capacity(urls.len());
        for u in &urls {
            let label = match detect_url_provider(u).await {
                Some(t) => t.as_str().to_string(),
                None => "none".to_string(),
            };
            detected.push(label);
        }
        config.url_provider_cache.insert(key, detected);
    }

    let groups = config.detected_provider_url_indices(backend);
    let mut changed = false;
    for (target, _indices) in groups {
        if config.scanned_pool(target).is_empty() || !config.clean_ip_cache {
            println!("[Auto-Scan] Searching for Clean {} IPs...", target.display_name());
            let sni_vec = config.best_sni_for_target(target);
            let results = run_smart_scanner(
                target,
                ScanMode::Blink,
                if target == ScanTarget::Google { &config.scan_cidrs } else { &[] },
                &sni_vec,
                config::TlsFragmentConfig::default(),
                None,
                None,
            )
            .await;
            if !results.is_empty() {
                let save_limit = config.clean_ip_count.max(1);
                let top: Vec<String> = results.iter().take(save_limit).map(|r| r.ip.clone()).collect();
                config.set_scanned_pool(target, top.clone());
                changed = true;
                println!("[OK] Auto-selected {} Clean {} IPs.", top.len(), target.display_name());
            }
        }
    }
    if changed && config.clean_ip_cache {
        let _ = config.save(config_path);
    }
}
