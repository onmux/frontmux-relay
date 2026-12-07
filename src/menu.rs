fn on_off(b: bool) -> &'static str {
    if b { "ON" } else { "OFF" }
}

fn mask_secret(s: &str) -> String {
    let t = s.trim();
    if t.is_empty() {
        "(empty)".to_string()
    } else if t == "CHANGE_ME_AUTH_KEY" {
        "CHANGE_ME_AUTH_KEY (not set)".to_string()
    } else if t.len() <= 6 {
        "***".to_string()
    } else {
        format!("{}...{}", &t[..3], &t[t.len() - 2..])
    }
}

use crate::ca::{CertAuthority, CA_COMMON_NAME};
use crate::config::{normalize_backend_url, CfTransport, Config, CustomRelayConfig, ProxyMode, RelayBackend, ScannerProvider, TlsFragmentConfig};
use crate::logger::LogLevel;
use crate::scanner::{detect_url_provider, run_smart_scanner, ScanMode, ScanTarget};
use serde_json::Value;
use std::io::{self, Write};
use std::path::Path;

const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
const REPO_URL: &str = "https://github.com/onmux/frontmux-relay";
const RELAYS_URL: &str = "https://github.com/onmux/frontmux-relay/tree/main/relays";

enum Nav {
    Val(String),
    Back,
    MainMenu,
}

/// Interactive console menu shown when `frontmux-relay` is launched without `--no-prompt`.
/// Returns `Ok(true)` to start the proxy, or `Ok(false)` to close cleanly.
pub async fn run_interactive_menu(config_path: &str) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    let mut config = if Path::new(config_path).exists() {
        Config::load(config_path)?
    } else {
        let def = Config::default();
        def.save(config_path)?;
        println!("[INFO] Created default configuration at {config_path}");
        def
    };

    loop {
        print_main_header(&config, config_path);
        println!("  [1] Start Proxy Now");
        println!("  [2] Select Active Engine (Built-in or Custom)");
        println!("  [3] Manage Custom Relays (Add / Edit / Delete)");
        println!("  [4] Configure Active Engine Settings");
        println!("  [5] Network, Ports & Log Settings");
        println!("  [6] Tools (IP Scanner & HTTPS CA)");
        println!("  [7] Help & Setup Guide (All Relays + VPS + CA)");
        println!("  [8] About frontmux-relay");
        println!("  [9] Reset Settings (Network Defaults / Factory Reset)");
        println!("  [0] Close");
        println!();

        let choice = prompt_line("Select an option [0-9]: ")?;
        match choice.as_str() {
            "1" | "start" => {
                if let Err(e) = config.validate() {
                    println!();
                    println!("[WARN] Configuration is incomplete: {e}");
                    println!("       Please configure an engine first using [4] or [3].");
                    pause();
                    continue;
                }
                if needs_initial_setup(&config) {
                    println!();
                    println!("[WARN] Your active engine still uses placeholder URL or Auth Key.");
                    let cont = prompt_line("Start anyway? [y/N]: ")?;
                    if !matches!(cont.to_lowercase().as_str(), "y" | "yes") {
                        continue;
                    }
                }
                if config.clean_ip_enabled_for(config.relay_backend) {
                    let use_cache = prompt_line("Use cached Scanner Clean IPs? [Y/n] (Recommended: Y): ")?;
                    let want_cache = use_cache.trim().is_empty()
                        || matches!(use_cache.trim().to_lowercase().as_str(), "y" | "yes" | "1" | "true");
                    if want_cache {
                        if config.scanner_provider_for(config.relay_backend) == ScannerProvider::Auto
                            && !config.url_provider_cache.contains_key(&config.engine_key_for(config.relay_backend))
                        {
                            { let rb = config.relay_backend; refresh_engine_url_providers(&mut config, rb, false).await; }
                        }
                        let groups = config.detected_provider_url_indices(config.relay_backend);
                        let mut changed = false;
                        for (target, _indices) in groups {
                            if config.scanned_pool(target).is_empty() {
                                println!("[Auto-Scan] No cached {} IPs yet. Running Blink scan...", target.display_name());
                                let sni_vec = config.best_sni_for_target(target);
                                let res = run_smart_scanner(
                                    target,
                                    ScanMode::Blink,
                                    if target == ScanTarget::Google { &config.scan_cidrs } else { &[] },
                                    &sni_vec,
                                    TlsFragmentConfig::default(),
                                    None,
                                    None,
                                )
                                .await;
                                if !res.is_empty() {
                                    let top: Vec<String> = res.iter().take(5).map(|r| r.ip.clone()).collect();
                                    config.set_scanned_pool(target, top);
                                    changed = true;
                                }
                            }
                        }
                        if changed {
                            let _ = config.save(config_path);
                        }
                    } else {
                        let mode = match prompt_scan_mode()? {
                            Ok(m) => m,
                            Err(_) => continue,
                        };
                        if config.scanner_provider_for(config.relay_backend) == ScannerProvider::Auto {
                            { let rb = config.relay_backend; refresh_engine_url_providers(&mut config, rb, false).await; }
                        }
                        let groups = config.detected_provider_url_indices(config.relay_backend);
                        if groups.is_empty() {
                            println!("[WARN] No supported CDN/Edge provider detected for active URLs. Skipping scan.");
                        } else {
                            for (target, indices) in groups {
                                println!(
                                    "[Scan] Scanning {} for {} URL(s) ({}) in {} mode...",
                                    target.display_name(),
                                    indices.len(),
                                    format_url_indices(&indices),
                                    mode.as_str()
                                );
                                let sni_vec = config.best_sni_for_target(target);
                                let res = run_smart_scanner(
                                    target,
                                    mode,
                                    if target == ScanTarget::Google { &config.scan_cidrs } else { &[] },
                                    &sni_vec,
                                    TlsFragmentConfig::default(),
                                    None,
                                    None,
                                )
                                .await;
                                if !res.is_empty() {
                                    let top: Vec<String> = if mode == ScanMode::Abyssal {
                                        res.iter().map(|r| r.ip.clone()).collect()
                                    } else {
                                        res.iter().take(5).map(|r| r.ip.clone()).collect()
                                    };
                                    config.set_scanned_pool(target, top.clone());
                                    println!("[OK] Saved {} {} Scanned Clean IPs.", top.len(), target.display_name());
                                }
                            }
                            let _ = config.save(config_path);
                        }
                    }
                }
                return Ok(true);
            }
            "2" => {
                let _ = menu_select_engine(&mut config, config_path)?;
            }
            "3" => {
                let _ = menu_manage_custom_relays(&mut config, config_path).await?;
            }
            "4" => {
                let _ = menu_configure_active_engine(&mut config, config_path).await?;
            }
            "5" => {
                let _ = menu_network_settings(&mut config, config_path)?;
            }
            "6" => {
                let _ = menu_tools(&mut config, config_path).await?;
            }
            "7" | "help" => {
                menu_help();
            }
            "8" | "about" => {
                menu_about();
            }
            "9" | "reset" => {
                let _ = menu_reset_settings(&mut config, config_path)?;
            }
            "0" | "close" | "exit" | "quit" | "q" => {
                return Ok(false);
            }
            _ => {
                println!("[WARN] Invalid selection '{choice}'. Enter a number from 0 to 9.");
            }
        }
    }
}

fn needs_initial_setup(config: &Config) -> bool {
    let key = config.effective_auth_key();
    if key.is_empty() || key == "CHANGE_ME_AUTH_KEY" {
        return true;
    }
    match config.relay_backend {
        RelayBackend::Cloudflare => {
            let urls = config.all_cf_urls();
            urls.is_empty() || urls.iter().any(|u| u.contains("your-worker.pages.dev"))
        }
        RelayBackend::Google => config.parsed_script_ids().is_empty(),
        RelayBackend::Vercel => {
            let urls = config.all_vercel_urls();
            urls.is_empty() || urls.iter().any(|u| u.contains("your-app.vercel.app"))
        }
        RelayBackend::Netlify => {
            let urls = config.all_netlify_urls();
            urls.is_empty() || urls.iter().any(|u| u.contains("your-site.netlify.app"))
        }
        RelayBackend::Render => {
            let urls = config.all_render_urls();
            urls.is_empty() || urls.iter().any(|u| u.contains("your-service.onrender.com"))
        }
        RelayBackend::Supabase => {
            let urls = config.all_supabase_urls();
            urls.is_empty() || urls.iter().any(|u| u.contains("your-ref.supabase.co"))
        }
        RelayBackend::Custom => config
            .active_custom()
            .map(|c| c.all_urls().is_empty())
            .unwrap_or(true),
    }
}

fn print_main_header(config: &Config, config_path: &str) {
    let engine_label = match config.relay_backend {
        RelayBackend::Custom => {
            let name = config
                .active_custom()
                .map(|c| c.name.as_str())
                .unwrap_or("(none)");
            format!("custom -> {name}")
        }
        other => other.as_str().to_string(),
    };

    let listen_str = match config.proxy_mode {
        ProxyMode::Mixed => format!("Mixed (HTTP+SOCKS5) {}:{}", config.bind_host, config.port),
        ProxyMode::Http => format!("HTTP {}:{}", config.bind_host, config.port),
        ProxyMode::Socks5 => format!("SOCKS5 {}:{}", config.bind_host, config.socks_port),
        ProxyMode::Dual => format!(
            "HTTP {}:{} | SOCKS5 {}:{}",
            config.bind_host, config.port, config.bind_host, config.socks_port
        ),
    };

    println!();
    println!("============================================================");
    println!(" frontmux-relay v{APP_VERSION} - Multi-Backend Proxy Console");
    println!("============================================================");
    println!("  Config File   : {config_path}");
    println!("  Active Engine : {engine_label}");
    println!("  Listen Mode   : {listen_str}");
    println!("  Log Level     : {}", config.log_level);
    println!("  Custom Relays : {} saved", config.custom_relays.len());
    if needs_initial_setup(config) {
        println!("  [!] Setup Notice: Configure your engine [4] or add a Custom Relay [3] first!");
    } else {
        println!("  [OK] Engine configured. Press [1] to Start or [7] for Help.");
    }
    println!("------------------------------------------------------------");
}

fn select_or_create_preset_custom(
    config: &mut Config,
    preset_name: &str,
    protocol: CfTransport,
    _example_url: &str,
) {
    if let Some(existing) = config
        .custom_relays
        .iter()
        .find(|c| c.name.eq_ignore_ascii_case(preset_name))
    {
        config.relay_backend = RelayBackend::Custom;
        config.active_custom_relay = existing.name.clone();
        return;
    }
    config.custom_relays.push(CustomRelayConfig {
        name: preset_name.to_string(),
        protocol,
        ws_mux: false,
        url: String::new(),
        urls: vec![],
        sni: String::new(),
        auth_key: "CHANGE_ME_AUTH_KEY".to_string(),
        clean_ip_enabled: false,
        scanner_provider: ScannerProvider::Auto,
        clean_ips: vec![],
        scanned_clean_ips: vec![],
        fragment: TlsFragmentConfig::default(),
    });
    config.relay_backend = RelayBackend::Custom;
    config.active_custom_relay = preset_name.to_string();
}

fn menu_select_engine(
    config: &mut Config,
    config_path: &str,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    let presets = ["google-cloud-run", "fly-io", "deno-deploy", "aws-lambda"];
    loop {
        let extra_customs: Vec<CustomRelayConfig> = config
            .custom_relays
            .iter()
            .filter(|c| !presets.iter().any(|p| c.name.eq_ignore_ascii_case(p)))
            .cloned()
            .collect();

        println!();
        println!("--- Select Active Engine (Ordered by Popularity) ---");
        println!("  [1]  cloudflare         (Workers/Pages - Zero-CA WebSocket / HTTP + Mux)");
        println!("  [2]  google_apps_script (Apps Script Pool + Direct Google Fronting)");
        println!("  [3]  render             (Render Web Service - Zero-CA WebSocket / HTTP + Mux)");
        println!("  [4]  vercel             (Vercel Edge HTTP/Batch Relay)");
        println!("  [5]  netlify            (Netlify Edge HTTP/Batch Relay)");
        println!("  [6]  supabase           (Supabase Edge HTTP/Batch Relay)");
        println!("  [7]  google-cloud-run   (Google Cloud Run - Zero-CA WebSocket / HTTP + Mux)");
        println!("  [8]  fly-io             (Fly.io Container - Zero-CA WebSocket / HTTP + Mux)");
        println!("  [9]  deno-deploy        (Deno Deploy Edge - Zero-CA WebSocket / HTTP)");
        println!("  [10] aws-lambda         (AWS Lambda Function URL - HTTP/Batch)");

        for (idx, cr) in extra_customs.iter().enumerate() {
            println!(
                "  [{}] custom: {} ({}, {})",
                idx + 11,
                cr.name,
                cr.protocol.as_str(),
                cr.url
            );
        }
        println!("  [0]  Back to Main Menu");

        let ans = prompt_line("Choose engine number: ")?;
        if is_main_menu(&ans) {
            return Ok(true);
        }
        if is_back(&ans) {
            return Ok(false);
        }

        let mut changed = true;
        match ans.as_str() {
            "1" => config.relay_backend = RelayBackend::Cloudflare,
            "2" => config.relay_backend = RelayBackend::Google,
            "3" => config.relay_backend = RelayBackend::Render,
            "4" => config.relay_backend = RelayBackend::Vercel,
            "5" => config.relay_backend = RelayBackend::Netlify,
            "6" => config.relay_backend = RelayBackend::Supabase,
            "7" => select_or_create_preset_custom(config, "google-cloud-run", CfTransport::Websocket, "https://your-service.run.app"),
            "8" => select_or_create_preset_custom(config, "fly-io", CfTransport::Websocket, "https://your-app.fly.dev"),
            "9" => select_or_create_preset_custom(config, "deno-deploy", CfTransport::Websocket, "https://your-app.deno.dev"),
            "10" => select_or_create_preset_custom(config, "aws-lambda", CfTransport::Http, "https://your-id.lambda-url.us-east-1.on.aws"),
            _ => {
                if let Ok(num) = ans.parse::<usize>() {
                    if num >= 11 && num - 11 < extra_customs.len() {
                        config.relay_backend = RelayBackend::Custom;
                        config.active_custom_relay = extra_customs[num - 11].name.clone();
                    } else {
                        changed = false;
                    }
                } else {
                    changed = false;
                }
            }
        }

        if changed {
            config.save(config_path)?;
            println!("[OK] Active engine updated and saved. Use [4] to configure its URL/Auth Key.");
            return Ok(false);
        }
        println!("[WARN] Invalid option '{ans}'.");
    }
}

async fn menu_manage_custom_relays(
    config: &mut Config,
    config_path: &str,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    loop {
        println!();
        println!("--- Manage Custom Relays (type 'back' or '0' to return) ---");
        if config.custom_relays.is_empty() {
            println!("  (No custom relays saved yet)");
        } else {
            for (i, cr) in config.custom_relays.iter().enumerate() {
                let marker = if config.relay_backend == RelayBackend::Custom
                    && config.active_custom_relay.eq_ignore_ascii_case(&cr.name)
                {
                    " [ACTIVE]"
                } else {
                    ""
                };
                println!(
                    "  #{:<2} {} ({}) -> {}{}",
                    i + 1,
                    cr.name,
                    cr.protocol.as_str(),
                    cr.url,
                    marker
                );
            }
        }
        println!();
        println!("  [1] Add a New Custom Relay");
        println!("  [2] Edit an Existing Custom Relay");
        println!("  [3] Delete a Custom Relay");
        println!("  [4] Activate a Custom Relay");
        println!("  [0] Back to Main Menu");

        let ans = prompt_line("Select action: ")?;
        if is_main_menu(&ans) {
            return Ok(true);
        }
        if is_back(&ans) {
            return Ok(false);
        }

        match ans.as_str() {
            "1" => match prompt_new_or_edit_custom(None).await? {
                Ok(new_relay) => {
                    let name = new_relay.name.clone();
                    config.custom_relays.retain(|r| !r.name.eq_ignore_ascii_case(&name));
                    config.custom_relays.push(new_relay);
                    config.relay_backend = RelayBackend::Custom;
                    config.active_custom_relay = name;
                    config.save(config_path)?;
                    println!("[OK] Custom relay saved and set as active.");
                }
                Err(true) => return Ok(true),
                Err(false) => {}
            },
            "2" => {
                if config.custom_relays.is_empty() {
                    println!("[INFO] No custom relays to edit.");
                    continue;
                }
                let idx_str = prompt_line("Type the relay number from the list above (for example, 1) and press Enter to edit it (or 'back' / '00'): ")?;
                if is_main_menu(&idx_str) {
                    return Ok(true);
                }
                if is_back(&idx_str) {
                    continue;
                }
                if let Ok(idx) = idx_str.parse::<usize>() {
                    if idx >= 1 && idx <= config.custom_relays.len() {
                        let existing = config.custom_relays[idx - 1].clone();
                        match prompt_new_or_edit_custom(Some(&existing)).await? {
                            Ok(updated) => {
                                config.custom_relays[idx - 1] = updated;
                                config.save(config_path)?;
                                println!("[OK] Custom relay updated.");
                            }
                            Err(true) => return Ok(true),
                            Err(false) => {}
                        }
                    } else {
                        println!("[WARN] Invalid relay number.");
                    }
                }
            }
            "3" => {
                if config.custom_relays.is_empty() {
                    println!("[INFO] No custom relays to delete.");
                    continue;
                }
                let idx_str = prompt_line("Type the relay number from the list above (for example, 1) and press Enter to delete it (or 'back' / '00'): ")?;
                if is_main_menu(&idx_str) {
                    return Ok(true);
                }
                if is_back(&idx_str) {
                    continue;
                }
                if let Ok(idx) = idx_str.parse::<usize>() {
                    if idx >= 1 && idx <= config.custom_relays.len() {
                        let removed = config.custom_relays.remove(idx - 1);
                        if config.active_custom_relay.eq_ignore_ascii_case(&removed.name) {
                            config.active_custom_relay = config
                                .custom_relays
                                .first()
                                .map(|r| r.name.clone())
                                .unwrap_or_default();
                            if config.relay_backend == RelayBackend::Custom && config.custom_relays.is_empty() {
                                config.relay_backend = RelayBackend::Cloudflare;
                            }
                        }
                        config.save(config_path)?;
                        println!("[OK] Deleted '{}'.", removed.name);
                    } else {
                        println!("[WARN] Invalid relay number.");
                    }
                }
            }
            "4" => {
                if config.custom_relays.is_empty() {
                    println!("[INFO] No custom relays available.");
                    continue;
                }
                let idx_str = prompt_line("Type the relay number from the list above (for example, 1) and press Enter to activate it (or 'back' / '00'): ")?;
                if is_main_menu(&idx_str) {
                    return Ok(true);
                }
                if is_back(&idx_str) {
                    continue;
                }
                if let Ok(idx) = idx_str.parse::<usize>() {
                    if idx >= 1 && idx <= config.custom_relays.len() {
                        config.relay_backend = RelayBackend::Custom;
                        config.active_custom_relay = config.custom_relays[idx - 1].name.clone();
                        config.save(config_path)?;
                        println!("[OK] Activated '{}'.", config.active_custom_relay);
                    } else {
                        println!("[WARN] Invalid relay number. Choose 1..={}.", config.custom_relays.len());
                    }
                }
            }
            _ => println!("[WARN] Invalid choice."),
        }
    }
}

/// Returns `Ok(CustomRelayConfig)` on success, `Err(true)` if user typed `00` (Main Menu),
/// or `Err(false)` if user typed `back`.

fn format_url_indices(indices: &[usize]) -> String {
    let shown: Vec<String> = indices.iter().take(100).map(|i| i.to_string()).collect();
    if indices.len() > 100 {
        format!("{}, ... (+{} more)", shown.join(", "), indices.len() - 100)
    } else {
        shown.join(", ")
    }
}

async fn refresh_engine_url_providers(config: &mut Config, backend: RelayBackend, verbose: bool) {
    let urls = config.engine_urls_for(backend);
    let key = config.engine_key_for(backend);
    let mut detected = Vec::with_capacity(urls.len());
    if verbose && !urls.is_empty() {
        println!("  [Auto] Detecting CDN/Edge providers for {} URL(s)...", urls.len());
    }
    for (idx, u) in urls.iter().enumerate() {
        let target = detect_url_provider(u).await;
        let label = match target {
            Some(t) => t.as_str().to_string(),
            None => "none".to_string(),
        };
        if verbose {
            println!(
                "    URL #{}: {} -> {}",
                idx + 1,
                u,
                target.map(|t| t.display_name()).unwrap_or("Direct / Unknown")
            );
        }
        detected.push(label);
    }
    config.url_provider_cache.insert(key, detected);
}

fn view_provider_scanned_ips(config: &Config, target: ScanTarget, indices: &[usize]) {
    let ips = config.scanned_pool(target);
    println!();
    println!("--- {} Scanned Clean IPs (Shared Pool) ---", target.display_name());
    println!("  URLs behind {}: {} total [{}]", target.display_name(), indices.len(), format_url_indices(indices));
    if ips.is_empty() {
        println!("  Saved IPs: (none yet — run [6] Tools -> [1] or start proxy with fresh scan)");
    } else {
        println!("  Saved IPs ({}):", ips.len());
        for (i, ip) in ips.iter().enumerate() {
            println!("    #{}: {}", i + 1, ip);
        }
    }
    pause();
}

async fn prompt_scanner_clean_ip_menu(
    config: &mut Config,
    backend: RelayBackend,
) -> Result<bool, io::Error> {
    loop {
        let enabled = config.clean_ip_enabled_for(backend);
        let provider = config.scanner_provider_for(backend);
        println!();
        println!("--- Use Scanner Clean IPs ---");
        println!("  Status   : {}", on_off(enabled));
        println!("  Provider : {}", provider.as_str());
        if provider == ScannerProvider::Auto {
            let groups = config.detected_provider_url_indices(backend);
            if groups.is_empty() {
                println!("  Auto Map : (no CDN detected yet — will refresh on URL change/save)");
            } else {
                for (t, idx_list) in &groups {
                    println!(
                        "  Auto Map : {} -> {} URL(s) [{}]",
                        t.display_name(),
                        idx_list.len(),
                        format_url_indices(idx_list)
                    );
                }
            }
        }
        println!("  [1] Toggle Use Scanner Clean IPs ({} -> {})", on_off(enabled), on_off(!enabled));
        println!("  [2] Provider: Auto (Recommended — auto-detects per URL)");
        println!("  [3] Provider: Cloudflare");
        println!("  [4] Provider: Google");
        println!("  [5] Provider: Fastly");
        println!("  [6] Provider: Vercel");
        println!("  [0] Back");

        let ans = prompt_line("Select option [0-6]: ")?;
        if is_main_menu(&ans) {
            return Ok(true);
        }
        if is_back(&ans) {
            return Ok(false);
        }
        match ans.as_str() {
            "1" => {
                let next = !enabled;
                config.set_backend_clean_ip_enabled(backend, next);
                if next && config.scanner_provider_for(backend) == ScannerProvider::Auto {
                    refresh_engine_url_providers(config, backend, true).await;
                }
                println!("[OK] Use Scanner Clean IPs -> {} (saved IPs preserved).", on_off(next));
            }
            "2" => {
                config.set_scanner_provider_for(backend, ScannerProvider::Auto);
                config.set_backend_clean_ip_enabled(backend, true);
                refresh_engine_url_providers(config, backend, true).await;
            }
            "3" => {
                config.set_scanner_provider_for(backend, ScannerProvider::Cloudflare);
                config.set_backend_clean_ip_enabled(backend, true);
            }
            "4" => {
                config.set_scanner_provider_for(backend, ScannerProvider::Google);
                config.set_backend_clean_ip_enabled(backend, true);
            }
            "5" => {
                config.set_scanner_provider_for(backend, ScannerProvider::Fastly);
                config.set_backend_clean_ip_enabled(backend, true);
            }
            "6" => {
                config.set_scanner_provider_for(backend, ScannerProvider::Vercel);
                config.set_backend_clean_ip_enabled(backend, true);
            }
            _ => println!("[WARN] Invalid choice."),
        }
    }
}

async fn prompt_new_or_edit_custom(
    existing: Option<&CustomRelayConfig>,
) -> Result<Result<CustomRelayConfig, bool>, Box<dyn std::error::Error + Send + Sync>> {
    println!();
    println!("(Values inside [brackets] are defaults — press Enter to keep, 'back' to cancel, '00' for Main Menu)");

    let def_name = existing.map(|e| e.name.as_str()).unwrap_or("MyRelay");
    let name = match prompt_nav("Relay Name", def_name)? {
        Nav::Val(v) => v,
        Nav::Back => return Ok(Err(false)),
        Nav::MainMenu => return Ok(Err(true)),
    };

    let def_proto = existing
        .map(|e| if e.protocol == CfTransport::Websocket { "1" } else { "2" })
        .unwrap_or("1");
    println!("  Protocol: [1] websocket (Zero-CA Raw TCP)  [2] http (HTTP/Batch MITM)");
    let proto_in = match prompt_nav("Select protocol [1/2]", def_proto)? {
        Nav::Val(v) => v,
        Nav::Back => return Ok(Err(false)),
        Nav::MainMenu => return Ok(Err(true)),
    };
    let protocol = if proto_in == "2" || proto_in.eq_ignore_ascii_case("http") {
        CfTransport::Http
    } else {
        CfTransport::Websocket
    };

    let existing_urls = existing.map(|e| e.all_urls()).unwrap_or_default();
    let urls = match prompt_multi_urls("Relay Endpoint URL", &existing_urls, RelayBackend::Custom)? {
        Ok(list) => list,
        Err(to_main) => return Ok(Err(to_main)),
    };
    let url = urls.first().cloned().unwrap_or_default();

    let def_key = existing.map(|e| e.auth_key.as_str()).unwrap_or("CHANGE_ME_AUTH_KEY");
    let auth_key = match prompt_nav("Auth Key", def_key)? {
        Nav::Val(v) => v,
        Nav::Back => return Ok(Err(false)),
        Nav::MainMenu => return Ok(Err(true)),
    };

    let def_sni = existing.map(|e| e.sni.as_str()).unwrap_or("");
    let sni = match prompt_nav("Custom SNI (empty = URL host)", def_sni)? {
        Nav::Val(v) => v,
        Nav::Back => return Ok(Err(false)),
        Nav::MainMenu => return Ok(Err(true)),
    };

    let ws_mux = if protocol == CfTransport::Websocket {
        let def_mux = existing.map(|e| if e.ws_mux { "y" } else { "n" }).unwrap_or("n");
        match prompt_nav("Enable WebSocket Multiplexing (Mux)? [y/n]", def_mux)? {
            Nav::Val(v) => matches!(v.to_lowercase().as_str(), "y" | "yes" | "1" | "true"),
            Nav::Back => return Ok(Err(false)),
            Nav::MainMenu => return Ok(Err(true)),
        }
    } else {
        false
    };

    let def_cip_en = existing.map(|e| if e.clean_ip_enabled { "y" } else { "n" }).unwrap_or("n");
    let clean_ip_enabled = match prompt_nav("Use Scanner Clean IPs (Auto provider)? [y/n]", def_cip_en)? {
        Nav::Val(v) => matches!(v.to_lowercase().as_str(), "y" | "yes" | "1" | "true"),
        Nav::Back => return Ok(Err(false)),
        Nav::MainMenu => return Ok(Err(true)),
    };
    let def_ips = existing.map(|e| e.clean_ips.join(", ")).unwrap_or_default();
    let ips_raw = match prompt_nav("Clean IPs (Manual, comma-separated)", &def_ips)? {
        Nav::Val(v) => v,
        Nav::Back => return Ok(Err(false)),
        Nav::MainMenu => return Ok(Err(true)),
    };
    let clean_ips = split_csv(&ips_raw);
    let scanned_clean_ips = existing.map(|e| e.scanned_clean_ips.clone()).unwrap_or_default();
    let scanner_provider = existing.map(|e| e.scanner_provider).unwrap_or(ScannerProvider::Auto);

    let def_frag = existing.map(|e| e.fragment).unwrap_or_default();
    let frag = match prompt_fragment_config(def_frag)? {
        Ok(f) => f,
        Err(to_main) => return Ok(Err(to_main)),
    };

    Ok(Ok(CustomRelayConfig {
        name,
        protocol,
        ws_mux,
        url,
        urls,
        sni,
        auth_key,
        clean_ip_enabled,
        scanner_provider,
        clean_ips,
        scanned_clean_ips,
        fragment: frag,
    }))
}

fn prompt_multi_script_ids(existing: &[String]) -> Result<Result<Vec<String>, bool>, io::Error> {
    println!();
    println!("  Current Script IDs ({} saved):", existing.len());
    if existing.is_empty() {
        println!("    (none)");
    } else {
        for (i, id) in existing.iter().enumerate() {
            println!("    #{}: {}", i + 1, id);
        }
    }
    println!("  Enter new Script ID / Web App URL #1 (or press Enter to keep existing, 'clear' to reset):");
    let mut collected: Vec<String> = Vec::new();
    let mut idx = 1usize;

    loop {
        let label = if idx == 1 {
            "Script ID / URL #1".to_string()
        } else {
            format!("Script ID / URL #{idx} (empty Enter to finish)")
        };
        print!("  {label}: ");
        io::stdout().flush()?;
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        let trimmed = line.trim();

        if is_main_menu(trimmed) {
            return Ok(Err(true));
        }
        if is_back(trimmed) {
            return Ok(Err(false));
        }
        if trimmed.is_empty() {
            if idx == 1 {
                return Ok(Ok(existing.to_vec()));
            }
            break;
        }
        if idx == 1 && trimmed.eq_ignore_ascii_case("clear") {
            return Ok(Ok(Vec::new()));
        }

        for part in split_csv(trimmed) {
            if !collected.contains(&part) {
                collected.push(part);
            }
        }
        idx += 1;
    }
    Ok(Ok(collected))
}


fn prompt_multi_urls(
    label_prefix: &str,
    existing: &[String],
    backend: RelayBackend,
) -> Result<Result<Vec<String>, bool>, io::Error> {
    let mut current: Vec<String> = existing.to_vec();
    loop {
        let example_hint = match backend {
            RelayBackend::Cloudflare => "https://your-worker.pages.dev",
            RelayBackend::Google => "https://script.google.com/macros/s/AKfycb.../exec",
            RelayBackend::Render => "https://your-service.onrender.com",
            RelayBackend::Vercel => "https://your-app.vercel.app/api/relay",
            RelayBackend::Netlify => "https://your-site.netlify.app/api/relay",
            RelayBackend::Supabase => "https://your-ref.supabase.co/functions/v1/frontmux-relay",
            RelayBackend::Custom => "https://your-relay.example.com",
        };
        println!();
        println!("  Saved {label_prefix}s ({} saved) | Example: {example_hint}", current.len());
        if current.is_empty() {
            println!("    (none)");
        } else {
            for (i, u) in current.iter().enumerate() {
                println!("    #{}: {}", i + 1, u);
            }
        }
        println!("  [1] Add URL(s)   [2] Replace All   [3] Remove #   [4] Clear All   [Enter/0] Done & Save");
        print!("  Select action [Enter to keep]: ");
        io::stdout().flush()?;
        let mut choice = String::new();
        io::stdin().read_line(&mut choice)?;
        let c = choice.trim();
        if is_main_menu(c) {
            return Ok(Err(true));
        }
        if c.is_empty() || c == "0" || c.eq_ignore_ascii_case("back") {
            return Ok(Ok(current));
        }
        match c {
            "1" => {
                let mut idx = current.len() + 1;
                loop {
                    print!("  Add {label_prefix} #{idx} (empty Enter to finish): ");
                    io::stdout().flush()?;
                    let mut line = String::new();
                    io::stdin().read_line(&mut line)?;
                    let trimmed = line.trim();
                    if is_main_menu(trimmed) { return Ok(Err(true)); }
                    if is_back(trimmed) || trimmed.is_empty() { break; }
                    for part in split_csv(trimmed) {
                        let norm = normalize_backend_url(&part, backend);
                        if !norm.is_empty() {
                            if norm != part { println!("  [INFO] Normalized URL -> {norm}"); }
                            if !current.contains(&norm) {
                                current.push(norm);
                                idx += 1;
                            }
                        }
                    }
                }
            }
            "2" => {
                let mut replaced = Vec::new();
                let mut idx = 1usize;
                loop {
                    print!("  New {label_prefix} #{idx} (empty Enter to finish): ");
                    io::stdout().flush()?;
                    let mut line = String::new();
                    io::stdin().read_line(&mut line)?;
                    let trimmed = line.trim();
                    if is_main_menu(trimmed) { return Ok(Err(true)); }
                    if is_back(trimmed) || trimmed.is_empty() { break; }
                    for part in split_csv(trimmed) {
                        let norm = normalize_backend_url(&part, backend);
                        if !norm.is_empty() {
                            if norm != part { println!("  [INFO] Normalized URL -> {norm}"); }
                            if !replaced.contains(&norm) {
                                replaced.push(norm);
                                idx += 1;
                            }
                        }
                    }
                }
                if !replaced.is_empty() {
                    current = replaced;
                }
            }
            "3" => {
                if current.is_empty() { continue; }
                print!("  Enter URL number to remove [1-{}]: ", current.len());
                io::stdout().flush()?;
                let mut line = String::new();
                io::stdin().read_line(&mut line)?;
                if let Ok(n) = line.trim().parse::<usize>() {
                    if n >= 1 && n <= current.len() {
                        current.remove(n - 1);
                    }
                }
            }
            "4" => {
                current.clear();
            }
            _ => {
                let mut added = false;
                for part in split_csv(c) {
                    if part.contains('.') || part.starts_with("http") {
                        let norm = normalize_backend_url(&part, backend);
                        if !norm.is_empty() && !current.contains(&norm) {
                            current.push(norm);
                            added = true;
                        }
                    }
                }
                if !added {
                    println!("[WARN] Invalid choice.");
                }
            }
        }
    }
}

async fn menu_configure_active_engine(
    config: &mut Config,
    config_path: &str,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    loop {
        config.normalize_mux_flags();
        let backend = config.relay_backend;
        let cip_en = config.clean_ip_enabled_for(backend);
        let provider = config.scanner_provider_for(backend);
        let groups = if cip_en {
            config.detected_provider_url_indices(backend)
        } else {
            Vec::new()
        };

        println!();
        println!("--- Configure {} Settings (Option Menu) ---", backend.as_str());
        println!("(Select a field number to edit, '0' or 'back' to return, '00' for Main Menu)");

        match backend {
            RelayBackend::Cloudflare | RelayBackend::Render | RelayBackend::Custom => {
                let (urls_len, tr_str, mux_lbl, auth_k, sni_val, manual_len, frag_en) = match backend {
                    RelayBackend::Cloudflare => (
                        config.all_cf_urls().len(),
                        config.cf_transport.as_str().to_string(),
                        if config.cf_transport == CfTransport::Http { "OFF (Locked in HTTP mode)" } else if config.cf_ws_mux { "ON" } else { "OFF" },
                        config.cf_auth_key.clone(),
                        config.cf_sni.clone(),
                        config.cf_clean_ips.len(),
                        config.cf_fragment.enabled,
                    ),
                    RelayBackend::Render => (
                        config.all_render_urls().len(),
                        config.render_transport.as_str().to_string(),
                        if config.render_transport == CfTransport::Http { "OFF (Locked in HTTP mode)" } else if config.render_ws_mux { "ON" } else { "OFF" },
                        config.render_auth_key.clone(),
                        config.render_sni.clone(),
                        config.render_clean_ips.len(),
                        config.render_fragment.enabled,
                    ),
                    _ => {
                        let Ok(cr) = config.active_custom() else {
                            println!("[INFO] No active custom relay. Use Main Menu [3] or [2] first.");
                            return Ok(false);
                        };
                        (
                            cr.all_urls().len(),
                            cr.protocol.as_str().to_string(),
                            if cr.protocol == CfTransport::Http { "OFF (Locked in HTTP mode)" } else if cr.ws_mux { "ON" } else { "OFF" },
                            cr.auth_key.clone(),
                            cr.sni.clone(),
                            cr.clean_ips.len(),
                            cr.fragment.enabled,
                        )
                    }
                };
                if backend == RelayBackend::Custom {
                    println!("  Active Profile                 : {}", config.active_custom_relay);
                }
                println!("  [1] Endpoint URLs              : {urls_len} URL(s)");
                println!("  [2] Transport Mode             : {tr_str}");
                println!("  [3] WebSocket Multiplexing     : {mux_lbl}");
                println!("  [4] Auth Key                   : {}", mask_secret(&auth_k));
                println!("  [5] Custom SNI                 : {}", if sni_val.is_empty() { "(auto)" } else { &sni_val });
                println!("  [6] Use Scanner Clean IPs      : {} (Provider: {})", on_off(cip_en), provider.as_str());
                println!("  [7] Clean IPs (Manual)         : {manual_len} IP(s)");
                let mut next_num = 8usize;
                for (t, idx_list) in &groups {
                    println!(
                        "  [{next_num}] {:<26} : {} IP(s) ({} URL(s)) [view]",
                        format!("{} Scanned Clean IPs", t.display_name()),
                        config.scanned_pool(*t).len(),
                        idx_list.len()
                    );
                    next_num += 1;
                }
                let frag_num = next_num;
                println!("  [{frag_num}] TLS Fragmentation          : {}", on_off(frag_en));
                println!("  [0] Back to Main Menu");

                let ans = prompt_line("Select option: ")?;
                if is_main_menu(&ans) { return Ok(true); }
                if is_back(&ans) { return Ok(false); }
                match ans.as_str() {
                    "1" => {
                        let existing = config.engine_urls_for(backend);
                        match prompt_multi_urls(backend.as_str(), &existing, backend)? {
                            Ok(list) => {
                                let u = list.first().cloned().unwrap_or_default();
                                match backend {
                                    RelayBackend::Cloudflare => { config.cf_worker_url = u; config.cf_worker_urls = list; }
                                    RelayBackend::Render => { config.render_url = u; config.render_urls = list; }
                                    _ => {
                                        let active = config.active_custom_relay.clone();
                                        if let Some(cr) = config.custom_relays.iter_mut().find(|c| c.name == active) {
                                            cr.url = u;
                                            cr.urls = list;
                                        }
                                    }
                                }
                                refresh_engine_url_providers(config, backend, true).await;
                            }
                            Err(to_main) => if to_main { return Ok(true); } else { continue; },
                        }
                    }
                    "2" => {
                        println!("  Transport: [1] websocket (Zero-CA)  [2] http (MITM)");
                        let def_tr = if tr_str == "websocket" { "1" } else { "2" };
                        match prompt_nav("Transport [1/2]", def_tr)? {
                            Nav::Val(tr) => {
                                let new_tr = if tr == "2" || tr.eq_ignore_ascii_case("http") { CfTransport::Http } else { CfTransport::Websocket };
                                match backend {
                                    RelayBackend::Cloudflare => config.cf_transport = new_tr,
                                    RelayBackend::Render => config.render_transport = new_tr,
                                    _ => {
                                        let active = config.active_custom_relay.clone();
                                        if let Some(cr) = config.custom_relays.iter_mut().find(|c| c.name == active) {
                                            cr.protocol = new_tr;
                                        }
                                    }
                                }
                                config.normalize_mux_flags();
                            }
                            Nav::Back => continue,
                            Nav::MainMenu => return Ok(true),
                        }
                    }
                    "3" => {
                        if tr_str == "http" {
                            println!("[WARN] WebSocket Multiplexing is unavailable in HTTP mode (always OFF).");
                            pause();
                            continue;
                        }
                        match backend {
                            RelayBackend::Cloudflare => config.cf_ws_mux = !config.cf_ws_mux,
                            RelayBackend::Render => config.render_ws_mux = !config.render_ws_mux,
                            _ => {
                                let active = config.active_custom_relay.clone();
                                if let Some(cr) = config.custom_relays.iter_mut().find(|c| c.name == active) {
                                    cr.ws_mux = !cr.ws_mux;
                                }
                            }
                        }
                    }
                    "4" => {
                        if let Nav::Val(k) = prompt_nav("Auth Key", &auth_k)? {
                            match backend {
                                RelayBackend::Cloudflare => config.cf_auth_key = k,
                                RelayBackend::Render => config.render_auth_key = k,
                                _ => {
                                    let active = config.active_custom_relay.clone();
                                    if let Some(cr) = config.custom_relays.iter_mut().find(|c| c.name == active) {
                                        cr.auth_key = k;
                                    }
                                }
                            }
                        } else { continue; }
                    }
                    "5" => {
                        if let Nav::Val(s) = prompt_nav("Custom SNI (empty = URL host)", &sni_val)? {
                            match backend {
                                RelayBackend::Cloudflare => config.cf_sni = s,
                                RelayBackend::Render => config.render_sni = s,
                                _ => {
                                    let active = config.active_custom_relay.clone();
                                    if let Some(cr) = config.custom_relays.iter_mut().find(|c| c.name == active) {
                                        cr.sni = s;
                                    }
                                }
                            }
                        } else { continue; }
                    }
                    "6" => {
                        if prompt_scanner_clean_ip_menu(config, backend).await? {
                            return Ok(true);
                        }
                    }
                    "7" => {
                        let cur = match backend {
                            RelayBackend::Cloudflare => config.cf_clean_ips.join(", "),
                            RelayBackend::Render => config.render_clean_ips.join(", "),
                            _ => config.active_custom().map(|c| c.clean_ips.join(", ")).unwrap_or_default(),
                        };
                        if let Nav::Val(ips) = prompt_nav("Clean IPs (Manual, comma-separated)", &cur)? {
                            let parsed = split_csv(&ips);
                            match backend {
                                RelayBackend::Cloudflare => config.cf_clean_ips = parsed,
                                RelayBackend::Render => config.render_clean_ips = parsed,
                                _ => {
                                    let active = config.active_custom_relay.clone();
                                    if let Some(cr) = config.custom_relays.iter_mut().find(|c| c.name == active) {
                                        cr.clean_ips = parsed;
                                    }
                                }
                            }
                        } else { continue; }
                    }
                    _ => {
                        if let Ok(num) = ans.parse::<usize>() {
                            if num == frag_num {
                                let cur_f = match backend {
                                    RelayBackend::Cloudflare => config.cf_fragment,
                                    RelayBackend::Render => config.render_fragment,
                                    _ => config.active_custom().map(|c| c.fragment).unwrap_or_default(),
                                };
                                match prompt_fragment_config(cur_f)? {
                                    Ok(f) => match backend {
                                        RelayBackend::Cloudflare => config.cf_fragment = f,
                                        RelayBackend::Render => config.render_fragment = f,
                                        _ => {
                                            let active = config.active_custom_relay.clone();
                                            if let Some(cr) = config.custom_relays.iter_mut().find(|c| c.name == active) {
                                                cr.fragment = f;
                                            }
                                        }
                                    },
                                    Err(to_main) => if to_main { return Ok(true); } else { continue; },
                                }
                            } else if num >= 8 && num < 8 + groups.len() {
                                let (t, idx_list) = &groups[num - 8];
                                view_provider_scanned_ips(config, *t, idx_list);
                                continue;
                            } else {
                                println!("[WARN] Invalid choice.");
                                continue;
                            }
                        } else {
                            println!("[WARN] Invalid choice.");
                            continue;
                        }
                    }
                }
            }
            RelayBackend::Google => {
                let ids = config.parsed_script_ids();
                println!("  [1] Script IDs / Web App URLs  : {} configured", ids.len());
                println!("  [2] Google Auth Key            : {}", mask_secret(&config.google_auth_key));
                println!("  [3] Use Scanner Clean IPs      : {} (Provider: {})", on_off(cip_en), provider.as_str());
                println!("  [4] Clean IPs (Manual)         : {} IP(s)", config.clean_ips.len());
                let mut next_num = 5usize;
                for (t, idx_list) in &groups {
                    println!(
                        "  [{next_num}] {:<26} : {} IP(s) ({} URL(s)) [view]",
                        format!("{} Scanned Clean IPs", t.display_name()),
                        config.scanned_pool(*t).len(),
                        idx_list.len()
                    );
                    next_num += 1;
                }
                let sni_num = next_num;
                println!("  [{sni_num}] SNI Pool                   : {} host(s)", config.sni_pool.len());
                println!("  [0] Back to Main Menu");

                let ans = prompt_line("Select option: ")?;
                if is_main_menu(&ans) { return Ok(true); }
                if is_back(&ans) { return Ok(false); }
                match ans.as_str() {
                    "1" => {
                        match prompt_multi_script_ids(&ids)? {
                            Ok(list) => {
                                config.script_id = None;
                                config.script_ids = Some(Value::Array(list.into_iter().map(Value::String).collect()));
                                refresh_engine_url_providers(config, RelayBackend::Google, true).await;
                            }
                            Err(to_main) => if to_main { return Ok(true); } else { continue; },
                        }
                    }
                    "2" => {
                        if let Nav::Val(k) = prompt_nav("Google Apps Script Auth Key", &config.google_auth_key)? {
                            config.google_auth_key = k;
                        } else { continue; }
                    }
                    "3" => {
                        if prompt_scanner_clean_ip_menu(config, RelayBackend::Google).await? {
                            return Ok(true);
                        }
                    }
                    "4" => {
                        if let Nav::Val(ips) = prompt_nav("Clean IPs (Manual, comma-separated)", &config.clean_ips.join(", "))? {
                            config.clean_ips = split_csv(&ips);
                        } else { continue; }
                    }
                    _ => {
                        if let Ok(num) = ans.parse::<usize>() {
                            if num == sni_num {
                                if let Nav::Val(snis) = prompt_nav("SNI Pool (comma-separated)", &config.sni_pool.join(", "))? {
                                    let parsed = split_csv(&snis);
                                    if !parsed.is_empty() { config.sni_pool = parsed; }
                                } else { continue; }
                            } else if num >= 5 && num < 5 + groups.len() {
                                let (t, idx_list) = &groups[num - 5];
                                view_provider_scanned_ips(config, *t, idx_list);
                                continue;
                            } else {
                                println!("[WARN] Invalid choice.");
                                continue;
                            }
                        } else {
                            println!("[WARN] Invalid choice.");
                            continue;
                        }
                    }
                }
            }
            RelayBackend::Vercel | RelayBackend::Netlify | RelayBackend::Supabase => {
                let (urls_len, auth_k, sni_val, manual_len, frag_en) = match backend {
                    RelayBackend::Vercel => (config.all_vercel_urls().len(), config.vercel_auth_key.clone(), config.vercel_sni.clone(), config.vercel_clean_ips.len(), config.vercel_fragment.enabled),
                    RelayBackend::Netlify => (config.all_netlify_urls().len(), config.netlify_auth_key.clone(), config.netlify_sni.clone(), config.netlify_clean_ips.len(), config.netlify_fragment.enabled),
                    _ => (config.all_supabase_urls().len(), config.supabase_auth_key.clone(), config.supabase_sni.clone(), config.supabase_clean_ips.len(), config.supabase_fragment.enabled),
                };
                println!("  [1] Endpoint URLs              : {urls_len} URL(s)");
                println!("  [2] Auth Key                   : {}", mask_secret(&auth_k));
                println!("  [3] Custom SNI                 : {}", if sni_val.is_empty() { "(auto)" } else { &sni_val });
                println!("  [4] Use Scanner Clean IPs      : {} (Provider: {})", on_off(cip_en), provider.as_str());
                println!("  [5] Clean IPs (Manual)         : {manual_len} IP(s)");
                let mut next_num = 6usize;
                for (t, idx_list) in &groups {
                    println!(
                        "  [{next_num}] {:<26} : {} IP(s) ({} URL(s)) [view]",
                        format!("{} Scanned Clean IPs", t.display_name()),
                        config.scanned_pool(*t).len(),
                        idx_list.len()
                    );
                    next_num += 1;
                }
                let frag_num = next_num;
                println!("  [{frag_num}] TLS Fragmentation          : {}", on_off(frag_en));
                println!("  [0] Back to Main Menu");

                let ans = prompt_line("Select option: ")?;
                if is_main_menu(&ans) { return Ok(true); }
                if is_back(&ans) { return Ok(false); }
                match ans.as_str() {
                    "1" => {
                        let existing = config.engine_urls_for(backend);
                        match prompt_multi_urls(backend.as_str(), &existing, backend)? {
                            Ok(list) => {
                                let u = list.first().cloned().unwrap_or_default();
                                match backend {
                                    RelayBackend::Vercel => { config.vercel_url = u; config.vercel_urls = list; }
                                    RelayBackend::Netlify => { config.netlify_url = u; config.netlify_urls = list; }
                                    _ => { config.supabase_url = u; config.supabase_urls = list; }
                                }
                                refresh_engine_url_providers(config, backend, true).await;
                            }
                            Err(to_main) => if to_main { return Ok(true); } else { continue; },
                        }
                    }
                    "2" => {
                        if let Nav::Val(k) = prompt_nav("Auth Key", &auth_k)? {
                            match backend {
                                RelayBackend::Vercel => config.vercel_auth_key = k,
                                RelayBackend::Netlify => config.netlify_auth_key = k,
                                _ => config.supabase_auth_key = k,
                            }
                        } else { continue; }
                    }
                    "3" => {
                        if let Nav::Val(s) = prompt_nav("Custom SNI (empty = URL host)", &sni_val)? {
                            match backend {
                                RelayBackend::Vercel => config.vercel_sni = s,
                                RelayBackend::Netlify => config.netlify_sni = s,
                                _ => config.supabase_sni = s,
                            }
                        } else { continue; }
                    }
                    "4" => {
                        if prompt_scanner_clean_ip_menu(config, backend).await? {
                            return Ok(true);
                        }
                    }
                    "5" => {
                        let cur = match backend {
                            RelayBackend::Vercel => config.vercel_clean_ips.join(", "),
                            RelayBackend::Netlify => config.netlify_clean_ips.join(", "),
                            _ => config.supabase_clean_ips.join(", "),
                        };
                        if let Nav::Val(ips) = prompt_nav("Clean IPs (Manual, comma-separated)", &cur)? {
                            let parsed = split_csv(&ips);
                            match backend {
                                RelayBackend::Vercel => config.vercel_clean_ips = parsed,
                                RelayBackend::Netlify => config.netlify_clean_ips = parsed,
                                _ => config.supabase_clean_ips = parsed,
                            }
                        } else { continue; }
                    }
                    _ => {
                        if let Ok(num) = ans.parse::<usize>() {
                            if num == frag_num {
                                let cur_frag = match backend {
                                    RelayBackend::Vercel => config.vercel_fragment,
                                    RelayBackend::Netlify => config.netlify_fragment,
                                    _ => config.supabase_fragment,
                                };
                                match prompt_fragment_config(cur_frag)? {
                                    Ok(f) => match backend {
                                        RelayBackend::Vercel => config.vercel_fragment = f,
                                        RelayBackend::Netlify => config.netlify_fragment = f,
                                        _ => config.supabase_fragment = f,
                                    },
                                    Err(to_main) => if to_main { return Ok(true); } else { continue; },
                                }
                            } else if num >= 6 && num < 6 + groups.len() {
                                let (t, idx_list) = &groups[num - 6];
                                view_provider_scanned_ips(config, *t, idx_list);
                                continue;
                            } else {
                                println!("[WARN] Invalid choice.");
                                continue;
                            }
                        } else {
                            println!("[WARN] Invalid choice.");
                            continue;
                        }
                    }
                }
            }
        }

        config.save(config_path)?;
        println!("[OK] Saved to {config_path}.");
    }
}

fn menu_network_settings(
    config: &mut Config,
    config_path: &str,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    loop {
        println!();
        println!("--- Network, Ports & Log Settings (type 'back' or '0' to return) ---");
        println!("  [1] Listen Host           : {}", config.bind_host);
        println!("  [2] Mixed / HTTP Port     : {}", config.port);
        println!("  [3] SOCKS5 Port           : {}", config.socks_port);
        println!("  [4] Proxy Mode            : {}", config.proxy_mode.as_str());
        println!("  [5] Log Level             : {}", config.log_level);
        println!("  [6] Request Timeout (sec) : {}", config.request_timeout_secs);
        println!("  [7] Follow Redirects      : {}", on_off(config.follow_redirects));
        println!("  [8] Clean IP Cache        : {}", on_off(config.clean_ip_cache));
        println!("  [0] Back to Main Menu");

        let ans = prompt_line("Select option [0-8]: ")?;
        if is_main_menu(&ans) { return Ok(true); }
        if is_back(&ans) { return Ok(false); }

        match ans.as_str() {
            "1" => match prompt_nav("Listen Host", &config.bind_host)? {
                Nav::Val(v) => config.bind_host = v,
                Nav::Back => continue,
                Nav::MainMenu => return Ok(true),
            },
            "2" => match prompt_nav("HTTP / Mixed Port", &config.port.to_string())? {
                Nav::Val(v) => {
                    if let Ok(p) = v.parse::<u16>() { config.port = p; }
                }
                Nav::Back => continue,
                Nav::MainMenu => return Ok(true),
            },
            "3" => match prompt_nav("SOCKS5 Port", &config.socks_port.to_string())? {
                Nav::Val(v) => {
                    if let Ok(p) = v.parse::<u16>() { config.socks_port = p; }
                }
                Nav::Back => continue,
                Nav::MainMenu => return Ok(true),
            },
            "4" => {
                println!("  Modes: [1] mixed (auto-detect)  [2] http  [3] socks5");
                match prompt_nav("Proxy Mode [1-3]", config.proxy_mode.as_str())? {
                    Nav::Val(v) => {
                        config.proxy_mode = match v.to_lowercase().as_str() {
                            "2" | "http" => ProxyMode::Http,
                            "3" | "socks5" => ProxyMode::Socks5,
                            _ => ProxyMode::Mixed,
                        };
                    }
                    Nav::Back => continue,
                    Nav::MainMenu => return Ok(true),
                }
            }
            "5" => {
                println!("  Levels: error, warn, info (default), debug, trace");
                match prompt_nav("Log Level", &config.log_level)? {
                    Nav::Val(v) => {
                        if LogLevel::from_str(&v).is_ok() {
                            config.log_level = v.trim().to_lowercase();
                        } else {
                            println!("[WARN] Unknown log level '{v}'.");
                            continue;
                        }
                    }
                    Nav::Back => continue,
                    Nav::MainMenu => return Ok(true),
                }
            }
            "6" => match prompt_nav("Request Timeout (sec)", &config.request_timeout_secs.to_string())? {
                Nav::Val(v) => {
                    if let Ok(val) = v.parse::<u64>() {
                        if val > 0 { config.request_timeout_secs = val; }
                    }
                }
                Nav::Back => continue,
                Nav::MainMenu => return Ok(true),
            },
            "7" => {
                config.follow_redirects = !config.follow_redirects;
                println!("[OK] follow_redirects toggled to {}", config.follow_redirects);
            }
            "8" => {
                config.clean_ip_cache = !config.clean_ip_cache;
                println!(
                    "[OK] Clean IP Cache toggled to {} ({}).",
                    config.clean_ip_cache,
                    if config.clean_ip_cache { "reuses saved IPs" } else { "auto-scans fresh IPs on start" }
                );
            }
            _ => {
                println!("[WARN] Invalid choice.");
                continue;
            }
        }
        config.save(config_path)?;
        println!("[OK] Saved.");
    }
}

fn menu_reset_settings(
    config: &mut Config,
    config_path: &str,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    println!();
    println!("--- Reset Settings ---");
    println!("  [1] Reset Network, Ports & Log Settings (Keep Relay URLs & Auth Keys)");
    println!("  [2] Factory Reset (Reset EVERYTHING to defaults)");
    println!("  [0] Cancel / Back");

    let ans = prompt_line("Select reset option [0-2]: ")?;
    if is_main_menu(&ans) { return Ok(true); }
    if is_back(&ans) { return Ok(false); }

    match ans.as_str() {
        "1" => {
            let confirm = prompt_line("Reset network/ports/log settings to defaults? [y/N]: ")?;
            if matches!(confirm.to_lowercase().as_str(), "y" | "yes") {
                let def = Config::default();
                config.bind_host = def.bind_host;
                config.port = def.port;
                config.socks_port = def.socks_port;
                config.proxy_mode = def.proxy_mode;
                config.log_level = def.log_level;
                config.request_timeout_secs = def.request_timeout_secs;
                config.follow_redirects = def.follow_redirects;
                config.clean_ip_cache = def.clean_ip_cache;
                config.save(config_path)?;
                println!("[OK] Network settings reset to defaults.");
            }
        }
        "2" => {
            let confirm = prompt_line("Erase ALL relay URLs, keys, and settings (Factory Reset)? [y/N]: ")?;
            if matches!(confirm.to_lowercase().as_str(), "y" | "yes") {
                *config = Config::default();
                config.save(config_path)?;
                println!("[OK] Factory reset complete.");
            }
        }
        _ => println!("[WARN] Invalid choice."),
    }
    pause();
    Ok(true)
}

fn prompt_scan_mode() -> Result<Result<ScanMode, bool>, io::Error> {
    println!("  Scan Modes:");
    println!("    [1] blink    (100 IPs)");
    println!("    [2] quick    (200 IPs)");
    println!("    [3] standard (500 IPs, default)");
    println!("    [4] deep     (1000 IPs)");
    println!("    [5] bathyal  (1500 IPs — Ctrl+S or 's' to stop & save)");
    println!("    [6] abyssal  (+1500 continuous — Ctrl+S or 's' to stop & save)");
    println!("    [0] Back / Cancel");
    match prompt_nav("Select scan mode [0-6]", "3")? {
        Nav::Val(v) => {
            if v.trim() == "0" {
                Ok(Err(false))
            } else {
                Ok(Ok(ScanMode::from_str(&v)))
            }
        }
        Nav::Back => Ok(Err(false)),
        Nav::MainMenu => Ok(Err(true)),
    }
}

async fn menu_tools(
    config: &mut Config,
    config_path: &str,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    loop {
        println!();
        println!("--- Tools (IP Scanner & HTTPS CA) ---");
        println!("  [1] Scan Clean IPs & Save (Cloudflare, Google, Fastly, Vercel)");
        println!("  [2] Check / Repair / Reinstall Local HTTPS Root CA ({CA_COMMON_NAME})");
        println!("  [0] Back to Main Menu");

        let ans = prompt_line("Select tool [0-2]: ")?;
        if is_main_menu(&ans) { return Ok(true); }
        if is_back(&ans) { return Ok(false); }

        match ans.as_str() {
            "1" => {
                println!();
                println!("  Select CDN / Edge Provider to Scan:");
                println!("    [1] Cloudflare");
                println!("    [2] Google");
                println!("    [3] Fastly");
                println!("    [4] Vercel");
                println!("    [0] Back");
                let p_ans = prompt_line("Select provider [0-4]: ")?;
                if is_main_menu(&p_ans) { return Ok(true); }
                if is_back(&p_ans) { continue; }
                let target = match p_ans.as_str() {
                    "1" => ScanTarget::Cloudflare,
                    "2" => ScanTarget::Google,
                    "3" => ScanTarget::Fastly,
                    "4" => ScanTarget::Vercel,
                    _ => { println!("[WARN] Invalid provider."); continue; }
                };

                let mode = match prompt_scan_mode()? {
                    Ok(m) => m,
                    Err(to_main) => {
                        if to_main { return Ok(true); }
                        continue;
                    }
                };
                let sni_vec = config.best_sni_for_target(target);
                let results = run_smart_scanner(
                    target,
                    mode,
                    if target == ScanTarget::Google { &config.scan_cidrs } else { &[] },
                    &sni_vec,
                    TlsFragmentConfig::default(),
                    None,
                    None,
                )
                .await;
                if results.is_empty() {
                    println!("[WARN] No clean {} IPs found. Try 'deep' or 'abyssal' mode.", target.display_name());
                } else {
                    println!();
                    for (i, r) in results.iter().take(5).enumerate() {
                        println!("  #{} {:<15} | Colo: {:<4} | Avg: {}ms | Jitter: {}ms", i + 1, r.ip, r.colo, r.total_ms, r.jitter_ms);
                    }
                    let top: Vec<String> = if mode == ScanMode::Abyssal {
                        results.iter().map(|r| r.ip.clone()).collect()
                    } else {
                        results.iter().take(5).map(|r| r.ip.clone()).collect()
                    };
                    config.set_scanned_pool(target, top.clone());
                    config.save(config_path)?;
                    println!("[OK] Saved {} {} Scanned Clean IPs to shared pool ({config_path}): {}", top.len(), target.display_name(), top.join(", "));
                }
                pause();
            }
            "2" => {
                let ca = CertAuthority::load_or_create(&config.ca_dir)?;
                println!("  CA Path: {}", ca.crt_path().display());
                if ca.is_trusted_by_os() {
                    println!("[OK] Exact Root CA thumbprint is trusted in OS store.");
                    match prompt_nav("Force clean reinstall anyway? [y/n]", "n")? {
                        Nav::Val(f) if matches!(f.to_lowercase().as_str(), "y" | "yes") => {
                            if ca.install_to_os_store()? {
                                println!("[OK] Root CA reinstalled cleanly.");
                            }
                        }
                        Nav::MainMenu => return Ok(true),
                        _ => {}
                    }
                } else {
                    println!("[INFO] Root CA is missing or has a mismatched thumbprint. Installing...");
                    if ca.install_to_os_store()? {
                        println!("[OK] Local CA installed successfully. Restart your browser if it was open.");
                    } else {
                        println!("[WARN] CA installation was declined or failed.");
                    }
                }
                pause();
            }
            _ => println!("[WARN] Invalid choice."),
        }
    }
}

fn menu_help() {
    println!();
    println!("==========================================================================");
    println!(" frontmux-relay v{APP_VERSION} — Complete Architecture & Deployment Guide");
    println!("==========================================================================");
    println!(" 1. QUICK PROXY SETUP (Windows / Linux / macOS / OpenWrt / Android):");
    println!("    * Single mixed port 127.0.0.1:8085 auto-detects HTTP, HTTPS & SOCKS5.");
    println!("    * Use [2] Select Active Engine (11 relays ordered by popularity),");
    println!("      then [4] Configure Active Engine Settings (option-based editor).");
    println!();
    println!(" 2. ZERO-CA WEBSOCKET RELAYS (No Root CA Required):");
    println!("    * Backends: Cloudflare Workers/Pages, Render, Personal VPS,");
    println!("      Google Cloud Run, Fly.io, Deno Deploy.");
    println!("    * Browser TLS passes end-to-end without MITM decryption.");
    println!("    * WebSocket Multiplexing (Mux): keeps 1-2 persistent WS tunnels open");
    println!("      (locked OFF automatically if Transport is switched to HTTP).");
    println!();
    println!(" 3. HTTP / BATCH RELAYS (Local Root CA Required Once):");
    println!("    * Backends: Google Apps Script, Vercel, Netlify, Supabase, AWS Lambda.");
    println!("    * Install '{CA_COMMON_NAME}' once via [6] Tools -> [2], then restart");
    println!("      your browser so HTTPS requests can be batched inside encrypted JSON.");
    println!();
    println!(" 4. SHARED SCANNER CLEAN IPs & MANUAL CLEAN IPs:");
    println!("    * Clean IPs (Manual): always available & active on every engine.");
    println!("    * Use Scanner Clean IPs: shared pools for Cloudflare, Google, Fastly,");
    println!("      and Vercel. Turning it ON/OFF never deletes your scanned IPs.");
    println!("    * Auto Provider Mode (Recommended): detects each URL's CDN automatically");
    println!("      whenever URLs are added or edited (e.g., URL #1 CF + URL #2 Vercel).");
    println!("    * Scan Modes: Blink(100) -> Quick(200) -> Standard(500) -> Deep(1000)");
    println!("      -> Bathyal(1500, Ctrl+S) -> Abyssal(+1500 continuous, Ctrl+S).");
    println!();
    println!(" 5. BYPASSING ISP FILTERING & DNS POISONING:");
    println!("    * Attach a Custom Domain to your Worker/Pages/Vercel/Render project.");
    println!("    * Enable TLS Fragmentation ONLY if your domain is SNI-throttled.");
    println!("    * Switch Log Level in [5] to 'info' (default), 'debug', or 'trace' for diagnostics.");
    println!();
    println!(" Relay Templates : {RELAYS_URL}");
    println!(" Repository      : {REPO_URL}");
    println!("==========================================================================");
    pause();
}

fn menu_about() {
    println!();
    println!("==================================================================");
    println!(" About frontmux-relay v{APP_VERSION}");
    println!("==================================================================");
    println!(" Multi-Backend Domain Fronting, WebSocket Mux & TLS Fragmentation");
    println!(" Local HTTP / HTTPS / SOCKS5 Proxy (127.0.0.1:8085)");
    println!(" Repository : {REPO_URL}");
    println!(" Relays     : {RELAYS_URL}");
    println!("==================================================================");
    pause();
}

fn prompt_fragment_config(cur: TlsFragmentConfig) -> Result<Result<TlsFragmentConfig, bool>, io::Error> {
    let def_en = if cur.enabled { "y" } else { "n" };
    let en = match prompt_nav("Enable TLS Fragmentation? [y/n]", def_en)? {
        Nav::Val(v) => v,
        Nav::Back => return Ok(Err(false)),
        Nav::MainMenu => return Ok(Err(true)),
    };
    let enabled = matches!(en.to_lowercase().as_str(), "y" | "yes" | "1" | "true");
    if !enabled {
        return Ok(Ok(TlsFragmentConfig { enabled: false, ..cur }));
    }
    let min_l = match prompt_nav("Fragment min bytes", &cur.min_len.max(1).to_string())? {
        Nav::Val(v) => v,
        Nav::Back => return Ok(Err(false)),
        Nav::MainMenu => return Ok(Err(true)),
    };
    let max_l = match prompt_nav("Fragment max bytes", &cur.max_len.max(3).to_string())? {
        Nav::Val(v) => v,
        Nav::Back => return Ok(Err(false)),
        Nav::MainMenu => return Ok(Err(true)),
    };
    let min_d = match prompt_nav("Fragment min delay (ms)", &cur.min_delay_ms.to_string())? {
        Nav::Val(v) => v,
        Nav::Back => return Ok(Err(false)),
        Nav::MainMenu => return Ok(Err(true)),
    };
    let max_d = match prompt_nav("Fragment max delay (ms)", &cur.max_delay_ms.to_string())? {
        Nav::Val(v) => v,
        Nav::Back => return Ok(Err(false)),
        Nav::MainMenu => return Ok(Err(true)),
    };

    Ok(Ok(TlsFragmentConfig {
        enabled: true,
        min_len: min_l.parse().unwrap_or(3),
        max_len: max_l.parse().unwrap_or(10),
        min_delay_ms: min_d.parse().unwrap_or(5),
        max_delay_ms: max_d.parse().unwrap_or(15),
    }))
}

fn prompt_line(prompt: &str) -> io::Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

fn prompt_nav(label: &str, default_val: &str) -> io::Result<Nav> {
    let shown = if default_val.is_empty() { "<empty>" } else { default_val };
    print!("  {label} [{shown}]: ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let trimmed = line.trim();
    if is_main_menu(trimmed) {
        return Ok(Nav::MainMenu);
    }
    if trimmed.eq_ignore_ascii_case("back") || trimmed.eq_ignore_ascii_case("b") {
        return Ok(Nav::Back);
    }
    if trimmed.is_empty() {
        Ok(Nav::Val(default_val.to_string()))
    } else {
        Ok(Nav::Val(trimmed.to_string()))
    }
}

fn is_main_menu(s: &str) -> bool {
    matches!(s.trim().to_lowercase().as_str(), "00" | "menu")
}

fn is_back(s: &str) -> bool {
    matches!(s.trim().to_lowercase().as_str(), "0" | "back" | "b")
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split(|c: char| c == ',' || c == '\n' || c == '\r')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn pause() {
    print!("Press Enter to continue...");
    let _ = io::stdout().flush();
    let mut buf = String::new();
    let _ = io::stdin().read_line(&mut buf);
}
