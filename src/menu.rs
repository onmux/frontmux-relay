fn on_off(b: bool) -> &'static str {
    if b { "ON" } else { "OFF" }
}

fn mask_secret(s: &str) -> String {
    let t = s.trim();
    if t.is_empty() {
        "(empty)".to_string()
    } else if t == "CHANGE_ME_AUTH_KEY" {
        "AUTH_KEY (not set)".to_string()
    } else {
        let chars: Vec<char> = t.chars().collect();
        if chars.len() <= 6 {
            "***".to_string()
        } else {
            let head: String = chars[..3].iter().collect();
            let tail: String = chars[chars.len() - 2..].iter().collect();
            format!("{head}...{tail}")
        }
    }
}

fn prompt_auth_key(label: &str, cur: &str) -> Result<Nav, io::Error> {
    loop {
        match prompt_nav(label, cur)? {
            Nav::Val(v) => {
                if !v.is_ascii() {
                    println!("  [WARN] Auth Key must use ASCII characters only (no Persian/Unicode).");
                    continue;
                }
                return Ok(Nav::Val(v));
            }
            other => return Ok(other),
        }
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
        println!("  [2] Select Active Engine");
        println!("  [3] Manage Custom Relays (Add/Edit/Del)");
        println!("  [4] Configure Active Engine Settings");
        println!("  [5] Network, Ports & Log Settings");
        println!("  [6] Tools (IP Scanner & HTTPS CA)");
        println!("  [7] Help & Setup Guide");
        println!("  [8] About frontmux-relay");
        println!("  [9] Reset Settings (Network / Factory)");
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
                                    let save_limit = config.clean_ip_count.max(1);
                                    let top: Vec<String> = res.iter().take(save_limit).map(|r| r.ip.clone()).collect();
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
                                    let save_limit = config.clean_ip_count.max(1);
                                    let top: Vec<String> = if mode == ScanMode::Abyssal {
                                        res.iter().map(|r| r.ip.clone()).collect()
                                    } else {
                                        res.iter().take(save_limit).map(|r| r.ip.clone()).collect()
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
    println!("  ==============================================");
    println!("   frontmux-relay v{APP_VERSION} - Proxy Console");
    println!("  ==============================================");
    println!("  Config File   : {config_path}");
    println!("  Active Engine : {engine_label}");
    println!("  Listen Mode   : {listen_str}");
    println!("  Log Level     : {}", config.log_level);
    println!("  Custom Relays : {} saved", config.custom_relays.len());
    if needs_initial_setup(config) {
        println!("  [!] Setup: configure engine [4] or custom [3].");
    } else {
        println!("  [OK] Ready. Press [1] to Start or [7] for Help.");
    }
    println!("  ----------------------------------------------");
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
        println!("  --- Select Active Engine ---");
        println!("  (WS engines work without Root CA / Zero-CA)");
        println!("  [1]  cloudflare          Workers/Pages WS/HTTP+Mux");
        println!("  [2]  google_apps_script  Pool + Google Fronting");
        println!("  [3]  render              Web Service WS/HTTP+Mux");
        println!("  [4]  vercel              Edge HTTP/Batch Relay");
        println!("  [5]  netlify             Edge HTTP/Batch Relay");
        println!("  [6]  supabase            Edge HTTP/Batch Relay");
        println!("  [7]  google-cloud-run    Cloud Run WS/HTTP+Mux");
        println!("  [8]  fly-io              Container WS/HTTP+Mux");
        println!("  [9]  deno-deploy         Edge WS/HTTP");
        println!("  [10] aws-lambda          Function URL HTTP/Batch");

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

fn provider_short_name(target: ScanTarget) -> &'static str {
    match target {
        ScanTarget::Cloudflare => "CF",
        _ => target.display_name(),
    }
}

fn view_provider_scanned_ips(config: &Config, target: ScanTarget, indices: &[usize]) {
    let ips = config.scanned_pool(target);
    println!();
    println!("  --- {} Scanned Clean IPs (Pool) ---", provider_short_name(target));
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

#[allow(dead_code)]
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


fn term_width() -> usize {
    if let Ok(cols) = std::env::var("COLUMNS") {
        if let Ok(n) = cols.trim().parse::<usize>() {
            return n.clamp(50, 120);
        }
    }
    #[cfg(unix)]
    {
        use std::process::{Command, Stdio};
        if let Ok(tty) = std::fs::OpenOptions::new().read(true).open("/dev/tty") {
            if let Ok(out) = Command::new("stty")
                .arg("size")
                .stdin(Stdio::from(tty))
                .output()
            {
                if out.status.success() {
                    let txt = String::from_utf8_lossy(&out.stdout);
                    if let Some(cols_str) = txt.split_whitespace().nth(1) {
                        if let Ok(n) = cols_str.parse::<usize>() {
                            return n.clamp(50, 120);
                        }
                    }
                }
            }
        }
    }
    56
}

async fn prompt_clean_ip_provider_menu(
    config: &mut Config,
    backend: RelayBackend,
) -> Result<bool, io::Error> {
    loop {
        let provider = config.scanner_provider_for(backend);
        println!();
        println!("  --- Clean IP Provider ---");
        println!("  Current: {}", provider.as_str());
        println!("  [1] Provider: Auto (Recommended, per-URL detection)");
        println!("  [2] Provider: Cloudflare");
        println!("  [3] Provider: Google");
        println!("  [4] Provider: Fastly");
        println!("  [5] Provider: Vercel");
        println!("  [0] Back");

        let ans = prompt_line("Select provider [0-5]: ")?;
        if is_main_menu(&ans) {
            return Ok(true);
        }
        if is_back(&ans) {
            return Ok(false);
        }
        match ans.as_str() {
            "1" => {
                config.set_scanner_provider_for(backend, ScannerProvider::Auto);
                refresh_engine_url_providers(config, backend, true).await;
                return Ok(false);
            }
            "2" => {
                config.set_scanner_provider_for(backend, ScannerProvider::Cloudflare);
                return Ok(false);
            }
            "3" => {
                config.set_scanner_provider_for(backend, ScannerProvider::Google);
                return Ok(false);
            }
            "4" => {
                config.set_scanner_provider_for(backend, ScannerProvider::Fastly);
                return Ok(false);
            }
            "5" => {
                config.set_scanner_provider_for(backend, ScannerProvider::Vercel);
                return Ok(false);
            }
            _ => println!("[WARN] Invalid choice."),
        }
    }
}

fn prompt_multi_clean_ips(
    existing: &[String],
) -> Result<Result<Vec<String>, bool>, io::Error> {
    let mut current: Vec<String> = existing.to_vec();
    loop {
        let width = term_width();
        println!();
        println!("  Saved Manual Clean IPs ({} saved)", current.len());
        if current.is_empty() {
            println!("    (none)");
        } else {
            for (i, ip) in current.iter().enumerate() {
                println!("    #{}: {}", i + 1, ip);
            }
        }
        if width <= 68 {
            println!("  [1] Add IP(s)   [2] Replace All   [3] Remove #");
            println!("  [4] Clear All   [Enter/0] Done & Save");
        } else {
            println!("  [1] Add IP(s)   [2] Replace All   [3] Remove #   [4] Clear All   [Enter/0] Done & Save");
        }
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
                    print!("  Add IP #{idx} (empty Enter to finish): ");
                    io::stdout().flush()?;
                    let mut line = String::new();
                    io::stdin().read_line(&mut line)?;
                    let trimmed = line.trim();
                    if is_main_menu(trimmed) { return Ok(Err(true)); }
                    if is_back(trimmed) || trimmed.is_empty() { break; }
                    for part in split_csv(trimmed) {
                        let ip_str = part.trim().to_string();
                        if ip_str.parse::<std::net::Ipv4Addr>().is_ok() {
                            if !current.contains(&ip_str) {
                                current.push(ip_str);
                                idx += 1;
                            }
                        } else {
                            println!("  [WARN] Invalid IPv4 '{ip_str}' skipped.");
                        }
                    }
                }
            }
            "2" => {
                let mut replaced = Vec::new();
                let mut idx = 1usize;
                loop {
                    print!("  New IP #{idx} (empty Enter to finish): ");
                    io::stdout().flush()?;
                    let mut line = String::new();
                    io::stdin().read_line(&mut line)?;
                    let trimmed = line.trim();
                    if is_main_menu(trimmed) { return Ok(Err(true)); }
                    if is_back(trimmed) || trimmed.is_empty() { break; }
                    for part in split_csv(trimmed) {
                        let ip_str = part.trim().to_string();
                        if ip_str.parse::<std::net::Ipv4Addr>().is_ok() {
                            if !replaced.contains(&ip_str) {
                                replaced.push(ip_str);
                                idx += 1;
                            }
                        } else {
                            println!("  [WARN] Invalid IPv4 '{ip_str}' skipped.");
                        }
                    }
                }
                if !replaced.is_empty() {
                    current = replaced;
                }
            }
            "3" => {
                if current.is_empty() { continue; }
                print!("  Enter IP number to remove [1-{}]: ", current.len());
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
                    let ip_str = part.trim().to_string();
                    if ip_str.parse::<std::net::Ipv4Addr>().is_ok() && !current.contains(&ip_str) {
                        current.push(ip_str);
                        added = true;
                    }
                }
                if !added {
                    println!("[WARN] Invalid choice.");
                }
            }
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
    let mut current: Vec<String> = existing.to_vec();
    loop {
        println!();
        println!("  Saved Script IDs ({} saved)", current.len());
        println!("  Accepts Script ID (AKfycb...) or Web App URL");
        if current.is_empty() {
            println!("    (none)");
        } else {
            for (i, id) in current.iter().enumerate() {
                println!("    #{}: {}", i + 1, id);
            }
        }
        println!("  [1] Add ID/URL(s)  [2] Replace All");
        println!("  [3] Remove #       [4] Clear All");
        println!("  [Enter/0] Done & Save");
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
                    print!("  Add Script ID/URL #{idx} (empty Enter to finish): ");
                    io::stdout().flush()?;
                    let mut line = String::new();
                    io::stdin().read_line(&mut line)?;
                    let trimmed = line.trim();
                    if is_main_menu(trimmed) { return Ok(Err(true)); }
                    if is_back(trimmed) || trimmed.is_empty() { break; }
                    let extracted = crate::config::extract_script_ids_from_text(trimmed);
                    if extracted.is_empty() {
                        println!("  [WARN] No valid Script ID found in input.");
                    } else {
                        for id in extracted {
                            if trimmed.contains("script.google.com") {
                                println!("  [INFO] Extracted Script ID -> {id}");
                            }
                            if !current.contains(&id) {
                                current.push(id);
                                idx += 1;
                            } else {
                                println!("  [INFO] Already in list: {id}");
                            }
                        }
                    }
                }
            }
            "2" => {
                let mut replaced = Vec::new();
                let mut idx = 1usize;
                loop {
                    print!("  New Script ID/URL #{idx} (empty Enter to finish): ");
                    io::stdout().flush()?;
                    let mut line = String::new();
                    io::stdin().read_line(&mut line)?;
                    let trimmed = line.trim();
                    if is_main_menu(trimmed) { return Ok(Err(true)); }
                    if is_back(trimmed) || trimmed.is_empty() { break; }
                    for id in crate::config::extract_script_ids_from_text(trimmed) {
                        if trimmed.contains("script.google.com") {
                            println!("  [INFO] Extracted Script ID -> {id}");
                        }
                        if !replaced.contains(&id) {
                            replaced.push(id);
                            idx += 1;
                        }
                    }
                }
                if !replaced.is_empty() {
                    current = replaced;
                }
            }
            "3" => {
                if current.is_empty() { continue; }
                print!("  Enter item number to remove [1-{}]: ", current.len());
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
                let extracted = crate::config::extract_script_ids_from_text(c);
                if extracted.is_empty() {
                    println!("  [WARN] Invalid choice.");
                } else {
                    for id in extracted {
                        if !current.contains(&id) {
                            current.push(id);
                        }
                    }
                }
            }
        }
    }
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
        println!("  --- Configure {} Settings ---", backend.as_str());
        println!("  (Enter field num to edit, 0/back = return,");
        println!("   00 = Main Menu)");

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
                let mut next_num = 4usize;
                let mux_cap_num = if mux_lbl == "ON" {
                    let n = next_num;
                    println!("  [{n}] Mux Streams / Tunnel       : {}", config.mux_max_streams_label());
                    next_num += 1;
                    Some(n)
                } else {
                    None
                };
                let auth_num = next_num;
                println!("  [{auth_num}] Auth Key                   : {}", mask_secret(&auth_k));
                next_num += 1;
                let sni_num = next_num;
                println!("  [{sni_num}] Custom SNI                 : {}", if sni_val.is_empty() { "(auto)" } else { &sni_val });
                next_num += 1;
                let cip_num = next_num;
                println!("  [{cip_num}] Use Scanner Clean IPs      : {}", on_off(cip_en));
                next_num += 1;
                let provider_num = if cip_en {
                    let p_num = next_num;
                    println!("  [{p_num}] Clean IP Provider          : {}", provider.as_str());
                    next_num += 1;
                    Some(p_num)
                } else {
                    None
                };
                let manual_num = next_num;
                println!("  [{manual_num}] Clean IPs (Manual)         : {manual_len} IP(s)");
                next_num += 1;
                let group_start = next_num;
                for (t, idx_list) in &groups {
                    println!(
                        "  [{next_num}] {:<26} : {} IP(s), {} URL(s) [view]",
                        format!("{} Scanned Clean IPs", provider_short_name(*t)),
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
                    _ => {
                        if let Ok(num) = ans.parse::<usize>() {
                            if Some(num) == mux_cap_num {
                                if prompt_mux_max_streams(config)? {
                                    return Ok(true);
                                }
                            } else if num == auth_num {
                                if let Nav::Val(k) = prompt_auth_key("Auth Key", &auth_k)? {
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
                            } else if num == sni_num {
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
                            } else if num == cip_num {
                                let next = !cip_en;
                                config.set_backend_clean_ip_enabled(backend, next);
                                if next && config.scanner_provider_for(backend) == ScannerProvider::Auto {
                                    refresh_engine_url_providers(config, backend, true).await;
                                }
                            } else if Some(num) == provider_num {
                                if prompt_clean_ip_provider_menu(config, backend).await? {
                                    return Ok(true);
                                }
                            } else if num == manual_num {
                                let cur = match backend {
                                    RelayBackend::Cloudflare => config.cf_clean_ips.clone(),
                                    RelayBackend::Render => config.render_clean_ips.clone(),
                                    _ => config.active_custom().map(|c| c.clean_ips.clone()).unwrap_or_default(),
                                };
                                match prompt_multi_clean_ips(&cur)? {
                                    Ok(parsed) => match backend {
                                        RelayBackend::Cloudflare => config.cf_clean_ips = parsed,
                                        RelayBackend::Render => config.render_clean_ips = parsed,
                                        _ => {
                                            let active = config.active_custom_relay.clone();
                                            if let Some(cr) = config.custom_relays.iter_mut().find(|c| c.name == active) {
                                                cr.clean_ips = parsed;
                                            }
                                        }
                                    },
                                    Err(to_main) => if to_main { return Ok(true); } else { continue; },
                                }
                            } else if num == frag_num {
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
                            } else if num >= group_start && num < group_start + groups.len() {
                                let (t, idx_list) = &groups[num - group_start];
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
                println!("  [3] Use Scanner Clean IPs      : {}", on_off(cip_en));
                let mut next_num = 4usize;
                let provider_num = if cip_en {
                    let p_num = next_num;
                    println!("  [{p_num}] Clean IP Provider          : {}", provider.as_str());
                    next_num += 1;
                    Some(p_num)
                } else {
                    None
                };
                let manual_num = next_num;
                println!("  [{manual_num}] Clean IPs (Manual)         : {} IP(s)", config.clean_ips.len());
                next_num += 1;
                let group_start = next_num;
                for (t, idx_list) in &groups {
                    println!(
                        "  [{next_num}] {:<26} : {} IP(s), {} URL(s) [view]",
                        format!("{} Scanned Clean IPs", provider_short_name(*t)),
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
                        if let Nav::Val(k) = prompt_auth_key("Google Apps Script Auth Key", &config.google_auth_key)? {
                            config.google_auth_key = k;
                        } else { continue; }
                    }
                    "3" => {
                        let next = !cip_en;
                        config.set_backend_clean_ip_enabled(RelayBackend::Google, next);
                        if next && config.scanner_provider_for(RelayBackend::Google) == ScannerProvider::Auto {
                            refresh_engine_url_providers(config, RelayBackend::Google, true).await;
                        }
                    }
                    _ => {
                        if let Ok(num) = ans.parse::<usize>() {
                            if Some(num) == provider_num {
                                if prompt_clean_ip_provider_menu(config, RelayBackend::Google).await? {
                                    return Ok(true);
                                }
                            } else if num == manual_num {
                                match prompt_multi_clean_ips(&config.clean_ips)? {
                                    Ok(parsed) => config.clean_ips = parsed,
                                    Err(to_main) => if to_main { return Ok(true); } else { continue; },
                                }
                            } else if num == sni_num {
                                if let Nav::Val(snis) = prompt_nav("SNI Pool (comma-separated)", &config.sni_pool.join(", "))? {
                                    let parsed = split_csv(&snis);
                                    if !parsed.is_empty() { config.sni_pool = parsed; }
                                } else { continue; }
                            } else if num >= group_start && num < group_start + groups.len() {
                                let (t, idx_list) = &groups[num - group_start];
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
                println!("  [4] Use Scanner Clean IPs      : {}", on_off(cip_en));
                let mut next_num = 5usize;
                let provider_num = if cip_en {
                    let p_num = next_num;
                    println!("  [{p_num}] Clean IP Provider          : {}", provider.as_str());
                    next_num += 1;
                    Some(p_num)
                } else {
                    None
                };
                let manual_num = next_num;
                println!("  [{manual_num}] Clean IPs (Manual)         : {manual_len} IP(s)");
                next_num += 1;
                let group_start = next_num;
                for (t, idx_list) in &groups {
                    println!(
                        "  [{next_num}] {:<26} : {} IP(s), {} URL(s) [view]",
                        format!("{} Scanned Clean IPs", provider_short_name(*t)),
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
                        if let Nav::Val(k) = prompt_auth_key("Auth Key", &auth_k)? {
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
                        let next = !cip_en;
                        config.set_backend_clean_ip_enabled(backend, next);
                        if next && config.scanner_provider_for(backend) == ScannerProvider::Auto {
                            refresh_engine_url_providers(config, backend, true).await;
                        }
                    }
                    _ => {
                        if let Ok(num) = ans.parse::<usize>() {
                            if Some(num) == provider_num {
                                if prompt_clean_ip_provider_menu(config, backend).await? {
                                    return Ok(true);
                                }
                            } else if num == manual_num {
                                let cur = match backend {
                                    RelayBackend::Vercel => config.vercel_clean_ips.clone(),
                                    RelayBackend::Netlify => config.netlify_clean_ips.clone(),
                                    _ => config.supabase_clean_ips.clone(),
                                };
                                match prompt_multi_clean_ips(&cur)? {
                                    Ok(parsed) => match backend {
                                        RelayBackend::Vercel => config.vercel_clean_ips = parsed,
                                        RelayBackend::Netlify => config.netlify_clean_ips = parsed,
                                        _ => config.supabase_clean_ips = parsed,
                                    },
                                    Err(to_main) => if to_main { return Ok(true); } else { continue; },
                                }
                            } else if num == frag_num {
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
                            } else if num >= group_start && num < group_start + groups.len() {
                                let (t, idx_list) = &groups[num - group_start];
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
        println!("  [9] Saved Clean IP Count  : {}", config.clean_ip_count.max(1));
        println!("  [10] Auto-Block Bad IPs   : {}", on_off(config.auto_block_bad_ips));
        let mux_opt = if config.auto_block_bad_ips {
            println!("  [11] Bad IP Fail Threshold: {}", config.bad_ip_fail_threshold.max(1));
            12usize
        } else {
            11usize
        };
        println!("  [{mux_opt}] Mux Streams / Tunnel : {}", config.mux_max_streams_label());
        println!("  [0] Back to Main Menu");

        let max_opt = mux_opt;
        let ans = prompt_line(&format!("Select option [0-{max_opt}]: "))?;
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
                println!();
                println!("  --- Log Level ---");
                println!("  Current: {}", config.log_level);
                println!("  [1] error");
                println!("  [2] warn");
                println!("  [3] info (default)");
                println!("  [4] debug");
                println!("  [5] trace");
                println!("  [0] Back");
                let lv = prompt_line("Select [0-5]: ")?;
                if is_main_menu(&lv) { return Ok(true); }
                if is_back(&lv) { continue; }
                match lv.as_str() {
                    "1" => config.log_level = "error".to_string(),
                    "2" => config.log_level = "warn".to_string(),
                    "3" => config.log_level = "info".to_string(),
                    "4" => config.log_level = "debug".to_string(),
                    "5" => config.log_level = "trace".to_string(),
                    _ => {
                        println!("[WARN] Invalid choice.");
                        continue;
                    }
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
            "9" => match prompt_nav("Saved Clean IP Count (1-30)", &config.clean_ip_count.max(1).to_string())? {
                Nav::Val(v) => {
                    if let Ok(n) = v.trim().parse::<usize>() {
                        if (1..=30).contains(&n) {
                            config.clean_ip_count = n;
                        } else {
                            println!("[WARN] Enter a number from 1 to 30.");
                            continue;
                        }
                    } else {
                        println!("[WARN] Invalid number.");
                        continue;
                    }
                }
                Nav::Back => continue,
                Nav::MainMenu => return Ok(true),
            },
            "10" => {
                config.auto_block_bad_ips = !config.auto_block_bad_ips;
                println!(
                    "[OK] Auto-Block Bad IPs -> {} (runtime only, saved config untouched).",
                    on_off(config.auto_block_bad_ips)
                );
            }
            "11" if config.auto_block_bad_ips => {
                match prompt_nav(
                    "Bad IP Fail Threshold (1-20)",
                    &config.bad_ip_fail_threshold.max(1).to_string(),
                )? {
                    Nav::Val(v) => {
                        if let Ok(n) = v.trim().parse::<u32>() {
                            if (1..=20).contains(&n) {
                                config.bad_ip_fail_threshold = n;
                            } else {
                                println!("[WARN] Enter a number from 1 to 20.");
                                continue;
                            }
                        } else {
                            println!("[WARN] Invalid number.");
                            continue;
                        }
                    }
                    Nav::Back => continue,
                    Nav::MainMenu => return Ok(true),
                }
            }
            other => {
                if other.parse::<usize>().ok() == Some(mux_opt) {
                    if prompt_mux_max_streams(config)? {
                        return Ok(true);
                    }
                } else {
                    println!("[WARN] Invalid choice.");
                    continue;
                }
            }
        }
        config.save(config_path)?;
        println!("[OK] Saved.");
    }
}

fn prompt_mux_max_streams(config: &mut Config) -> Result<bool, io::Error> {
    loop {
        println!();
        println!("  --- Mux Streams per Tunnel ---");
        println!("  Current: {}", config.mux_max_streams_label());
        println!("  [1] Auto (CF: 5, Render/VPS: 16)");
        println!("  [2] 2 streams / tunnel");
        println!("  [3] 3 streams / tunnel");
        println!("  [4] 4 streams / tunnel");
        println!("  [5] 5 streams / tunnel (CF max)");
        println!("  [6] Custom Cap (6-128 for VPS)");
        println!("  [0] Back");
        let ans = prompt_line("Select [0-6]: ")?;
        if is_main_menu(&ans) {
            return Ok(true);
        }
        if is_back(&ans) {
            return Ok(false);
        }
        match ans.as_str() {
            "1" => {
                config.mux_max_streams = 0;
                return Ok(false);
            }
            "2" => {
                config.mux_max_streams = 2;
                return Ok(false);
            }
            "3" => {
                config.mux_max_streams = 3;
                return Ok(false);
            }
            "4" => {
                config.mux_max_streams = 4;
                return Ok(false);
            }
            "5" => {
                config.mux_max_streams = 5;
                return Ok(false);
            }
            "6" => {
                let def = if config.mux_max_streams >= 6 {
                    config.mux_max_streams.to_string()
                } else {
                    "16".to_string()
                };
                match prompt_nav("Custom Mux Cap (1-128)", &def)? {
                    Nav::Val(v) => {
                        if let Ok(n) = v.trim().parse::<usize>() {
                            if (1..=128).contains(&n) {
                                config.mux_max_streams = n;
                                return Ok(false);
                            }
                        }
                        println!("[WARN] Enter a number from 1 to 128.");
                    }
                    Nav::Back => continue,
                    Nav::MainMenu => return Ok(true),
                }
            }
            _ => println!("[WARN] Invalid choice."),
        }
    }
}

fn menu_reset_settings(
    config: &mut Config,
    config_path: &str,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    println!();
    println!("--- Reset Settings ---");
    println!("  [1] Reset Network, Ports & Logs (Keep Relays & Keys)");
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
                config.clean_ip_count = def.clean_ip_count;
                config.auto_block_bad_ips = def.auto_block_bad_ips;
                config.bad_ip_fail_threshold = def.bad_ip_fail_threshold;
                config.mux_max_streams = def.mux_max_streams;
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
    println!("    [3] standard (500 IPs — Ctrl+S/s: stop & save)");
    println!("    [4] deep     (1000 IPs — Ctrl+S/s: stop & save)");
    println!("    [5] bathyal  (1500 IPs — Ctrl+S/s: stop & save)");
    println!("    [6] abyssal  (continuous — Ctrl+S/s: stop & save)");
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
        println!("  --- Tools (IP Scanner & HTTPS CA) ---");
        println!("  [1] Scan Clean IPs & Save (CF/Google/Fastly/Vercel)");
        println!("  [2] Check / Repair / Reinstall HTTPS Root CA");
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
                    let save_limit = config.clean_ip_count.max(1);
                    for (i, r) in results.iter().take(save_limit).enumerate() {
                        println!("  #{} {:<15} | Colo: {:<4} | Avg: {}ms | Jitter: {}ms", i + 1, r.ip, r.colo, r.total_ms, r.jitter_ms);
                    }
                    let top: Vec<String> = if mode == ScanMode::Abyssal {
                        results.iter().map(|r| r.ip.clone()).collect()
                    } else {
                        results.iter().take(save_limit).map(|r| r.ip.clone()).collect()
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
                #[cfg(target_os = "android")]
                {
                    match ca.try_export_android_ca() {
                        Ok(dest) => ca.print_android_ca_guide(Some(&dest), None),
                        Err(err) => {
                            ca.print_android_ca_guide(None, Some(&err.to_string()));
                            let ans = prompt_line("  Run 'termux-setup-storage' now to grant access? [y/N]: ")?;
                            if matches!(ans.to_lowercase().as_str(), "y" | "yes") {
                                let _ = std::process::Command::new("termux-setup-storage").status();
                                match ca.try_export_android_ca() {
                                    Ok(dest) => println!("  [OK] Copied to: {}", dest.display()),
                                    Err(e2) => println!("  [WARN] Still could not copy: {e2}"),
                                }
                            }
                        }
                    }
                }
                #[cfg(not(target_os = "android"))]
                {
                    if ca.is_trusted_by_os() {
                        println!("  [OK] Exact Root CA thumbprint is trusted in OS store.");
                        match prompt_nav("Force clean reinstall anyway? [y/n]", "n")? {
                            Nav::Val(f) if matches!(f.to_lowercase().as_str(), "y" | "yes") => {
                                if ca.install_to_os_store()? {
                                    println!("  [OK] Root CA reinstalled cleanly.");
                                }
                            }
                            Nav::MainMenu => return Ok(true),
                            _ => {}
                        }
                    } else {
                        println!("  [INFO] Root CA not trusted yet. Installing...");
                        if ca.install_to_os_store()? {
                            println!("  [OK] Local CA installed. Restart your browser.");
                        } else {
                            println!("  [WARN] CA installation was declined or failed.");
                        }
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
    println!("  ==============================================");
    println!("   frontmux-relay v{APP_VERSION} - Setup Guide");
    println!("  ==============================================");
    println!("  1. QUICK PROXY SETUP:");
    println!("     * Mixed port 127.0.0.1:8085 auto-detects");
    println!("       HTTP, HTTPS, and SOCKS5 on one port.");
    println!("     * Pick an engine in [2], then set URLs");
    println!("       and AUTH_KEY in [4] (or [3] for VPS).");
    println!();
    println!("  2. ZERO-CA WEBSOCKET RELAYS (No CA Needed):");
    println!("     * Cloudflare, Render, VPS, Cloud Run,");
    println!("       Fly.io, and Deno Deploy.");
    println!("     * End-to-end TLS with no MITM decryption.");
    println!("     * WS Mux keeps persistent tunnels open.");
    println!();
    println!("  3. HTTP / BATCH RELAYS (1 Root CA For All):");
    println!("     * Google Apps Script, Vercel, Netlify,");
    println!("       Supabase, and AWS Lambda.");
    println!("     * Install '{CA_COMMON_NAME}' once");
    println!("       via [6] -> [2], then restart browser.");
    println!("     * Android VPN (NekoBox/v2rayNG): turn ON");
    println!("       FakeDNS/Virtual DNS & bypass Termux.");
    println!();
    println!("  4. CLEAN IPs & SCANNER:");
    println!("     * Manual Clean IPs always stay active.");
    println!("     * Scanner pools (CF/Google/Fastly/Vercel)");
    println!("       auto-match each URL's CDN provider.");
    println!("     * Modes: Blink(100) -> Quick(200) ->");
    println!("       Standard(500) -> Deep(1000) ->");
    println!("       Bathyal(1500) -> Abyssal (Ctrl+S).");
    println!();
    println!("  5. BYPASSING ISP FILTERING:");
    println!("     * Attach a custom domain to your relay.");
    println!("     * Turn ON TLS Fragmentation if throttled.");
    println!("     * Use Log Level 'debug'/'trace' in [5].");
    println!();
    println!("  Repo   : github.com/onmux/frontmux-relay");
    println!("  Relays : .../frontmux-relay/tree/main/relays");
    println!("  ==============================================");
    pause();
}

fn menu_about() {
    println!();
    println!("  ==============================================");
    println!("   About frontmux-relay v{APP_VERSION}");
    println!("  ==============================================");
    println!("   Multi-Backend Fronting, WS Mux &");
    println!("   TLS Fragmentation");
    println!("   Local Proxy: 127.0.0.1:8085 (HTTP/SOCKS5)");
    println!("   Repo   : github.com/onmux/frontmux-relay");
    println!("   Relays : .../tree/main/relays");
    println!("  ==============================================");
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
