use crate::scanner::ScanTarget;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::path::Path;

pub const MAX_SCRIPT_IDS: usize = 100;

/// Selects which upstream relay infrastructure handles proxied traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RelayBackend {
    /// Google Apps Script relay (HTTP/HTTPS MITM + Direct Google Domain Fronting).
    #[serde(rename = "google_apps_script", alias = "google", alias = "apps_script", alias = "gas")]
    Google,
    /// Cloudflare Workers / Pages relay (supports raw TCP-over-WebSocket without MITM/CA).
    Cloudflare,
    /// Vercel Serverless Functions relay (HTTP/Batch JSON relay over HTTPS).
    Vercel,
    /// Netlify Edge Functions relay (HTTP/Batch JSON relay over HTTPS).
    Netlify,
    /// Render Web Service relay (supports WebSocket raw TCP and HTTP/Batch JSON).
    Render,
    /// Supabase Edge Functions relay (HTTP/Batch JSON relay over HTTPS).
    Supabase,
    /// User-defined custom relay profile from `custom_relays`.
    Custom,
}

impl RelayBackend {
    pub fn from_str(s: &str) -> Result<Self, String> {
        match s.trim().to_lowercase().as_str() {
            "google" | "apps_script" | "google_apps_script" | "gas" => Ok(Self::Google),
            "cloudflare" | "cf" | "pages" | "worker" => Ok(Self::Cloudflare),
            "vercel" | "vercel-serverless" => Ok(Self::Vercel),
            "netlify" | "netlify-edge" => Ok(Self::Netlify),
            "render" | "render-ws" => Ok(Self::Render),
            "supabase" | "supabase-edge" => Ok(Self::Supabase),
            "custom" => Ok(Self::Custom),
            other => Err(format!(
                "Invalid relay_backend '{other}'. Use: google_apps_script, cloudflare, vercel, netlify, render, supabase, or custom"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Google => "google_apps_script",
            Self::Cloudflare => "cloudflare",
            Self::Vercel => "vercel",
            Self::Netlify => "netlify",
            Self::Render => "render",
            Self::Supabase => "supabase",
            Self::Custom => "custom",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ScannerProvider {
    #[default]
    Auto,
    Cloudflare,
    Google,
    Fastly,
    Vercel,
}

impl ScannerProvider {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Cloudflare => "cloudflare",
            Self::Google => "google",
            Self::Fastly => "fastly",
            Self::Vercel => "vercel",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s.trim().to_lowercase().as_str() {
            "cloudflare" | "cf" | "2" => Self::Cloudflare,
            "google" | "gfe" | "3" => Self::Google,
            "fastly" | "4" => Self::Fastly,
            "vercel" | "5" => Self::Vercel,
            _ => Self::Auto,
        }
    }

    pub fn as_target(&self) -> Option<ScanTarget> {
        match self {
            Self::Auto => None,
            Self::Cloudflare => Some(ScanTarget::Cloudflare),
            Self::Google => Some(ScanTarget::Google),
            Self::Fastly => Some(ScanTarget::Fastly),
            Self::Vercel => Some(ScanTarget::Vercel),
        }
    }
}

/// Transport mode used when `relay_backend` is set to `Cloudflare`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CfTransport {
    /// Raw TCP passthrough over WebSocket (no MITM, no CA certificate required).
    Websocket,
    /// HTTP/Batch JSON relay mode over HTTPS.
    Http,
}

impl CfTransport {
    pub fn from_str(s: &str) -> Result<Self, String> {
        match s.trim().to_lowercase().as_str() {
            "websocket" | "ws" => Ok(Self::Websocket),
            "http" => Ok(Self::Http),
            other => Err(format!(
                "Invalid cf_transport '{other}'. Use: websocket or http"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Websocket => "websocket",
            Self::Http => "http",
        }
    }
}

/// Defines which local proxy protocol(s) the listener accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyMode {
    /// Single port that auto-detects both HTTP/HTTPS and SOCKS5 clients.
    Mixed,
    /// Only accepts HTTP and HTTPS CONNECT requests on the main port.
    Http,
    /// Only accepts SOCKS5 requests on the main port.
    Socks5,
    /// Runs HTTP/HTTPS on `port` and SOCKS5 on a separate `socks_port`.
    Dual,
}

impl ProxyMode {
    pub fn from_str(s: &str) -> Result<Self, String> {
        match s.trim().to_lowercase().as_str() {
            "mixed" => Ok(Self::Mixed),
            "http" => Ok(Self::Http),
            "socks" | "socks5" => Ok(Self::Socks5),
            "dual" => Ok(Self::Dual),
            other => Err(format!(
                "Invalid proxy_mode '{other}'. Use: mixed, http, socks5, or dual"
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Mixed => "mixed",
            Self::Http => "http",
            Self::Socks5 => "socks5",
            Self::Dual => "dual",
        }
    }
}

/// Advanced randomized TLS ClientHello fragmentation settings for DPI evasion.
#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
pub struct TlsFragmentConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_frag_min_len")]
    pub min_len: usize,
    #[serde(default = "default_frag_max_len")]
    pub max_len: usize,
    #[serde(default = "default_frag_min_delay")]
    pub min_delay_ms: u64,
    #[serde(default = "default_frag_max_delay")]
    pub max_delay_ms: u64,
}

impl Default for TlsFragmentConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min_len: default_frag_min_len(),
            max_len: default_frag_max_len(),
            min_delay_ms: default_frag_min_delay(),
            max_delay_ms: default_frag_max_delay(),
        }
    }
}

fn default_frag_min_len() -> usize {
    10
}

fn default_frag_max_len() -> usize {
    32
}

fn default_frag_min_delay() -> u64 {
    2
}

fn default_frag_max_delay() -> u64 {
    8
}

/// A user-defined custom relay profile (supports unlimited saved entries in config.json).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CustomRelayConfig {
    pub name: String,
    #[serde(default = "default_cf_transport")]
    pub protocol: CfTransport,
    #[serde(default)]
    pub ws_mux: bool,
    pub url: String,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub sni: String,
    #[serde(default)]
    pub auth_key: String,
    #[serde(default)]
    pub clean_ip_enabled: bool,
    #[serde(default)]
    pub scanner_provider: ScannerProvider,
    #[serde(default)]
    pub clean_ips: Vec<String>,
    #[serde(default)]
    pub scanned_clean_ips: Vec<String>,
    #[serde(default)]
    pub fragment: TlsFragmentConfig,
}

impl CustomRelayConfig {
    pub fn all_urls(&self) -> Vec<String> {
        merge_url_pool(&self.url, &self.urls, RelayBackend::Custom)
    }

    pub fn host_and_path(&self) -> Result<(String, String), String> {
        let urls = self.all_urls();
        let first = urls.first().map(|s| s.as_str()).unwrap_or(&self.url);
        parse_endpoint_url(first, "/")
    }

    pub fn effective_sni(&self) -> Result<String, String> {
        let custom = self.sni.trim();
        if !custom.is_empty() {
            return Ok(custom.to_string());
        }
        let (host, _) = self.host_and_path()?;
        Ok(host)
    }

    pub fn effective_ws_mux(&self) -> bool {
        self.protocol == CfTransport::Websocket && self.ws_mux
    }

    pub fn effective_clean_ips(&self) -> Vec<String> {
        let scanned = if self.clean_ip_enabled { &self.scanned_clean_ips[..] } else { &[] };
        merge_ip_lists(&self.clean_ips, scanned)
    }

    pub fn set_clean_ip_enabled(&mut self, enabled: bool) {
        self.clean_ip_enabled = enabled;
        if !enabled {
            self.scanned_clean_ips.clear();
        }
    }
}

pub fn normalize_backend_url(raw: &str, backend: RelayBackend) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    let with_scheme = if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };

    let (scheme, rest) = if let Some(r) = with_scheme.strip_prefix("https://") {
        ("https://", r)
    } else if let Some(r) = with_scheme.strip_prefix("http://") {
        ("http://", r)
    } else {
        ("https://", with_scheme.as_str())
    };

    let (host, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/')),
        None => (rest, ""),
    };

    match backend {
        RelayBackend::Supabase => {
            if path.is_empty() || path == "/api/relay" {
                format!("{scheme}{host}/functions/v1/frontmux-relay")
            } else {
                format!("{scheme}{host}{path}")
            }
        }
        RelayBackend::Vercel | RelayBackend::Netlify => {
            if path.is_empty() {
                format!("{scheme}{host}/api/relay")
            } else {
                format!("{scheme}{host}{path}")
            }
        }
        _ => {
            if path.is_empty() {
                format!("{scheme}{host}")
            } else {
                format!("{scheme}{host}{path}")
            }
        }
    }
}

pub fn merge_url_pool(primary: &str, extra: &[String], backend: RelayBackend) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in std::iter::once(primary).chain(extra.iter().map(|s| s.as_str())) {
        let norm = normalize_backend_url(raw, backend);
        if norm.is_empty() {
            continue;
        }
        if seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    out
}

pub fn parse_url_for_backend(raw: &str, backend: RelayBackend) -> Result<(String, String), String> {
    let norm = normalize_backend_url(raw, backend);
    let default_path = match backend {
        RelayBackend::Supabase => "/functions/v1/frontmux-relay",
        RelayBackend::Vercel | RelayBackend::Netlify => "/api/relay",
        _ => "/",
    };
    parse_endpoint_url(&norm, default_path)
}

fn parse_endpoint_url(raw: &str, default_path: &str) -> Result<(String, String), String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);

    if without_scheme.is_empty() {
        return Err("Relay URL is empty".to_string());
    }

    let (host, path) = match without_scheme.find('/') {
        Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
        None => (without_scheme, default_path),
    };
    Ok((host.to_string(), path.to_string()))
}

/// Application settings loaded from config.json and optional CLI overrides.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Config {
    #[serde(default = "default_relay_backend")]
    pub relay_backend: RelayBackend,

    #[serde(default)]
    pub script_id: Option<Value>,
    #[serde(default)]
    pub script_ids: Option<Value>,
    #[serde(default)]
    pub auth_key: String,
    #[serde(default)]
    pub google_auth_key: String,
    #[serde(default)]
    pub cf_auth_key: String,
    #[serde(default)]
    pub vercel_auth_key: String,
    #[serde(default)]
    pub netlify_auth_key: String,
    #[serde(default)]
    pub render_auth_key: String,
    #[serde(default)]
    pub supabase_auth_key: String,

    /// Cloudflare Pages/Worker URL or attached Custom Domain (e.g. https://cdn.example.com).
    #[serde(default)]
    pub cf_worker_url: String,
    #[serde(default)]
    pub cf_worker_urls: Vec<String>,
    /// Optional explicit TLS SNI override for Cloudflare connections (defaults to cf_worker_url host).
    #[serde(default)]
    pub cf_sni: String,
    /// Manual clean Cloudflare edge IPs to bypass DNS poisoning.
    #[serde(default)]
    pub cf_clean_ips: Vec<String>,
    /// Auto-scanned clean Cloudflare edge IPs (cleared when Clean IP is turned off).
    #[serde(default)]
    pub cf_scanned_clean_ips: Vec<String>,
    /// Transport mode for Cloudflare backend: websocket (default) or http.
    #[serde(default = "default_cf_transport")]
    pub cf_transport: CfTransport,
    /// Enable WebSocket Multiplexing (keep 1-2 persistent WS tunnels for all streams).
    #[serde(default = "default_true")]
    pub cf_ws_mux: bool,
    /// Randomized TLS ClientHello fragmentation settings.
    #[serde(default)]
    pub cf_fragment: TlsFragmentConfig,

    /// Vercel Serverless Function URL (e.g. https://my-app.vercel.app/api/relay).
    #[serde(default)]
    pub vercel_url: String,
    #[serde(default)]
    pub vercel_urls: Vec<String>,
    /// Optional explicit TLS SNI override for Vercel connections (defaults to vercel_url host).
    #[serde(default)]
    pub vercel_sni: String,
    /// Optional clean Vercel edge IPs to bypass DNS poisoning.
    #[serde(default)]
    pub vercel_clean_ips: Vec<String>,
    #[serde(default)]
    pub vercel_scanned_clean_ips: Vec<String>,
    /// Randomized TLS ClientHello fragmentation settings for Vercel connections.
    #[serde(default)]
    pub vercel_fragment: TlsFragmentConfig,

    /// Netlify Edge Function URL (e.g. https://your-site.netlify.app/api/relay).
    #[serde(default)]
    pub netlify_url: String,
    #[serde(default)]
    pub netlify_urls: Vec<String>,
    /// Optional explicit TLS SNI override for Netlify connections (defaults to netlify_url host).
    #[serde(default)]
    pub netlify_sni: String,
    /// Optional clean Netlify edge IPs to bypass DNS poisoning.
    #[serde(default)]
    pub netlify_clean_ips: Vec<String>,
    #[serde(default)]
    pub netlify_scanned_clean_ips: Vec<String>,
    /// Randomized TLS ClientHello fragmentation settings for Netlify connections.
    #[serde(default)]
    pub netlify_fragment: TlsFragmentConfig,

    /// Render Web Service URL (e.g. https://your-service.onrender.com).
    #[serde(default)]
    pub render_url: String,
    #[serde(default)]
    pub render_urls: Vec<String>,
    /// Optional explicit TLS SNI override for Render connections.
    #[serde(default)]
    pub render_sni: String,
    /// Optional clean edge IPs for Render connections.
    #[serde(default)]
    pub render_clean_ips: Vec<String>,
    #[serde(default)]
    pub render_scanned_clean_ips: Vec<String>,
    /// Transport mode for Render backend: websocket (default) or http.
    #[serde(default = "default_cf_transport")]
    pub render_transport: CfTransport,
    /// Enable WebSocket Multiplexing on Render when in websocket mode.
    #[serde(default)]
    pub render_ws_mux: bool,
    /// Randomized TLS ClientHello fragmentation settings for Render connections.
    #[serde(default)]
    pub render_fragment: TlsFragmentConfig,

    /// Supabase Edge Function URL (e.g. https://your-ref.supabase.co/functions/v1/frontmux-relay).
    #[serde(default)]
    pub supabase_url: String,
    #[serde(default)]
    pub supabase_urls: Vec<String>,
    /// Optional explicit TLS SNI override for Supabase connections.
    #[serde(default)]
    pub supabase_sni: String,
    /// Optional clean edge IPs for Supabase connections.
    #[serde(default)]
    pub supabase_clean_ips: Vec<String>,
    #[serde(default)]
    pub supabase_scanned_clean_ips: Vec<String>,
    /// Randomized TLS ClientHello fragmentation settings for Supabase connections.
    #[serde(default)]
    pub supabase_fragment: TlsFragmentConfig,

    /// Name of the active profile in `custom_relays` when `relay_backend` is `custom`.
    #[serde(default)]
    pub active_custom_relay: String,
    /// List of user-defined custom relay profiles.
    #[serde(default)]
    pub custom_relays: Vec<CustomRelayConfig>,

    #[serde(default = "default_proxy_mode")]
    pub proxy_mode: ProxyMode,
    #[serde(default = "default_bind_host")]
    pub bind_host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_socks_port")]
    pub socks_port: u16,

    /// Clean Google edge IPs used for direct TLS connections.
    #[serde(default)]
    pub clean_ips: Vec<String>,
    #[serde(default)]
    pub scanned_clean_ips: Vec<String>,
    /// SNI hostnames used during TLS handshakes when Google Domain Fronting is active.
    #[serde(default = "default_sni_pool")]
    pub sni_pool: Vec<String>,
    /// Google-owned domains tunneled directly via Clean IP + SNI without Apps Script quota.
    #[serde(default = "default_direct_domains")]
    pub direct_domains: Vec<String>,
    /// Domains forwarded as raw TCP passthrough without MITM or relay (e.g. googlevideo.com).
    #[serde(default = "default_passthrough_hosts")]
    pub passthrough_hosts: Vec<String>,
    /// Optional TLS ClientHello fragmentation for passthrough_hosts.
    #[serde(default = "default_passthrough_fragment")]
    pub passthrough_fragment: TlsFragmentConfig,
    /// Optional custom IPv4 CIDR ranges for --scan-ip.
    #[serde(default)]
    pub scan_cidrs: Vec<String>,

    #[serde(default = "default_ca_dir")]
    pub ca_dir: String,
    #[serde(default = "default_batch_window_ms")]
    pub batch_window_ms: u64,
    #[serde(default = "default_max_batch_size")]
    pub max_batch_size: usize,
    #[serde(default = "default_request_timeout_secs")]
    pub request_timeout_secs: u64,
    #[serde(default = "default_daily_quota_per_script")]
    pub daily_quota_per_script: u64,
    #[serde(default = "default_follow_redirects")]
    pub follow_redirects: bool,
    #[serde(default = "default_log_level")]
    pub log_level: String,

    /// When true, reuse saved Clean IPs; when false, auto-scan fresh Clean IPs on every start.
    #[serde(default = "default_true")]
    pub clean_ip_cache: bool,
    #[serde(default = "default_true")]
    pub google_clean_ip_enabled: bool,
    #[serde(default = "default_true")]
    pub cf_clean_ip_enabled: bool,
    #[serde(default)]
    pub vercel_clean_ip_enabled: bool,
    #[serde(default)]
    pub netlify_clean_ip_enabled: bool,
    #[serde(default)]
    pub render_clean_ip_enabled: bool,
    #[serde(default)]
    pub supabase_clean_ip_enabled: bool,

    #[serde(default)]
    pub fastly_scanned_clean_ips: Vec<String>,
    #[serde(default)]
    pub cf_scanner_provider: ScannerProvider,
    #[serde(default)]
    pub google_scanner_provider: ScannerProvider,
    #[serde(default)]
    pub vercel_scanner_provider: ScannerProvider,
    #[serde(default)]
    pub netlify_scanner_provider: ScannerProvider,
    #[serde(default)]
    pub render_scanner_provider: ScannerProvider,
    #[serde(default)]
    pub supabase_scanner_provider: ScannerProvider,
    #[serde(default)]
    pub url_provider_cache: HashMap<String, Vec<String>>,

    /// Automatically block bad Clean/Manual IPs in memory after N consecutive failures.
    #[serde(default = "default_true")]
    pub auto_block_bad_ips: bool,
    /// Number of consecutive failures before a Clean/Manual IP is blocked for the session.
    #[serde(default = "default_bad_ip_fail_threshold")]
    pub bad_ip_fail_threshold: u32,
    /// Maximum number of Clean IPs to keep & save from the scanner.
    #[serde(default = "default_clean_ip_count")]
    pub clean_ip_count: usize,
    /// Max concurrent streams per Mux WebSocket tunnel (0 = Auto: CF 5, Render/Custom 16; 1..=128 = custom cap).
    #[serde(default)]
    pub mux_max_streams: usize,
}

fn default_bad_ip_fail_threshold() -> u32 {
    3
}

fn default_clean_ip_count() -> usize {
    5
}

fn default_true() -> bool {
    true
}

fn default_relay_backend() -> RelayBackend {
    RelayBackend::Google
}

fn default_cf_transport() -> CfTransport {
    CfTransport::Websocket
}

fn default_proxy_mode() -> ProxyMode {
    ProxyMode::Mixed
}

fn default_bind_host() -> String {
    "127.0.0.1".to_string()
}

fn default_port() -> u16 {
    8085
}

fn default_socks_port() -> u16 {
    8086
}

fn default_sni_pool() -> Vec<String> {
    vec![
        "www.google.com".to_string(),
        "dl.google.com".to_string(),
        "fonts.googleapis.com".to_string(),
        "ajax.googleapis.com".to_string(),
        "www.gstatic.com".to_string(),
    ]
}

fn default_direct_domains() -> Vec<String> {
    vec![
        "google.com".to_string(),
        "youtube.com".to_string(),
        "youtu.be".to_string(),
        "ytimg.com".to_string(),
        "gstatic.com".to_string(),
        "googleapis.com".to_string(),
        "googleusercontent.com".to_string(),
        "ggpht.com".to_string(),
        "gmail.com".to_string(),
    ]
}

fn default_passthrough_hosts() -> Vec<String> {
    Vec::new()
}

fn default_passthrough_fragment() -> TlsFragmentConfig {
    TlsFragmentConfig {
        enabled: true,
        min_len: 10,
        max_len: 30,
        min_delay_ms: 2,
        max_delay_ms: 6,
    }
}

fn default_ca_dir() -> String {
    "ca".to_string()
}

fn default_batch_window_ms() -> u64 {
    20
}

fn default_max_batch_size() -> usize {
    12
}

fn default_request_timeout_secs() -> u64 {
    30
}

fn default_daily_quota_per_script() -> u64 {
    20_000
}

fn default_follow_redirects() -> bool {
    true
}

fn default_log_level() -> String {
    "info".to_string()
}

impl Default for Config {
    fn default() -> Self {
        Self {
            relay_backend: RelayBackend::Cloudflare,
            script_id: None,
            script_ids: Some(Value::Array(vec![])),
            auth_key: "CHANGE_ME_AUTH_KEY".to_string(),
            google_auth_key: "CHANGE_ME_AUTH_KEY".to_string(),
            cf_auth_key: "CHANGE_ME_AUTH_KEY".to_string(),
            vercel_auth_key: "CHANGE_ME_AUTH_KEY".to_string(),
            netlify_auth_key: "CHANGE_ME_AUTH_KEY".to_string(),
            render_auth_key: "CHANGE_ME_AUTH_KEY".to_string(),
            supabase_auth_key: "CHANGE_ME_AUTH_KEY".to_string(),
            cf_worker_url: String::new(),
            cf_worker_urls: vec![],
            cf_sni: String::new(),
            cf_clean_ips: vec![],
            cf_scanned_clean_ips: vec![],
            cf_transport: CfTransport::Websocket,
            cf_ws_mux: false,
            cf_fragment: TlsFragmentConfig {
                enabled: true,
                min_len: 3,
                max_len: 10,
                min_delay_ms: 5,
                max_delay_ms: 15,
            },
            vercel_url: String::new(),
            vercel_urls: vec![],
            vercel_sni: String::new(),
            vercel_clean_ips: vec![],
            vercel_scanned_clean_ips: vec![],
            vercel_fragment: TlsFragmentConfig::default(),
            netlify_url: String::new(),
            netlify_urls: vec![],
            netlify_sni: String::new(),
            netlify_clean_ips: vec![],
            netlify_scanned_clean_ips: vec![],
            netlify_fragment: TlsFragmentConfig::default(),
            render_url: String::new(),
            render_urls: vec![],
            render_sni: String::new(),
            render_clean_ips: vec![],
            render_scanned_clean_ips: vec![],
            render_transport: CfTransport::Websocket,
            render_ws_mux: false,
            render_fragment: TlsFragmentConfig::default(),
            supabase_url: String::new(),
            supabase_urls: vec![],
            supabase_sni: String::new(),
            supabase_clean_ips: vec![],
            supabase_scanned_clean_ips: vec![],
            supabase_fragment: TlsFragmentConfig::default(),
            active_custom_relay: String::new(),
            custom_relays: vec![],
            proxy_mode: ProxyMode::Mixed,
            bind_host: default_bind_host(),
            port: default_port(),
            socks_port: default_socks_port(),
            clean_ips: vec![],
            scanned_clean_ips: vec![],
            sni_pool: default_sni_pool(),
            direct_domains: default_direct_domains(),
            passthrough_hosts: default_passthrough_hosts(),
            passthrough_fragment: default_passthrough_fragment(),
            scan_cidrs: vec![],
            ca_dir: default_ca_dir(),
            batch_window_ms: default_batch_window_ms(),
            max_batch_size: default_max_batch_size(),
            request_timeout_secs: default_request_timeout_secs(),
            daily_quota_per_script: default_daily_quota_per_script(),
            follow_redirects: default_follow_redirects(),
            log_level: default_log_level(),
            clean_ip_cache: true,
            google_clean_ip_enabled: true,
            cf_clean_ip_enabled: true,
            vercel_clean_ip_enabled: false,
            netlify_clean_ip_enabled: false,
            render_clean_ip_enabled: false,
            supabase_clean_ip_enabled: false,
            fastly_scanned_clean_ips: vec![],
            cf_scanner_provider: ScannerProvider::Auto,
            google_scanner_provider: ScannerProvider::Auto,
            vercel_scanner_provider: ScannerProvider::Auto,
            netlify_scanner_provider: ScannerProvider::Auto,
            render_scanner_provider: ScannerProvider::Auto,
            supabase_scanner_provider: ScannerProvider::Auto,
            url_provider_cache: HashMap::new(),
            auto_block_bad_ips: true,
            bad_ip_fail_threshold: default_bad_ip_fail_threshold(),
            clean_ip_count: default_clean_ip_count(),
            mux_max_streams: 0,
        }
    }
}

impl Config {
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let raw = fs::read_to_string(path)?;
        let cfg: Config = serde_json::from_str(&raw)?;
        Ok(cfg)
    }

    pub fn save<P: AsRef<Path>>(&self, path: P) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let pretty = serde_json::to_string_pretty(self)?;
        fs::write(path, pretty)?;
        Ok(())
    }

    /// Returns the currently selected custom relay profile.
    pub fn active_custom(&self) -> Result<&CustomRelayConfig, String> {
        if self.custom_relays.is_empty() {
            return Err("No custom relays configured in config.json".to_string());
        }
        let target = self.active_custom_relay.trim();
        if !target.is_empty() {
            if let Some(found) = self
                .custom_relays
                .iter()
                .find(|r| r.name.eq_ignore_ascii_case(target))
            {
                return Ok(found);
            }
            return Err(format!("Active custom relay '{target}' not found in custom_relays"));
        }
        Ok(&self.custom_relays[0])
    }

    pub fn save_cf_clean_ips<P: AsRef<Path>>(
        path: P,
        ips: &[String],
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let raw = fs::read_to_string(&path)?;
        let mut val: Value = serde_json::from_str(&raw)?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert(
                "cf_scanned_clean_ips".to_string(),
                Value::Array(ips.iter().map(|ip| Value::String(ip.clone())).collect()),
            );
        }
        let pretty = serde_json::to_string_pretty(&val)?;
        fs::write(path, pretty)?;
        Ok(())
    }

    pub fn save_clean_ips<P: AsRef<Path>>(
        path: P,
        ips: &[String],
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let raw = fs::read_to_string(&path)?;
        let mut val: Value = serde_json::from_str(&raw)?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert(
                "scanned_clean_ips".to_string(),
                Value::Array(ips.iter().map(|ip| Value::String(ip.clone())).collect()),
            );
        }
        let pretty = serde_json::to_string_pretty(&val)?;
        fs::write(path, pretty)?;
        Ok(())
    }

    /// Returns true if the host should bypass Apps Script and use direct Google Domain Fronting.
    pub fn is_direct_domain(&self, host: &str) -> bool {
        let h = host.split(':').next().unwrap_or(host).trim().to_lowercase();
        if h.is_empty() {
            return false;
        }
        self.direct_domains.iter().any(|d| {
            let pat = d.trim().trim_start_matches("*.").to_lowercase();
            !pat.is_empty() && (h == pat || h.ends_with(&format!(".{pat}")))
        })
    }

    /// Returns true if the host should pass through raw TCP directly (bypassing MITM and relay).
    pub fn is_passthrough_host(&self, host: &str) -> bool {
        let h = host.split(':').next().unwrap_or(host).trim().to_lowercase();
        if h.is_empty() {
            return false;
        }
        self.passthrough_hosts.iter().any(|d| {
            let pat = d.trim().trim_start_matches("*.").to_lowercase();
            !pat.is_empty() && (h == pat || h.ends_with(&format!(".{pat}")))
        })
    }

    /// Extracts hostname and path from `cf_worker_url` (supports Custom Domains and pages.dev).
    pub fn cf_host_and_path(&self) -> Result<(String, String), String> {
        let trimmed = self.cf_worker_url.trim().trim_end_matches('/');
        let without_scheme = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("http://"))
            .unwrap_or(trimmed);

        if without_scheme.is_empty() {
            return Err("cf_worker_url is empty".to_string());
        }

        let (host, path) = match without_scheme.find('/') {
            Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
            None => (without_scheme, "/"),
        };
        Ok((host.to_string(), path.to_string()))
    }

    /// Returns the effective TLS SNI for Cloudflare (uses `cf_sni` if set, otherwise `cf_worker_url` host).
    pub fn effective_cf_sni(&self) -> Result<String, String> {
        let custom = self.cf_sni.trim();
        if !custom.is_empty() {
            return Ok(custom.to_string());
        }
        let (host, _) = self.cf_host_and_path()?;
        Ok(host)
    }

    /// Extracts hostname and path from `vercel_url` (defaults path to `/api/relay` if omitted).
    pub fn vercel_host_and_path(&self) -> Result<(String, String), String> {
        let trimmed = self.vercel_url.trim().trim_end_matches('/');
        let without_scheme = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("http://"))
            .unwrap_or(trimmed);

        if without_scheme.is_empty() {
            return Err("vercel_url is empty".to_string());
        }

        let (host, path) = match without_scheme.find('/') {
            Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
            None => (without_scheme, "/api/relay"),
        };
        Ok((host.to_string(), path.to_string()))
    }

    /// Returns the effective TLS SNI for Vercel (uses `vercel_sni` if set, otherwise `vercel_url` host).
    pub fn effective_vercel_sni(&self) -> Result<String, String> {
        let custom = self.vercel_sni.trim();
        if !custom.is_empty() {
            return Ok(custom.to_string());
        }
        let (host, _) = self.vercel_host_and_path()?;
        Ok(host)
    }

    /// Extracts hostname and path from `netlify_url` (defaults path to `/api/relay` if omitted).
    pub fn netlify_host_and_path(&self) -> Result<(String, String), String> {
        let trimmed = self.netlify_url.trim().trim_end_matches('/');
        let without_scheme = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("http://"))
            .unwrap_or(trimmed);

        if without_scheme.is_empty() {
            return Err("netlify_url is empty".to_string());
        }

        let (host, path) = match without_scheme.find('/') {
            Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
            None => (without_scheme, "/api/relay"),
        };
        Ok((host.to_string(), path.to_string()))
    }

    /// Returns the effective TLS SNI for Netlify (uses `netlify_sni` if set, otherwise `netlify_url` host).
    pub fn effective_netlify_sni(&self) -> Result<String, String> {
        let custom = self.netlify_sni.trim();
        if !custom.is_empty() {
            return Ok(custom.to_string());
        }
        let (host, _) = self.netlify_host_and_path()?;
        Ok(host)
    }

    /// Extracts hostname and path from `render_url`.
    pub fn render_host_and_path(&self) -> Result<(String, String), String> {
        let trimmed = self.render_url.trim().trim_end_matches('/');
        let without_scheme = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("http://"))
            .unwrap_or(trimmed);

        if without_scheme.is_empty() {
            return Err("render_url is empty".to_string());
        }

        let (host, path) = match without_scheme.find('/') {
            Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
            None => (without_scheme, "/"),
        };
        Ok((host.to_string(), path.to_string()))
    }

    /// Returns the effective TLS SNI for Render (uses `render_sni` if set, otherwise `render_url` host).
    pub fn effective_render_sni(&self) -> Result<String, String> {
        let custom = self.render_sni.trim();
        if !custom.is_empty() {
            return Ok(custom.to_string());
        }
        let (host, _) = self.render_host_and_path()?;
        Ok(host)
    }

    /// Extracts hostname and path from `supabase_url` (auto-fixes root URLs or /api/relay).
    pub fn supabase_host_and_path(&self) -> Result<(String, String), String> {
        let urls = self.all_supabase_urls();
        let first = urls.first().map(|s| s.as_str()).unwrap_or(&self.supabase_url);
        parse_url_for_backend(first, RelayBackend::Supabase)
    }

    pub fn all_cf_urls(&self) -> Vec<String> {
        merge_url_pool(&self.cf_worker_url, &self.cf_worker_urls, RelayBackend::Cloudflare)
    }

    pub fn all_vercel_urls(&self) -> Vec<String> {
        merge_url_pool(&self.vercel_url, &self.vercel_urls, RelayBackend::Vercel)
    }

    pub fn all_netlify_urls(&self) -> Vec<String> {
        merge_url_pool(&self.netlify_url, &self.netlify_urls, RelayBackend::Netlify)
    }

    pub fn all_render_urls(&self) -> Vec<String> {
        merge_url_pool(&self.render_url, &self.render_urls, RelayBackend::Render)
    }

    pub fn all_supabase_urls(&self) -> Vec<String> {
        merge_url_pool(&self.supabase_url, &self.supabase_urls, RelayBackend::Supabase)
    }

    /// Returns the effective TLS SNI for Supabase (uses `supabase_sni` if set, otherwise `supabase_url` host).
    pub fn effective_supabase_sni(&self) -> Result<String, String> {
        let custom = self.supabase_sni.trim();
        if !custom.is_empty() {
            return Ok(custom.to_string());
        }
        let (host, _) = self.supabase_host_and_path()?;
        Ok(host)
    }

    /// Returns the active backend's configured auth key, falling back to global `auth_key`.
    pub fn effective_auth_key(&self) -> &str {
        let specific = match self.relay_backend {
            RelayBackend::Google => self.google_auth_key.trim(),
            RelayBackend::Cloudflare => self.cf_auth_key.trim(),
            RelayBackend::Vercel => self.vercel_auth_key.trim(),
            RelayBackend::Netlify => self.netlify_auth_key.trim(),
            RelayBackend::Render => self.render_auth_key.trim(),
            RelayBackend::Supabase => self.supabase_auth_key.trim(),
            RelayBackend::Custom => self
                .active_custom()
                .map(|c| c.auth_key.trim())
                .unwrap_or(""),
        };
        if !specific.is_empty() {
            specific
        } else {
            self.auth_key.trim()
        }
    }

    /// Parses up to 100 unique Google Apps Script IDs from `script_id` and `script_ids`.
    pub fn parsed_script_ids(&self) -> Vec<String> {
        let mut raw_strings = Vec::new();
        collect_value_strings(&self.script_id, &mut raw_strings);
        collect_value_strings(&self.script_ids, &mut raw_strings);

        let mut seen = HashSet::new();
        let mut result = Vec::new();

        for s in raw_strings {
            for id in extract_script_ids_from_text(&s) {
                if id.contains("YOUR_GOOGLE_APPS_SCRIPT") || id.contains("YOUR_FIRST_SCRIPT") {
                    continue;
                }
                if seen.insert(id.clone()) {
                    result.push(id);
                    if result.len() >= MAX_SCRIPT_IDS {
                        return result;
                    }
                }
            }
        }
        result
    }

    pub fn validate(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        match self.relay_backend {
            RelayBackend::Google => {
                if self.parsed_script_ids().is_empty() {
                    return Err("No valid script_id found in config.json for google backend".into());
                }
            }
            RelayBackend::Cloudflare => {
                self.cf_host_and_path()?;
            }
            RelayBackend::Vercel => {
                self.vercel_host_and_path()?;
            }
            RelayBackend::Netlify => {
                self.netlify_host_and_path()?;
            }
            RelayBackend::Render => {
                self.render_host_and_path()?;
            }
            RelayBackend::Supabase => {
                self.supabase_host_and_path()?;
            }
            RelayBackend::Custom => {
                let c = self.active_custom()?;
                c.host_and_path()?;
            }
        }
        if self.port == 0 {
            return Err("port must be between 1 and 65535".into());
        }
        if matches!(self.proxy_mode, ProxyMode::Dual | ProxyMode::Socks5) && self.socks_port == 0 {
            return Err("socks_port must be between 1 and 65535".into());
        }
        if self.proxy_mode == ProxyMode::Dual && self.socks_port == self.port {
            return Err("socks_port must be different from port in dual mode".into());
        }
        Ok(())
    }

    pub fn main_listen_addr(&self) -> String {
        format!("{}:{}", self.bind_host, self.port)
    }

    pub fn socks_listen_addr(&self) -> String {
        format!("{}:{}", self.bind_host, self.socks_port)
    }
}

fn collect_value_strings(val: &Option<Value>, out: &mut Vec<String>) {
    let Some(v) = val else { return };
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(arr) => {
            for item in arr {
                if let Value::String(s) = item {
                    out.push(s.clone());
                }
            }
        }
        _ => {}
    }
}

pub fn extract_script_ids_from_text(input: &str) -> Vec<String> {
    let mut ids = Vec::new();

    for entry in input.split(|c: char| c == ',' || c == ';' || c == '\n' || c == '\r' || c.is_whitespace()) {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }

        // Full Apps Script Web App URL: .../macros/s/<SCRIPT_ID>/exec (or /a/<domain>/macros/s/<SCRIPT_ID>/exec)
        if let Some(pos) = entry.find("/macros/") {
            if let Some(s_pos) = entry[pos..].find("/s/") {
                let after = &entry[pos + s_pos + 3..];
                let seg = after.split(|c| c == '/' || c == '?' || c == '#').next().unwrap_or("");
                let clean = seg.trim_matches(|c| c == '-' || c == '_');
                if clean.len() >= 10 {
                    ids.push(clean.to_string());
                    continue;
                }
            }
        }

        for token in entry.split('/') {
            let trimmed = token.trim();
            if trimmed.is_empty()
                || matches!(
                    trimmed,
                    "https:" | "http:" | "script.google.com" | "macros" | "s" | "exec" | "dev"
                )
            {
                continue;
            }

            let positions: Vec<usize> = trimmed.match_indices("AKfycb").map(|(idx, _)| idx).collect();
            if positions.len() > 1 {
                for w in 0..positions.len() {
                    let start = positions[w];
                    let end = if w + 1 < positions.len() {
                        positions[w + 1]
                    } else {
                        trimmed.len()
                    };
                    let part = trimmed[start..end].trim_matches(|c| c == '-' || c == '_');
                    if part.len() >= 10 {
                        ids.push(part.to_string());
                    }
                }
            } else {
                let clean = trimmed.trim_matches(|c| c == '-' || c == '_');
                if clean.len() >= 10 {
                    ids.push(clean.to_string());
                }
            }
        }
    }

    ids
}

pub fn merge_ip_lists(manual: &[String], scanned: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in manual.iter().chain(scanned.iter()) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !out.iter().any(|x: &String| x == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    out
}

impl Config {
    pub fn normalize_mux_flags(&mut self) {
        if self.cf_transport != CfTransport::Websocket {
            self.cf_ws_mux = false;
        }
        if self.render_transport != CfTransport::Websocket {
            self.render_ws_mux = false;
        }
        for c in &mut self.custom_relays {
            if c.protocol != CfTransport::Websocket {
                c.ws_mux = false;
            }
        }
    }

    pub fn effective_cf_ws_mux(&self) -> bool {
        self.cf_transport == CfTransport::Websocket && self.cf_ws_mux
    }

    pub fn effective_render_ws_mux(&self) -> bool {
        self.render_transport == CfTransport::Websocket && self.render_ws_mux
    }

    pub fn effective_mux_max_streams(&self, backend: RelayBackend) -> usize {
        if self.mux_max_streams > 0 {
            self.mux_max_streams.clamp(1, 128)
        } else {
            match backend {
                RelayBackend::Cloudflare => 5,
                RelayBackend::Render | RelayBackend::Custom => 16,
                _ => 5,
            }
        }
    }

    pub fn mux_max_streams_label(&self) -> String {
        if self.mux_max_streams == 0 {
            "Auto (CF: 5, Render/VPS: 16)".to_string()
        } else {
            format!("{} streams/tunnel", self.mux_max_streams.clamp(1, 128))
        }
    }

    pub fn scanned_pool(&self, target: ScanTarget) -> &[String] {
        match target {
            ScanTarget::Cloudflare => &self.cf_scanned_clean_ips,
            ScanTarget::Google => &self.scanned_clean_ips,
            ScanTarget::Fastly => &self.fastly_scanned_clean_ips,
            ScanTarget::Vercel => &self.vercel_scanned_clean_ips,
        }
    }

    pub fn set_scanned_pool(&mut self, target: ScanTarget, ips: Vec<String>) {
        match target {
            ScanTarget::Cloudflare => self.cf_scanned_clean_ips = ips,
            ScanTarget::Google => self.scanned_clean_ips = ips,
            ScanTarget::Fastly => self.fastly_scanned_clean_ips = ips,
            ScanTarget::Vercel => self.vercel_scanned_clean_ips = ips,
        }
    }

    pub fn save_provider_scanned_ips<P: AsRef<Path>>(
        path: P,
        target: ScanTarget,
        ips: &[String],
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let field = match target {
            ScanTarget::Cloudflare => "cf_scanned_clean_ips",
            ScanTarget::Google => "scanned_clean_ips",
            ScanTarget::Fastly => "fastly_scanned_clean_ips",
            ScanTarget::Vercel => "vercel_scanned_clean_ips",
        };
        let raw = fs::read_to_string(&path)?;
        let mut val: Value = serde_json::from_str(&raw)?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert(
                field.to_string(),
                Value::Array(ips.iter().map(|ip| Value::String(ip.clone())).collect()),
            );
        }
        fs::write(path, serde_json::to_string_pretty(&val)?)?;
        Ok(())
    }

    pub fn engine_key_for(&self, backend: RelayBackend) -> String {
        match backend {
            RelayBackend::Custom => format!("custom:{}", self.active_custom_relay.trim()),
            other => other.as_str().to_string(),
        }
    }

    pub fn engine_urls_for(&self, backend: RelayBackend) -> Vec<String> {
        match backend {
            RelayBackend::Cloudflare => self.all_cf_urls(),
            RelayBackend::Google => self.parsed_script_ids(),
            RelayBackend::Vercel => self.all_vercel_urls(),
            RelayBackend::Netlify => self.all_netlify_urls(),
            RelayBackend::Render => self.all_render_urls(),
            RelayBackend::Supabase => self.all_supabase_urls(),
            RelayBackend::Custom => self.active_custom().map(|c| c.all_urls()).unwrap_or_default(),
        }
    }

    pub fn scanner_provider_for(&self, backend: RelayBackend) -> ScannerProvider {
        match backend {
            RelayBackend::Cloudflare => self.cf_scanner_provider,
            RelayBackend::Google => self.google_scanner_provider,
            RelayBackend::Vercel => self.vercel_scanner_provider,
            RelayBackend::Netlify => self.netlify_scanner_provider,
            RelayBackend::Render => self.render_scanner_provider,
            RelayBackend::Supabase => self.supabase_scanner_provider,
            RelayBackend::Custom => self
                .active_custom()
                .map(|c| c.scanner_provider)
                .unwrap_or(ScannerProvider::Auto),
        }
    }

    pub fn set_scanner_provider_for(&mut self, backend: RelayBackend, p: ScannerProvider) {
        match backend {
            RelayBackend::Cloudflare => self.cf_scanner_provider = p,
            RelayBackend::Google => self.google_scanner_provider = p,
            RelayBackend::Vercel => self.vercel_scanner_provider = p,
            RelayBackend::Netlify => self.netlify_scanner_provider = p,
            RelayBackend::Render => self.render_scanner_provider = p,
            RelayBackend::Supabase => self.supabase_scanner_provider = p,
            RelayBackend::Custom => {
                let target_name = self.active_custom_relay.trim().to_string();
                if let Some(cr) = self
                    .custom_relays
                    .iter_mut()
                    .find(|c| c.name.eq_ignore_ascii_case(&target_name))
                {
                    cr.scanner_provider = p;
                }
            }
        }
    }

    pub fn clean_ip_enabled_for(&self, backend: RelayBackend) -> bool {
        match backend {
            RelayBackend::Cloudflare => self.cf_clean_ip_enabled,
            RelayBackend::Google => self.google_clean_ip_enabled,
            RelayBackend::Vercel => self.vercel_clean_ip_enabled,
            RelayBackend::Netlify => self.netlify_clean_ip_enabled,
            RelayBackend::Render => self.render_clean_ip_enabled,
            RelayBackend::Supabase => self.supabase_clean_ip_enabled,
            RelayBackend::Custom => self.active_custom().map(|c| c.clean_ip_enabled).unwrap_or(false),
        }
    }

    pub fn detected_provider_url_indices(
        &self,
        backend: RelayBackend,
    ) -> Vec<(ScanTarget, Vec<usize>)> {
        let provider = self.scanner_provider_for(backend);
        let urls = self.engine_urls_for(backend);
        let total = urls.len().max(1);
        let all_indices: Vec<usize> = (1..=total).collect();

        if let Some(fixed) = provider.as_target() {
            return vec![(fixed, all_indices)];
        }

        // Auto mode: check cached per-URL detections
        let key = self.engine_key_for(backend);
        let cached = self.url_provider_cache.get(&key);
        let mut cf_idx = Vec::new();
        let mut g_idx = Vec::new();
        let mut f_idx = Vec::new();
        let mut v_idx = Vec::new();

        if let Some(list) = cached {
            for (i, label) in list.iter().enumerate() {
                if i >= total {
                    break;
                }
                match ScanTarget::from_str(label) {
                    Some(ScanTarget::Cloudflare) => cf_idx.push(i + 1),
                    Some(ScanTarget::Google) => g_idx.push(i + 1),
                    Some(ScanTarget::Fastly) => f_idx.push(i + 1),
                    Some(ScanTarget::Vercel) => v_idx.push(i + 1),
                    None => {}
                }
            }
        }

        let mut out = Vec::new();
        if !cf_idx.is_empty() { out.push((ScanTarget::Cloudflare, cf_idx)); }
        if !g_idx.is_empty() { out.push((ScanTarget::Google, g_idx)); }
        if !f_idx.is_empty() { out.push((ScanTarget::Fastly, f_idx)); }
        if !v_idx.is_empty() { out.push((ScanTarget::Vercel, v_idx)); }

        // Fallback before first Auto scan if cache is empty
        if out.is_empty() {
            match backend {
                RelayBackend::Cloudflare => out.push((ScanTarget::Cloudflare, all_indices)),
                RelayBackend::Google => out.push((ScanTarget::Google, all_indices)),
                RelayBackend::Vercel => out.push((ScanTarget::Vercel, all_indices)),
                _ => {}
            }
        }
        out
    }

    pub fn clean_ips_for_url_index(
        &self,
        manual: &[String],
        backend: RelayBackend,
        url_idx: usize,
    ) -> Vec<String> {
        if !self.clean_ip_enabled_for(backend) {
            return manual.to_vec();
        }
        let provider = self.scanner_provider_for(backend);
        if let Some(fixed) = provider.as_target() {
            return merge_ip_lists(manual, self.scanned_pool(fixed));
        }
        let key = self.engine_key_for(backend);
        if let Some(list) = self.url_provider_cache.get(&key) {
            if let Some(label) = list.get(url_idx) {
                if let Some(target) = ScanTarget::from_str(label) {
                    return merge_ip_lists(manual, self.scanned_pool(target));
                }
                return manual.to_vec();
            }
        }
        // Fallback before first Auto scan
        match backend {
            RelayBackend::Cloudflare => merge_ip_lists(manual, self.scanned_pool(ScanTarget::Cloudflare)),
            RelayBackend::Google => merge_ip_lists(manual, self.scanned_pool(ScanTarget::Google)),
            RelayBackend::Vercel => merge_ip_lists(manual, self.scanned_pool(ScanTarget::Vercel)),
            _ => manual.to_vec(),
        }
    }

    pub fn best_sni_for_target(&self, target: ScanTarget) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        if target == ScanTarget::Google {
            for s in &self.sni_pool {
                if !s.trim().is_empty() && !out.contains(s) {
                    out.push(s.clone());
                }
            }
        } else if target == ScanTarget::Cloudflare {
            if let Ok(sni) = self.effective_cf_sni() {
                if !sni.is_empty() && !sni.contains("your-worker") && !sni.contains("example.com") && !out.contains(&sni) {
                    out.push(sni);
                }
            }
            for u in self.engine_urls_for(self.relay_backend) {
                if let Ok((h, _)) = parse_endpoint_url(&u, "/") {
                    if !h.is_empty() && !h.contains("your-") && !h.contains("example.com") && !h.contains("vercel-dns-") && !out.contains(&h) {
                        out.push(h);
                    }
                }
            }
        }
        for s in target.default_sni_pool() {
            let owned = (*s).to_string();
            if !out.contains(&owned) {
                out.push(owned);
            }
        }
        out
    }

    pub fn manual_clean_ips_for(&self, backend: RelayBackend) -> Vec<String> {
        match backend {
            RelayBackend::Google => self.clean_ips.clone(),
            RelayBackend::Cloudflare => self.cf_clean_ips.clone(),
            RelayBackend::Vercel => self.vercel_clean_ips.clone(),
            RelayBackend::Netlify => self.netlify_clean_ips.clone(),
            RelayBackend::Render => self.render_clean_ips.clone(),
            RelayBackend::Supabase => self.supabase_clean_ips.clone(),
            RelayBackend::Custom => self.active_custom().map(|c| c.clean_ips.clone()).unwrap_or_default(),
        }
    }

    pub fn custom_sni_override_for(&self, backend: RelayBackend) -> String {
        match backend {
            RelayBackend::Cloudflare => self.cf_sni.trim().to_string(),
            RelayBackend::Vercel => self.vercel_sni.trim().to_string(),
            RelayBackend::Netlify => self.netlify_sni.trim().to_string(),
            RelayBackend::Render => self.render_sni.trim().to_string(),
            RelayBackend::Supabase => self.supabase_sni.trim().to_string(),
            RelayBackend::Custom => self.active_custom().map(|c| c.sni.trim().to_string()).unwrap_or_default(),
            RelayBackend::Google => String::new(),
        }
    }

    fn merge_backend_clean_ips(&self, manual: &[String], backend: RelayBackend) -> Vec<String> {
        let mut scanned: Vec<String> = Vec::new();
        if self.clean_ip_enabled_for(backend) {
            for (target, _) in self.detected_provider_url_indices(backend) {
                for ip in self.scanned_pool(target) {
                    if !scanned.contains(ip) {
                        scanned.push(ip.clone());
                    }
                }
            }
        }
        merge_ip_lists(manual, &scanned)
    }

    pub fn effective_google_clean_ips(&self) -> Vec<String> {
        self.merge_backend_clean_ips(&self.clean_ips, RelayBackend::Google)
    }

    pub fn effective_cf_clean_ips(&self) -> Vec<String> {
        self.merge_backend_clean_ips(&self.cf_clean_ips, RelayBackend::Cloudflare)
    }

    pub fn effective_vercel_clean_ips(&self) -> Vec<String> {
        self.merge_backend_clean_ips(&self.vercel_clean_ips, RelayBackend::Vercel)
    }

    pub fn effective_netlify_clean_ips(&self) -> Vec<String> {
        self.merge_backend_clean_ips(&self.netlify_clean_ips, RelayBackend::Netlify)
    }

    pub fn effective_render_clean_ips(&self) -> Vec<String> {
        self.merge_backend_clean_ips(&self.render_clean_ips, RelayBackend::Render)
    }

    pub fn effective_supabase_clean_ips(&self) -> Vec<String> {
        self.merge_backend_clean_ips(&self.supabase_clean_ips, RelayBackend::Supabase)
    }

    pub fn effective_active_custom_clean_ips(&self) -> Vec<String> {
        let manual = self.active_custom().map(|c| c.clean_ips.clone()).unwrap_or_default();
        self.merge_backend_clean_ips(&manual, RelayBackend::Custom)
    }

    /// Toggling Use Scanner Clean IPs ON/OFF preserves all scanned IPs in shared pools.
    pub fn set_backend_clean_ip_enabled(&mut self, backend: RelayBackend, enabled: bool) {
        match backend {
            RelayBackend::Google => self.google_clean_ip_enabled = enabled,
            RelayBackend::Cloudflare => self.cf_clean_ip_enabled = enabled,
            RelayBackend::Vercel => self.vercel_clean_ip_enabled = enabled,
            RelayBackend::Netlify => self.netlify_clean_ip_enabled = enabled,
            RelayBackend::Render => self.render_clean_ip_enabled = enabled,
            RelayBackend::Supabase => self.supabase_clean_ip_enabled = enabled,
            RelayBackend::Custom => {
                let target_name = self.active_custom_relay.trim().to_string();
                if let Some(cr) = self
                    .custom_relays
                    .iter_mut()
                    .find(|c| c.name.eq_ignore_ascii_case(&target_name))
                {
                    cr.clean_ip_enabled = enabled;
                }
            }
        }
    }
}
