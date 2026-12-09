use crate::config::{Config, TlsFragmentConfig};
use crate::fragment::FragmentStream;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
use tokio::sync::{mpsc, oneshot, RwLock};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

#[derive(Debug, Clone, Serialize)]
pub struct RelayItem {
    pub m: String,
    pub u: String,
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    pub h: HashMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub b: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ct: Option<String>,
    pub r: bool,
}

#[derive(Debug, Serialize)]
struct SinglePayload<'a> {
    k: &'a str,
    m: &'a str,
    u: &'a str,
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    h: &'a HashMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    b: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ct: &'a Option<String>,
    r: bool,
}

#[derive(Debug, Serialize)]
struct BatchPayload<'a> {
    k: &'a str,
    q: Vec<&'a RelayItem>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RelayResponse {
    pub s: Option<u16>,
    #[serde(default)]
    pub h: HashMap<String, serde_json::Value>,
    pub b: Option<String>,
    pub e: Option<String>,
    /// Optional server-side daily quota counter returned by enhanced Code.gs.
    pub quota_used: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct BatchResponse {
    q: Option<Vec<RelayResponse>>,
    e: Option<String>,
    quota_used: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HealthState {
    Healthy,
    Cooldown(Instant),
    Dead,
}

/// Tracks live health, concurrency, latency, and quota/token usage for a single script_id.
struct ScriptEndpoint {
    id: String,
    inflight: AtomicUsize,
    calls_used: AtomicU64,
    server_quota_used: AtomicU64,
    calls_failed: AtomicU64,
    bytes_sent: AtomicU64,
    bytes_received: AtomicU64,
    avg_latency_ms: AtomicU64,
    state: RwLock<HealthState>,
    last_error: RwLock<Option<String>>,
}

impl ScriptEndpoint {
    fn new(id: String) -> Self {
        Self {
            id,
            inflight: AtomicUsize::new(0),
            calls_used: AtomicU64::new(0),
            server_quota_used: AtomicU64::new(0),
            calls_failed: AtomicU64::new(0),
            bytes_sent: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
            avg_latency_ms: AtomicU64::new(0),
            state: RwLock::new(HealthState::Healthy),
            last_error: RwLock::new(None),
        }
    }

    fn display_name(&self) -> String {
        if let Some((host, path)) = self.id.split_once('|') {
            format!("https://{host}{path}")
        } else {
            self.id.clone()
        }
    }

    fn short_id(&self) -> String {
        self.display_name()
    }

    async fn is_available(&self) -> bool {
        let mut guard = self.state.write().await;
        match *guard {
            HealthState::Healthy => true,
            HealthState::Cooldown(until) => {
                if Instant::now() >= until {
                    *guard = HealthState::Healthy;
                    true
                } else {
                    false
                }
            }
            HealthState::Dead => false,
        }
    }

    async fn mark_success(
        &self,
        calls: u64,
        sent: u64,
        received: u64,
        latency_ms: u64,
        server_quota: Option<u64>,
    ) {
        self.calls_used.fetch_add(calls, Ordering::Relaxed);
        if let Some(q) = server_quota {
            self.server_quota_used.store(q, Ordering::Relaxed);
        }
        self.bytes_sent.fetch_add(sent, Ordering::Relaxed);
        self.bytes_received.fetch_add(received, Ordering::Relaxed);

        let prev = self.avg_latency_ms.load(Ordering::Relaxed);
        let next = if prev == 0 {
            latency_ms
        } else {
            (prev * 7 + latency_ms * 3) / 10
        };
        self.avg_latency_ms.store(next, Ordering::Relaxed);

        let mut guard = self.state.write().await;
        *guard = HealthState::Healthy;
    }

    async fn mark_error_no_cooldown(&self, reason: String) {
        self.calls_failed.fetch_add(1, Ordering::Relaxed);
        let mut err = self.last_error.write().await;
        *err = Some(reason);
    }

    async fn mark_cooldown(&self, secs: u64, reason: String) {
        self.calls_failed.fetch_add(1, Ordering::Relaxed);
        {
            let mut err = self.last_error.write().await;
            *err = Some(reason.clone());
        }
        let mut guard = self.state.write().await;
        if *guard != HealthState::Dead {
            *guard = HealthState::Cooldown(Instant::now() + Duration::from_secs(secs));
            eprintln!(
                "[Pool] Script {} put in {}s cooldown: {}",
                self.short_id(),
                secs,
                reason
            );
        }
    }

    async fn mark_dead(&self, reason: String) {
        self.calls_failed.fetch_add(1, Ordering::Relaxed);
        {
            let mut err = self.last_error.write().await;
            *err = Some(reason.clone());
        }
        let mut guard = self.state.write().await;
        if *guard != HealthState::Dead {
            *guard = HealthState::Dead;
            eprintln!(
                "[Pool] Script {} marked DEAD: {}",
                self.short_id(),
                reason
            );
        }
    }
}

/// JSON-serializable status snapshot for a single script_id.
#[derive(Debug, Clone, Serialize)]
pub struct ScriptStatusReport {
    pub script_id: String,
    pub short_id: String,
    pub status: String,
    pub inflight: usize,
    pub calls_used: u64,
    pub daily_quota: u64,
    pub quota_lost_percent: f64,
    pub calls_failed: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub avg_latency_ms: u64,
    pub last_error: Option<String>,
}

/// Domain-Fronted TLS transport used both for Apps Script and direct Google domains.
pub struct FrontingTransport {
    clean_ips: Vec<String>,
    endpoint_ips: HashMap<String, Vec<String>>,
    sni_pool: Vec<String>,
    custom_sni: String,
    cf_endpoint: Option<(String, String)>,
    fragment: TlsFragmentConfig,
    ip_idx: AtomicUsize,
    sni_idx: AtomicUsize,
    bad_ips: RwLock<HashMap<String, Instant>>,
    ip_failures: RwLock<HashMap<String, u32>>,
    blocked_ips: RwLock<HashSet<String>>,
    auto_block_bad_ips: bool,
    bad_ip_fail_threshold: u32,
    connector: TlsConnector,
    timeout: Duration,
}

impl FrontingTransport {
    pub fn new(clean_ips: Vec<String>, sni_pool: Vec<String>, timeout_secs: u64) -> Self {
        Self::with_cf(clean_ips, sni_pool, None, TlsFragmentConfig::default(), timeout_secs)
    }

    pub fn new_with_policy(
        clean_ips: Vec<String>,
        sni_pool: Vec<String>,
        timeout_secs: u64,
        auto_block_bad_ips: bool,
        bad_ip_fail_threshold: u32,
    ) -> Self {
        Self::with_endpoint_ips_policy(
            clean_ips,
            HashMap::new(),
            sni_pool,
            String::new(),
            None,
            TlsFragmentConfig::default(),
            timeout_secs,
            auto_block_bad_ips,
            bad_ip_fail_threshold,
        )
    }

    pub fn with_cf(
        clean_ips: Vec<String>,
        sni_pool: Vec<String>,
        cf_endpoint: Option<(String, String)>,
        fragment: TlsFragmentConfig,
        timeout_secs: u64,
    ) -> Self {
        Self::with_endpoint_ips(clean_ips, HashMap::new(), sni_pool, String::new(), cf_endpoint, fragment, timeout_secs)
    }

    pub fn with_endpoint_ips(
        clean_ips: Vec<String>,
        endpoint_ips: HashMap<String, Vec<String>>,
        sni_pool: Vec<String>,
        custom_sni: String,
        cf_endpoint: Option<(String, String)>,
        fragment: TlsFragmentConfig,
        timeout_secs: u64,
    ) -> Self {
        Self::with_endpoint_ips_policy(
            clean_ips,
            endpoint_ips,
            sni_pool,
            custom_sni,
            cf_endpoint,
            fragment,
            timeout_secs,
            true,
            3,
        )
    }

    pub fn with_endpoint_ips_policy(
        clean_ips: Vec<String>,
        endpoint_ips: HashMap<String, Vec<String>>,
        sni_pool: Vec<String>,
        custom_sni: String,
        cf_endpoint: Option<(String, String)>,
        fragment: TlsFragmentConfig,
        timeout_secs: u64,
        auto_block_bad_ips: bool,
        bad_ip_fail_threshold: u32,
    ) -> Self {
        let root_store = rustls::RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        );
        let tls_cfg = Arc::new(
            ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );
        let pool = if sni_pool.is_empty() {
            vec!["www.google.com".to_string()]
        } else {
            sni_pool
        };

        Self {
            clean_ips,
            endpoint_ips,
            sni_pool: pool,
            custom_sni,
            cf_endpoint,
            fragment,
            ip_idx: AtomicUsize::new(0),
            sni_idx: AtomicUsize::new(0),
            bad_ips: RwLock::new(HashMap::new()),
            ip_failures: RwLock::new(HashMap::new()),
            blocked_ips: RwLock::new(HashSet::new()),
            auto_block_bad_ips,
            bad_ip_fail_threshold: bad_ip_fail_threshold.max(1),
            connector: TlsConnector::from(tls_cfg),
            timeout: Duration::from_secs(timeout_secs),
        }
    }

    fn next_sni(&self) -> &str {
        let idx = self.sni_idx.fetch_add(1, Ordering::Relaxed) % self.sni_pool.len();
        &self.sni_pool[idx]
    }

    async fn resolve_target_addr(&self, sni: &str) -> Result<SocketAddr, String> {
        if !self.clean_ips.is_empty() {
            let idx = self.ip_idx.fetch_add(1, Ordering::Relaxed) % self.clean_ips.len();
            let ip = &self.clean_ips[idx];
            return format!("{ip}:443")
                .parse()
                .map_err(|e| format!("Invalid clean_ip '{ip}': {e}"));
        }

        let target = format!("{sni}:443");
        let mut addrs = lookup_host(&target)
            .await
            .map_err(|e| format!("DNS error for {sni}: {e}"))?;
        addrs
            .find(|a| a.is_ipv4())
            .ok_or_else(|| format!("No IPv4 address found for {sni}"))
    }

    /// Opens a raw Domain-Fronted TLS stream to Google's edge for direct Google-domain tunneling
    /// (bypasses Apps Script completely: 0 quota, real browser User-Agent & JavaScript).
    pub async fn open_direct_tls(&self) -> Result<TlsStream<TcpStream>, String> {
        if !self.clean_ips.is_empty() {
            let candidates = self.pick_candidate_ips(&self.clean_ips).await;
            let mut last_err: Option<String> = None;
            for ip in candidates {
                let sni = self.next_sni();
                let addr: SocketAddr = match format!("{ip}:443").parse() {
                    Ok(a) => a,
                    Err(e) => {
                        self.mark_bad_ip(&ip, 300, "invalid IP").await;
                        last_err = Some(format!("Invalid clean_ip '{ip}': {e}"));
                        continue;
                    }
                };
                let tcp = match tokio::time::timeout(self.timeout, TcpStream::connect(addr)).await {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        let msg = format!("TCP error on {addr}: {e}");
                        self.mark_bad_ip(&ip, 60, &msg).await;
                        last_err = Some(msg);
                        continue;
                    }
                    Err(_) => {
                        let msg = format!("Timeout connecting to {addr}");
                        self.mark_bad_ip(&ip, 60, &msg).await;
                        last_err = Some(msg);
                        continue;
                    }
                };
                let _ = tcp.set_nodelay(true);
                let server_name = ServerName::try_from(sni.to_string())
                    .map_err(|_| format!("Invalid SNI '{sni}'"))?;
                match tokio::time::timeout(self.timeout, self.connector.connect(server_name, tcp)).await {
                    Ok(Ok(tls)) => {
                        self.record_ip_success(&ip).await;
                        return Ok(tls);
                    }
                    Ok(Err(e)) => {
                        let msg = format!("TLS error on {addr} (SNI {sni}): {e}");
                        self.mark_bad_ip(&ip, 60, &msg).await;
                        last_err = Some(msg);
                    }
                    Err(_) => {
                        let msg = format!("TLS timeout on {addr} (SNI {sni})");
                        self.mark_bad_ip(&ip, 60, &msg).await;
                        last_err = Some(msg);
                    }
                }
            }
            return Err(last_err.unwrap_or_else(|| "All clean IPs failed".to_string()));
        }

        let sni = self.next_sni();
        let addr = self.resolve_target_addr(sni).await?;

        let tcp = tokio::time::timeout(self.timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| format!("Timeout connecting to {addr}"))?
            .map_err(|e| format!("TCP error on {addr}: {e}"))?;
        let _ = tcp.set_nodelay(true);

        let server_name = ServerName::try_from(sni.to_string())
            .map_err(|_| format!("Invalid SNI '{sni}'"))?;
        tokio::time::timeout(self.timeout, self.connector.connect(server_name, tcp))
            .await
            .map_err(|_| format!("TLS timeout on {addr} (SNI {sni})"))?
            .map_err(|e| format!("TLS error on {addr} (SNI {sni}): {e}"))
    }

    async fn pick_candidate_ips(&self, pool: &[String]) -> Vec<String> {
        if pool.is_empty() {
            return Vec::new();
        }
        let n = pool.len();
        let start = self.ip_idx.fetch_add(1, Ordering::Relaxed) % n;
        let now = Instant::now();
        let mut healthy = Vec::with_capacity(n);
        let mut unblocked = Vec::with_capacity(n);
        let mut fallback = Vec::with_capacity(n);

        {
            let guard = self.bad_ips.read().await;
            let blocked = self.blocked_ips.read().await;
            for offset in 0..n {
                let ip = &pool[(start + offset) % n];
                fallback.push(ip.clone());
                if self.auto_block_bad_ips && blocked.contains(ip.as_str()) {
                    continue;
                }
                unblocked.push(ip.clone());
                let in_cooldown = guard.get(ip.as_str()).map(|until| now < *until).unwrap_or(false);
                if !in_cooldown {
                    healthy.push(ip.clone());
                }
            }
        }

        let mut chosen = if !healthy.is_empty() {
            healthy
        } else if !unblocked.is_empty() {
            unblocked
        } else {
            fallback
        };
        chosen.truncate(4);
        chosen
    }

    async fn record_ip_success(&self, ip: &str) {
        if !self.auto_block_bad_ips {
            return;
        }
        let mut failures = self.ip_failures.write().await;
        failures.remove(ip);
    }

    async fn mark_bad_ip(&self, ip: &str, secs: u64, reason: &str) {
        if !self.auto_block_bad_ips {
            return;
        }
        let cnt = {
            let mut failures = self.ip_failures.write().await;
            let entry = failures.entry(ip.to_string()).or_insert(0);
            *entry = entry.saturating_add(1);
            *entry
        };
        let threshold = self.bad_ip_fail_threshold.max(1);
        if cnt >= threshold {
            let mut blocked = self.blocked_ips.write().await;
            if blocked.insert(ip.to_string()) {
                eprintln!(
                    "[Pool] Clean IP {ip} blocked for this session after {cnt} failures ({reason}) — saved config untouched"
                );
            }
            return;
        }
        let until = Instant::now() + Duration::from_secs(secs);
        let mut guard = self.bad_ips.write().await;
        let already = guard.get(ip).map(|u| Instant::now() < *u).unwrap_or(false);
        guard.insert(ip.to_string(), until);
        if !already {
            eprintln!("[Pool] Clean IP {ip} cooldown {secs}s (failure {cnt}/{threshold}: {reason})");
        }
    }

    /// Sends a POST to either Cloudflare Worker/Pages or Google Apps Script.
    async fn post_json(&self, script_id: &str, body: &[u8]) -> Result<(u16, String), String> {
        if let Some((ref default_host, ref default_path)) = self.cf_endpoint {
            let (cf_host, cf_path) = match script_id.split_once('|') {
                Some((h, p)) => (h, p),
                None => (default_host.as_str(), default_path.as_str()),
            };
            let ep_pool = self
                .endpoint_ips
                .get(script_id)
                .unwrap_or(&self.clean_ips);
            let sni = if !self.custom_sni.is_empty() {
                self.custom_sni.as_str()
            } else {
                cf_host
            };

            if !ep_pool.is_empty() {
                let candidates = self.pick_candidate_ips(ep_pool).await;
                let total = candidates.len();
                let mut last_err: Option<String> = None;
                let mut last_resp: Option<(u16, String)> = None;

                for (attempt, ip) in candidates.iter().enumerate() {
                    let addr: SocketAddr = match format!("{ip}:443").parse() {
                        Ok(a) => a,
                        Err(e) => {
                            let msg = format!("Invalid clean_ip '{ip}': {e}");
                            self.mark_bad_ip(ip, 300, "invalid IP").await;
                            last_err = Some(msg);
                            continue;
                        }
                    };
                    log_debug!("HTTP relay -> {addr} (Host: {cf_host}, Path: {cf_path}, SNI: {sni}, frag: {})", self.fragment.enabled);
                    match self
                        .single_request(addr, sni, "POST", cf_host, cf_path, Some(body))
                        .await
                    {
                        Ok((status, _, resp_body)) => {
                            log_trace!("HTTP relay <- status={status}, body_len={}", resp_body.len());
                            let edge_reject = status == 403
                                || status == 429
                                || matches!(status, 502 | 503 | 504 | 520..=530);
                            if edge_reject && attempt + 1 < total {
                                let secs = if status == 403 { 300 } else { 60 };
                                self.mark_bad_ip(ip, secs, &format!("HTTP {status}")).await;
                                last_resp = Some((status, resp_body));
                                continue;
                            }
                            if edge_reject {
                                let secs = if status == 403 { 300 } else { 60 };
                                self.mark_bad_ip(ip, secs, &format!("HTTP {status}")).await;
                            } else {
                                self.record_ip_success(ip).await;
                            }
                            return Ok((status, resp_body));
                        }
                        Err(e) => {
                            self.mark_bad_ip(ip, 60, &e).await;
                            last_err = Some(e);
                        }
                    }
                }
                if let Some(resp) = last_resp {
                    return Ok(resp);
                }
                return Err(last_err.unwrap_or_else(|| "All clean IPs failed".to_string()));
            }

            let target = format!("{cf_host}:443");
            let mut addrs = lookup_host(&target)
                .await
                .map_err(|e| format!("DNS error for {cf_host}: {e}"))?;
            let addr = addrs
                .find(|a| a.is_ipv4())
                .ok_or_else(|| format!("No IPv4 address found for {cf_host}"))?;
            log_debug!("HTTP relay -> {addr} (Host: {cf_host}, Path: {cf_path}, SNI: {sni}, frag: {})", self.fragment.enabled);
            let (status, _, resp_body) = self
                .single_request(addr, sni, "POST", cf_host, cf_path, Some(body))
                .await?;
            log_trace!("HTTP relay <- status={status}, body_len={}", resp_body.len());
            return Ok((status, resp_body));
        }

        if !self.clean_ips.is_empty() {
            let candidates = self.pick_candidate_ips(&self.clean_ips).await;
            let total = candidates.len();
            let mut last_err: Option<String> = None;
            let mut last_resp: Option<(u16, String)> = None;
            for (attempt, ip) in candidates.iter().enumerate() {
                let addr: SocketAddr = match format!("{ip}:443").parse() {
                    Ok(a) => a,
                    Err(e) => {
                        self.mark_bad_ip(ip, 300, "invalid IP").await;
                        last_err = Some(format!("Invalid clean_ip '{ip}': {e}"));
                        continue;
                    }
                };
                let sni = self.next_sni();
                let path = format!("/macros/s/{script_id}/exec");
                match self
                    .single_request(addr, sni, "POST", "script.google.com", &path, Some(body))
                    .await
                {
                    Ok((status, headers, resp_body)) => {
                        if status == 302 || status == 301 || status == 307 {
                            let Some(location) = headers
                                .iter()
                                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                                .map(|(_, v)| v.as_str())
                            else {
                                return Err("Redirect missing Location header".to_string());
                            };
                            let (redir_host, redir_path) = parse_https_url(location)
                                .ok_or_else(|| format!("Unsupported redirect URL: {location}"))?;
                            match self
                                .single_request(addr, sni, "GET", &redir_host, &redir_path, None)
                                .await
                            {
                                Ok((final_status, _, final_body)) => {
                                    if matches!(final_status, 403 | 429 | 500..=599) {
                                        self.mark_bad_ip(ip, 60, &format!("HTTP {final_status}")).await;
                                        if attempt + 1 < total {
                                            last_resp = Some((final_status, final_body));
                                            continue;
                                        }
                                    } else {
                                        self.record_ip_success(ip).await;
                                    }
                                    return Ok((final_status, final_body));
                                }
                                Err(e) => {
                                    self.mark_bad_ip(ip, 60, &e).await;
                                    last_err = Some(e);
                                    continue;
                                }
                            }
                        }
                        if matches!(status, 403 | 429 | 500..=599) {
                            self.mark_bad_ip(ip, 60, &format!("HTTP {status}")).await;
                            if attempt + 1 < total {
                                last_resp = Some((status, resp_body));
                                continue;
                            }
                        } else {
                            self.record_ip_success(ip).await;
                        }
                        return Ok((status, resp_body));
                    }
                    Err(e) => {
                        self.mark_bad_ip(ip, 60, &e).await;
                        last_err = Some(e);
                    }
                }
            }
            if let Some(resp) = last_resp {
                return Ok(resp);
            }
            return Err(last_err.unwrap_or_else(|| "All clean IPs failed".to_string()));
        }

        let sni = self.next_sni();
        let addr = self.resolve_target_addr(sni).await?;
        let path = format!("/macros/s/{script_id}/exec");

        let (status, headers, resp_body) = self
            .single_request(addr, sni, "POST", "script.google.com", &path, Some(body))
            .await?;

        if status == 302 || status == 301 || status == 307 {
            let Some(location) = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                .map(|(_, v)| v.as_str())
            else {
                return Err("Redirect missing Location header".to_string());
            };

            let (redir_host, redir_path) = parse_https_url(location)
                .ok_or_else(|| format!("Unsupported redirect URL: {location}"))?;

            let (final_status, _, final_body) = self
                .single_request(addr, sni, "GET", &redir_host, &redir_path, None)
                .await?;
            return Ok((final_status, final_body));
        }

        Ok((status, resp_body))
    }

    async fn single_request(
        &self,
        addr: SocketAddr,
        sni: &str,
        method: &str,
        host_header: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<(u16, Vec<(String, String)>, String), String> {
        let t0 = Instant::now();
        let tcp = tokio::time::timeout(self.timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| format!("Timeout connecting to {addr}"))?
            .map_err(|e| format!("TCP error on {addr}: {e}"))?;
        let _ = tcp.set_nodelay(true);
        log_trace!("TCP connected to {addr} in {}ms", t0.elapsed().as_millis());

        let frag_stream = FragmentStream::new(tcp, self.fragment);
        let server_name = ServerName::try_from(sni.to_string())
            .map_err(|_| format!("Invalid SNI '{sni}'"))?;
        let mut tls = tokio::time::timeout(self.timeout, self.connector.connect(server_name, frag_stream))
            .await
            .map_err(|_| format!("TLS timeout on {addr} (SNI {sni})"))?
            .map_err(|e| format!("TLS error on {addr} (SNI {sni}): {e}"))?;
        log_debug!("TLS handshake OK on {addr} (SNI: {sni}) in {}ms", t0.elapsed().as_millis());

        let mut req_buf = Vec::with_capacity(512 + body.map(|b| b.len()).unwrap_or(0));
        req_buf.extend_from_slice(
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
            )
            .as_bytes(),
        );
        if let Some(b) = body {
            req_buf.extend_from_slice(
                format!(
                    "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    b.len()
                )
                .as_bytes(),
            );
            req_buf.extend_from_slice(b);
        } else {
            req_buf.extend_from_slice(b"\r\n");
        }

        tokio::time::timeout(self.timeout, async {
            tls.write_all(&req_buf).await?;
            tls.flush().await
        })
        .await
        .map_err(|_| "Write timeout".to_string())?
        .map_err(|e| format!("Write error: {e}"))?;

        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        let read_res = tokio::time::timeout(self.timeout, async {
            loop {
                match tls.read(&mut chunk).await {
                    Ok(0) => break Ok(()),
                    Ok(n) => raw.extend_from_slice(&chunk[..n]),
                    Err(e) if e.kind() == ErrorKind::UnexpectedEof && !raw.is_empty() => {
                        break Ok(());
                    }
                    Err(e) => break Err(e),
                }
            }
        })
        .await
        .map_err(|_| "Read timeout".to_string())?;

        read_res.map_err(|e| format!("Read error: {e}"))?;
        parse_raw_http_response(&raw)
    }
}

fn parse_https_url(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("https://")?;
    let (host, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    Some((host.to_string(), path.to_string()))
}

fn parse_raw_http_response(raw: &[u8]) -> Result<(u16, Vec<(String, String)>, String), String> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .ok_or_else(|| "Malformed HTTP response from relay".to_string())?;

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    resp.parse(&raw[..header_end])
        .map_err(|e| format!("HTTP parse error: {e}"))?;

    let status = resp.code.unwrap_or(502);
    let mut hdrs = Vec::new();
    let mut is_chunked = false;

    for h in resp.headers {
        let name = h.name.to_string();
        let val = String::from_utf8_lossy(h.value).trim().to_string();
        if name.eq_ignore_ascii_case("transfer-encoding") && val.to_lowercase().contains("chunked") {
            is_chunked = true;
        }
        hdrs.push((name, val));
    }

    let body_slice = &raw[header_end..];
    let body_bytes = if is_chunked {
        decode_chunked(body_slice)
    } else {
        body_slice.to_vec()
    };

    Ok((status, hdrs, String::from_utf8_lossy(&body_bytes).to_string()))
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = data.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&data[..crlf]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        if chunk_len == 0 {
            break;
        }
        data = &data[crlf + 2..];
        let take = chunk_len.min(data.len());
        out.extend_from_slice(&data[..take]);
        data = &data[take..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    out
}

struct QueuedRequest {
    item: RelayItem,
    tx: oneshot::Sender<Result<RelayResponse, String>>,
}

#[derive(Clone)]
pub struct RelayClient {
    tx: mpsc::Sender<QueuedRequest>,
    transport: Arc<FrontingTransport>,
    endpoints: Arc<Vec<Arc<ScriptEndpoint>>>,
    daily_quota: u64,
    fronting_enabled: bool,
}

impl RelayClient {
    fn build_http_endpoint_ips(
        config: &Config,
        backend: crate::config::RelayBackend,
        urls: &[String],
    ) -> HashMap<String, Vec<String>> {
        let manual = config.manual_clean_ips_for(backend);
        let mut map = HashMap::new();
        for (idx, u) in urls.iter().enumerate() {
            if let Ok((h, p)) = crate::config::parse_url_for_backend(u, backend) {
                let ips = config.clean_ips_for_url_index(&manual, backend, idx);
                map.insert(format!("{h}|{p}"), ips);
            }
        }
        map
    }

    fn build_http_endpoints(
        urls: Vec<String>,
        fallback_host: String,
        fallback_path: String,
        backend: crate::config::RelayBackend,
    ) -> Vec<Arc<ScriptEndpoint>> {
        let mut eps = Vec::new();
        for u in urls {
            if let Ok((h, p)) = crate::config::parse_url_for_backend(&u, backend) {
                eps.push(Arc::new(ScriptEndpoint::new(format!("{h}|{p}"))));
            }
        }
        if eps.is_empty() {
            eps.push(Arc::new(ScriptEndpoint::new(format!("{fallback_host}|{fallback_path}"))));
        }
        eps
    }

    pub fn new_http_backend(
        config: Arc<Config>,
        backend: crate::config::RelayBackend,
        urls: Vec<String>,
        fallback_host: String,
        fallback_path: String,
        fallback_ips: Vec<String>,
        fragment: TlsFragmentConfig,
    ) -> Self {
        let ep_ips = Self::build_http_endpoint_ips(&config, backend, &urls);
        let custom_sni = config.custom_sni_override_for(backend);
        let transport = Arc::new(FrontingTransport::with_endpoint_ips_policy(
            fallback_ips.clone(),
            ep_ips,
            vec![],
            custom_sni,
            Some((fallback_host.clone(), fallback_path.clone())),
            fragment,
            config.request_timeout_secs,
            config.auto_block_bad_ips,
            config.bad_ip_fail_threshold,
        ));
        let endpoints = Arc::new(Self::build_http_endpoints(
            urls,
            fallback_host,
            fallback_path,
            backend,
        ));
        let (tx, rx) = mpsc::channel::<QueuedRequest>(512);
        tokio::spawn(batch_worker(rx, transport.clone(), config.clone(), endpoints.clone()));
        Self {
            tx,
            transport,
            endpoints,
            daily_quota: 100_000,
            fronting_enabled: !fallback_ips.is_empty(),
        }
    }

    pub fn new_cloudflare(config: Arc<Config>) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let (h, p) = config.cf_host_and_path()?;
        let ips = config.effective_cf_clean_ips();
        let urls = config.all_cf_urls();
        let frag = config.cf_fragment;
        Ok(Self::new_http_backend(config, crate::config::RelayBackend::Cloudflare, urls, h, p, ips, frag))
    }

    pub fn new_vercel(config: Arc<Config>) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let (h, p) = config.vercel_host_and_path()?;
        let ips = config.effective_vercel_clean_ips();
        let urls = config.all_vercel_urls();
        let frag = config.vercel_fragment;
        Ok(Self::new_http_backend(config, crate::config::RelayBackend::Vercel, urls, h, p, ips, frag))
    }

    pub fn new_netlify(config: Arc<Config>) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let (h, p) = config.netlify_host_and_path()?;
        let ips = config.effective_netlify_clean_ips();
        let urls = config.all_netlify_urls();
        let frag = config.netlify_fragment;
        Ok(Self::new_http_backend(config, crate::config::RelayBackend::Netlify, urls, h, p, ips, frag))
    }

    pub fn new_render(config: Arc<Config>) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let (h, p) = config.render_host_and_path()?;
        let ips = config.effective_render_clean_ips();
        let urls = config.all_render_urls();
        let frag = config.render_fragment;
        Ok(Self::new_http_backend(config, crate::config::RelayBackend::Render, urls, h, p, ips, frag))
    }

    pub fn new_custom(config: Arc<Config>) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let c = config.active_custom()?.clone();
        let (h, p) = c.host_and_path()?;
        let ips = config.effective_active_custom_clean_ips();
        let urls = c.all_urls();
        let frag = c.fragment;
        Ok(Self::new_http_backend(config, crate::config::RelayBackend::Custom, urls, h, p, ips, frag))
    }

    pub fn new_supabase(config: Arc<Config>) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let (h, p) = config.supabase_host_and_path()?;
        let ips = config.effective_supabase_clean_ips();
        let urls = config.all_supabase_urls();
        let frag = config.supabase_fragment;
        Ok(Self::new_http_backend(config, crate::config::RelayBackend::Supabase, urls, h, p, ips, frag))
    }

    pub fn new(config: Arc<Config>) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let transport = Arc::new(FrontingTransport::new_with_policy(
            config.effective_google_clean_ips(),
            config.sni_pool.clone(),
            config.request_timeout_secs,
            config.auto_block_bad_ips,
            config.bad_ip_fail_threshold,
        ));

        let ids = config.parsed_script_ids();
        let endpoints: Arc<Vec<Arc<ScriptEndpoint>>> = Arc::new(
            ids.into_iter()
                .map(|id| Arc::new(ScriptEndpoint::new(id)))
                .collect(),
        );

        let (tx, rx) = mpsc::channel::<QueuedRequest>(512);
        let ep_worker = endpoints.clone();
        let cfg_worker = config.clone();
        tokio::spawn(batch_worker(rx, transport.clone(), cfg_worker, ep_worker));

        let ep_monitor = endpoints.clone();
        let quota = config.daily_quota_per_script;
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            interval.tick().await;
            loop {
                interval.tick().await;
                print_pool_summary(&ep_monitor, quota).await;
            }
        });

        Ok(Self {
            tx,
            transport,
            endpoints,
            daily_quota: config.daily_quota_per_script,
            fronting_enabled: !config.effective_google_clean_ips().is_empty(),
        })
    }

    pub fn script_count(&self) -> usize {
        self.endpoints.len()
    }

    pub fn is_fronting_enabled(&self) -> bool {
        self.fronting_enabled
    }

    pub async fn open_direct_tls(&self) -> Result<TlsStream<TcpStream>, String> {
        self.transport.open_direct_tls().await
    }

    pub async fn send(&self, item: RelayItem) -> Result<RelayResponse, String> {
        let (resp_tx, resp_rx) = oneshot::channel();
        self.tx
            .send(QueuedRequest { item, tx: resp_tx })
            .await
            .map_err(|_| "Relay worker closed".to_string())?;

        resp_rx
            .await
            .map_err(|_| "Relay response channel dropped".to_string())?
    }

    pub async fn status_report(&self) -> Vec<ScriptStatusReport> {
        collect_status_report(&self.endpoints, self.daily_quota).await
    }
}

async fn collect_status_report(
    endpoints: &[Arc<ScriptEndpoint>],
    daily_quota: u64,
) -> Vec<ScriptStatusReport> {
    let mut out = Vec::with_capacity(endpoints.len());
    for ep in endpoints {
        let state = *ep.state.read().await;
        let status_str = match state {
            HealthState::Healthy => "healthy".to_string(),
            HealthState::Cooldown(until) => {
                let rem = until.saturating_duration_since(Instant::now()).as_secs();
                format!("cooldown({rem}s)")
            }
            HealthState::Dead => "dead".to_string(),
        };
        let local_calls = ep.calls_used.load(Ordering::Relaxed);
        let server_calls = ep.server_quota_used.load(Ordering::Relaxed);
        let calls = if server_calls > 0 { server_calls } else { local_calls };

        let pct = if daily_quota > 0 {
            ((calls as f64 / daily_quota as f64) * 100.0).min(100.0)
        } else {
            0.0
        };
        let err = ep.last_error.read().await.clone();
        out.push(ScriptStatusReport {
            script_id: ep.id.clone(),
            short_id: ep.short_id(),
            status: status_str,
            inflight: ep.inflight.load(Ordering::Relaxed),
            calls_used: calls,
            daily_quota,
            quota_lost_percent: (pct * 100.0).round() / 100.0,
            calls_failed: ep.calls_failed.load(Ordering::Relaxed),
            bytes_sent: ep.bytes_sent.load(Ordering::Relaxed),
            bytes_received: ep.bytes_received.load(Ordering::Relaxed),
            avg_latency_ms: ep.avg_latency_ms.load(Ordering::Relaxed),
            last_error: err,
        });
    }
    out
}

async fn print_pool_summary(endpoints: &[Arc<ScriptEndpoint>], daily_quota: u64) {
    let reports = collect_status_report(endpoints, daily_quota).await;
    let total_calls: u64 = reports.iter().map(|r| r.calls_used).sum();
    if total_calls == 0 && reports.iter().all(|r| r.status == "healthy") {
        return;
    }

    println!("--- Script Pool Status ({} scripts) ---", reports.len());
    for (idx, r) in reports.iter().enumerate() {
        let mb = (r.bytes_sent + r.bytes_received) as f64 / (1024.0 * 1024.0);
        println!(
            "  #{:<2} {} | {:<12} | Calls: {}/{} ({:.2}% lost) | Data: {:.2} MB | Latency: {}ms",
            idx + 1,
            r.short_id,
            r.status,
            r.calls_used,
            r.daily_quota,
            r.quota_lost_percent,
            mb,
            r.avg_latency_ms
        );
    }
}

async fn pick_best_endpoint(
    endpoints: &[Arc<ScriptEndpoint>],
    exclude_ids: &[String],
) -> Option<Arc<ScriptEndpoint>> {
    let mut best: Option<(usize, u64, Arc<ScriptEndpoint>)> = None;

    for ep in endpoints {
        if exclude_ids.contains(&ep.id) {
            continue;
        }
        if !ep.is_available().await {
            continue;
        }
        let inflight = ep.inflight.load(Ordering::Relaxed);
        let lat = ep.avg_latency_ms.load(Ordering::Relaxed);
        match &best {
            None => best = Some((inflight, lat, ep.clone())),
            Some((b_inf, b_lat, _)) => {
                if inflight < *b_inf || (inflight == *b_inf && lat < *b_lat) {
                    best = Some((inflight, lat, ep.clone()));
                }
            }
        }
    }

    best.map(|(_, _, ep)| ep)
}

async fn batch_worker(
    mut rx: mpsc::Receiver<QueuedRequest>,
    transport: Arc<FrontingTransport>,
    config: Arc<Config>,
    endpoints: Arc<Vec<Arc<ScriptEndpoint>>>,
) {
    let window = Duration::from_millis(config.batch_window_ms);
    let max_batch = config.max_batch_size.max(1);

    while let Some(first) = rx.recv().await {
        let mut batch = vec![first];

        if max_batch > 1 && config.batch_window_ms > 0 {
            let deadline = tokio::time::Instant::now() + window;
            while batch.len() < max_batch {
                match tokio::time::timeout_at(deadline, rx.recv()).await {
                    Ok(Some(req)) => batch.push(req),
                    _ => break,
                }
            }
        }

        let t_clone = transport.clone();
        let cfg_clone = config.clone();
        let ep_clone = endpoints.clone();
        tokio::spawn(async move {
            dispatch_with_failover(t_clone, cfg_clone, ep_clone, batch).await;
        });
    }
}

async fn dispatch_with_failover(
    transport: Arc<FrontingTransport>,
    config: Arc<Config>,
    endpoints: Arc<Vec<Arc<ScriptEndpoint>>>,
    batch: Vec<QueuedRequest>,
) {
    let max_attempts = endpoints.len().max(1);
    let mut tried_ids = Vec::new();
    let items: Vec<RelayItem> = batch.iter().map(|q| q.item.clone()).collect();

    for attempt in 0..max_attempts {
        let Some(ep) = pick_best_endpoint(&endpoints, &tried_ids).await else {
            let msg = "All relay endpoints are dead or in cooldown".to_string();
            for req in batch {
                let _ = req.tx.send(Err(msg.clone()));
            }
            return;
        };

        tried_ids.push(ep.id.clone());
        ep.inflight.fetch_add(1, Ordering::Relaxed);
        let started = Instant::now();

        let outcome = send_to_endpoint(&transport, config.effective_auth_key(), &ep, &items).await;
        ep.inflight.fetch_sub(1, Ordering::Relaxed);

        match outcome {
            Ok((responses, sent_bytes, recv_bytes, server_quota)) => {
                let elapsed = started.elapsed().as_millis() as u64;
                ep.mark_success(
                    items.len() as u64,
                    sent_bytes,
                    recv_bytes,
                    elapsed,
                    server_quota,
                )
                .await;

                let mut iter = responses.into_iter();
                for req in batch {
                    match iter.next() {
                        Some(r) => {
                            let _ = req.tx.send(Ok(r));
                        }
                        None => {
                            let _ = req.tx.send(Err("Missing item in batch response".into()));
                        }
                    }
                }
                return;
            }
            Err(SendFailure::Dead(reason)) => {
                ep.mark_dead(reason.clone()).await;
                if attempt + 1 == max_attempts {
                    for req in batch {
                        let _ = req.tx.send(Err(reason.clone()));
                    }
                    return;
                }
            }
            Err(SendFailure::Cooldown(secs, reason)) => {
                if endpoints.len() > 1 {
                    ep.mark_cooldown(secs, reason.clone()).await;
                } else {
                    ep.mark_error_no_cooldown(reason.clone()).await;
                }
                if attempt + 1 == max_attempts {
                    for req in batch {
                        let _ = req.tx.send(Err(reason.clone()));
                    }
                    return;
                }
            }
        }
    }
}

enum SendFailure {
    Dead(String),
    Cooldown(u64, String),
}

async fn send_to_endpoint(
    transport: &FrontingTransport,
    auth_key: &str,
    ep: &ScriptEndpoint,
    items: &[RelayItem],
) -> Result<(Vec<RelayResponse>, u64, u64, Option<u64>), SendFailure> {
    let body_bytes = if items.len() == 1 {
        let item = &items[0];
        let payload = SinglePayload {
            k: auth_key,
            m: &item.m,
            u: &item.u,
            h: &item.h,
            b: &item.b,
            ct: &item.ct,
            r: item.r,
        };
        serde_json::to_vec(&payload).map_err(|e| SendFailure::Cooldown(5, e.to_string()))?
    } else {
        let refs: Vec<&RelayItem> = items.iter().collect();
        let payload = BatchPayload {
            k: auth_key,
            q: refs,
        };
        serde_json::to_vec(&payload).map_err(|e| SendFailure::Cooldown(5, e.to_string()))?
    };

    let sent_len = body_bytes.len() as u64;
    let (status_code, text) = transport
        .post_json(&ep.id, &body_bytes)
        .await
        .map_err(|e| SendFailure::Cooldown(60, e))?;

    if status_code == 404 || status_code == 401 {
        return Err(SendFailure::Dead(format!(
            "HTTP {status_code} from relay"
        )));
    }
    if status_code == 403 {
        return Err(SendFailure::Cooldown(
            30,
            "HTTP 403 from relay (edge IP or WAF block)".into(),
        ));
    }
    if status_code == 429 {
        return Err(SendFailure::Cooldown(60, "HTTP 429 rate limited".into()));
    }

    let recv_len = text.len() as u64;

    if text.trim_start().starts_with('<') {
        if text.contains("Service invoked too many times") || text.contains("Bandwidth quota") {
            return Err(SendFailure::Cooldown(
                120,
                "Google daily/rate quota reached".into(),
            ));
        }
        return Err(SendFailure::Dead(
            "Returned HTML instead of JSON (invalid script_id or wrong auth_key)".into(),
        ));
    }

    if items.len() == 1 {
        let parsed: RelayResponse = serde_json::from_str(&text)
            .map_err(|_| SendFailure::Dead("Invalid JSON from relay".into()))?;
        if let Some(ref err) = parsed.e {
            if err == "unauthorized" {
                return Err(SendFailure::Dead("Unauthorized (wrong auth_key)".into()));
            }
        }
        let sq = parsed.quota_used;
        Ok((vec![parsed], sent_len, recv_len, sq))
    } else {
        let parsed: BatchResponse = serde_json::from_str(&text)
            .map_err(|_| SendFailure::Dead("Invalid batch JSON from relay".into()))?;
        if let Some(err) = parsed.e {
            if err == "unauthorized" {
                return Err(SendFailure::Dead("Unauthorized (wrong auth_key)".into()));
            }
            return Err(SendFailure::Cooldown(
                15,
                format!("Apps Script error: {err}"),
            ));
        }
        let sq = parsed.quota_used;
        Ok((parsed.q.unwrap_or_default(), sent_len, recv_len, sq))
    }
}

pub fn decode_body(b64: &Option<String>) -> Vec<u8> {
    match b64 {
        Some(s) if !s.is_empty() => B64.decode(s).unwrap_or_default(),
        _ => Vec::new(),
    }
}
