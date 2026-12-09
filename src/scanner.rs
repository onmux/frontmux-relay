use crate::config::TlsFragmentConfig;
use crate::fragment::FragmentStream;
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use serde::{Deserialize, Serialize};
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;

/// Default Google edge / GFE IPv4 CIDR ranges for scanning.
const DEFAULT_GOOGLE_CIDRS: &[&str] = &[
    "142.250.0.0/16",
    "172.217.0.0/16",
    "216.58.192.0/19",
    "74.125.0.0/16",
    "64.233.160.0/19",
    "108.177.8.0/21",
    "173.194.0.0/16",
    "209.85.128.0/17",
];

/// Official Cloudflare Anycast IPv4 CIDR ranges (https://www.cloudflare.com/ips/).
const DEFAULT_CLOUDFLARE_CIDRS: &[&str] = &[
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "162.158.0.0/15",
    "162.159.0.0/16",
    "188.114.96.0/20",
    "141.101.64.0/18",
    "198.41.128.0/17",
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "131.0.72.0/22",
    "190.93.240.0/20",
    "197.234.240.0/22",
    "108.162.192.0/18",
];

/// Official Fastly CDN Anycast IPv4 CIDR ranges (https://api.fastly.com/public-ip-list).
const DEFAULT_FASTLY_CIDRS: &[&str] = &[
    "23.235.32.0/20",
    "43.249.72.0/22",
    "103.244.50.0/24",
    "103.245.222.0/23",
    "103.245.224.0/24",
    "104.156.80.0/20",
    "140.248.64.0/18",
    "140.248.128.0/17",
    "146.75.0.0/17",
    "151.101.0.0/16",
    "157.52.64.0/18",
    "167.82.0.0/17",
    "167.82.128.0/20",
    "167.82.160.0/20",
    "167.82.224.0/20",
    "172.111.64.0/18",
    "185.31.16.0/22",
    "199.27.72.0/21",
    "199.232.0.0/16",
];

/// Verified Vercel Anycast / Edge IPv4 CIDR ranges (AS922).
const DEFAULT_VERCEL_CIDRS: &[&str] = &[
    "76.76.21.0/24",
    "66.33.60.0/24",
    "64.29.17.0/24",
    "198.169.1.0/24",
    "198.169.2.0/24",
    "216.150.1.0/24",
    "216.150.16.0/24",
    "216.198.79.0/24",
    "216.230.84.0/24",
    "216.230.86.0/24",
    "64.239.109.0/24",
    "64.239.123.0/24",
    "143.13.0.0/16",
    "155.121.0.0/16",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanTarget {
    Cloudflare,
    Google,
    Fastly,
    Vercel,
}

impl ScanTarget {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare",
            Self::Google => "google",
            Self::Fastly => "fastly",
            Self::Vercel => "vercel",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::Cloudflare => "Cloudflare",
            Self::Google => "Google",
            Self::Fastly => "Fastly",
            Self::Vercel => "Vercel",
        }
    }

    pub fn default_sni(&self) -> &'static str {
        match self {
            Self::Cloudflare => "speed.cloudflare.com",
            Self::Google => "www.google.com",
            Self::Fastly => "www.fastly.com",
            Self::Vercel => "vercel.com",
        }
    }

    pub fn default_sni_pool(&self) -> &'static [&'static str] {
        match self {
            Self::Cloudflare => &[
                "speed.cloudflare.com",
                "cdnjs.cloudflare.com",
                "developers.cloudflare.com",
                "blog.cloudflare.com",
                "one.one.one.one",
                "www.cloudflare.com",
            ],
            Self::Google => &[
                "www.google.com",
                "fonts.googleapis.com",
                "ajax.googleapis.com",
                "maps.googleapis.com",
                "accounts.google.com",
                "drive.google.com",
            ],
            Self::Fastly => &[
                "www.fastly.com",
                "api.fastly.com",
                "pypi.org",
                "rubygems.org",
                "cdn.jsdelivr.net",
            ],
            Self::Vercel => &[
                "vercel.com",
                "nextjs.org",
                "tailwindcss.com",
                "svelte.dev",
                "astro.build",
            ],
        }
    }

    pub fn cidrs(&self) -> &'static [&'static str] {
        match self {
            Self::Cloudflare => DEFAULT_CLOUDFLARE_CIDRS,
            Self::Google => DEFAULT_GOOGLE_CIDRS,
            Self::Fastly => DEFAULT_FASTLY_CIDRS,
            Self::Vercel => DEFAULT_VERCEL_CIDRS,
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "cloudflare" | "cf" => Some(Self::Cloudflare),
            "google" | "gfe" => Some(Self::Google),
            "fastly" => Some(Self::Fastly),
            "vercel" => Some(Self::Vercel),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanMode {
    Blink,
    Quick,
    Standard,
    Deep,
    Bathyal,
    Abyssal,
}

impl ScanMode {
    pub fn from_str(s: &str) -> Self {
        match s.trim().to_lowercase().as_str() {
            "blink" | "1" => Self::Blink,
            "quick" | "fast" | "turbo" | "2" => Self::Quick,
            "standard" | "normal" | "balanced" | "safe" | "3" => Self::Standard,
            "deep" | "thorough" | "4" => Self::Deep,
            "bathyal" | "5" => Self::Bathyal,
            "abyssal" | "6" => Self::Abyssal,
            _ => Self::Standard,
        }
    }

    pub fn default_count(&self) -> usize {
        match self {
            Self::Blink => 100,
            Self::Quick => 200,
            Self::Standard => 500,
            Self::Deep => 1000,
            Self::Bathyal => 1500,
            Self::Abyssal => 1500,
        }
    }

    pub fn default_concurrency(&self) -> usize {
        match self {
            Self::Blink => 48,
            Self::Quick => 48,
            Self::Standard => 48,
            Self::Deep => 56,
            Self::Bathyal => 60,
            Self::Abyssal => 60,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Blink => "blink",
            Self::Quick => "quick",
            Self::Standard => "standard",
            Self::Deep => "deep",
            Self::Bathyal => "bathyal",
            Self::Abyssal => "abyssal",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub ip: String,
    pub sni: String,
    pub colo: String,
    #[allow(dead_code)]
    pub tcp_ms: u64,
    #[allow(dead_code)]
    pub tls_ms: u64,
    pub total_ms: u64,
    pub jitter_ms: u64,
    pub http_status: u16,
}

/// Runs a 4-stage Clean IP scanner (TCP -> TLS -> Real Data Check -> Stability/Jitter Pass).
pub async fn run_smart_scanner(
    target: ScanTarget,
    mode: ScanMode,
    custom_cidrs: &[String],
    sni_pool: &[String],
    fragment: TlsFragmentConfig,
    count_override: Option<usize>,
    conc_override: Option<usize>,
) -> Vec<ScanResult> {
    let cidrs: Vec<&str> = if custom_cidrs.is_empty() {
        target.cidrs().to_vec()
    } else {
        custom_cidrs.iter().map(|s| s.as_str()).collect()
    };

    let sni_list: Vec<String> = if sni_pool.is_empty() {
        vec![target.default_sni().to_string()]
    } else {
        sni_pool.to_vec()
    };

    let count = count_override.unwrap_or_else(|| mode.default_count()).max(10);
    let concurrency = conc_override.unwrap_or_else(|| mode.default_concurrency()).max(1);

    let root_store = rustls::RootCertStore::from_iter(
        webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
    );
    let tls_cfg = Arc::new(
        ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    );
    let connector = TlsConnector::from(tls_cfg);

    let target_label = target.display_name();
    let interactive_stop = matches!(
        mode,
        ScanMode::Standard | ScanMode::Deep | ScanMode::Bathyal | ScanMode::Abyssal
    );
    let stop_flag = Arc::new(AtomicBool::new(false));

    if mode == ScanMode::Abyssal {
        println!(
            "[Scan] Mode: abyssal (continuous) | Target: {} (conc: {}, SNI: {}, frag: {})",
            target_label, concurrency, format!("{} (+{} pool)", sni_list[0], sni_list.len().saturating_sub(1)), fragment.enabled
        );
    } else {
        println!(
            "[Scan] Mode: {} | Target: {} ({} IPs, conc: {}, SNI: {}, frag: {})",
            mode.as_str(),
            target_label,
            count,
            concurrency,
            format!("{} (+{} pool)", sni_list[0], sni_list.len().saturating_sub(1)),
            fragment.enabled
        );
    }

    let _tty_guard = if interactive_stop {
        let guard = RawTtyGuard::enter();
        if guard.is_raw() {
            println!("[Scan] Press Ctrl+S or 's' anytime to stop & save found IPs.");
        } else {
            println!("[Scan] Press Ctrl+S or 's' + Enter anytime to stop & save found IPs.");
        }
        let stop_stdin = stop_flag.clone();
        let raw_mode = guard.is_raw();
        std::thread::spawn(move || {
            if raw_mode {
                #[cfg(unix)]
                {
                    use std::io::Read;
                    if let Ok(mut tty) = std::fs::OpenOptions::new().read(true).open("/dev/tty") {
                        let mut buf = [0u8; 1];
                        while !stop_stdin.load(Ordering::Relaxed) {
                            match tty.read(&mut buf) {
                                Ok(0) => continue,
                                Ok(_) => {
                                    let b = buf[0];
                                    if b == 0x13 || b == b's' || b == b'S' || b == b'q' || b == b'Q' {
                                        println!("[Scan] Stop requested. Finishing active probes & saving...");
                                        stop_stdin.store(true, Ordering::SeqCst);
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        return;
                    }
                }
                #[cfg(windows)]
                {
                    use std::io::Read;
                    let mut stdin = std::io::stdin();
                    let mut buf = [0u8; 1];
                    while !stop_stdin.load(Ordering::Relaxed) {
                        if win_console_wait_input(200) {
                            match stdin.read(&mut buf) {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {
                                    let b = buf[0];
                                    if b == 0x13 || b == b's' || b == b'S' || b == b'q' || b == b'Q' {
                                        println!("[Scan] Stop requested. Finishing active probes & saving...");
                                        stop_stdin.store(true, Ordering::SeqCst);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    return;
                }
            }
            let mut line = String::new();
            while !stop_stdin.load(Ordering::Relaxed) {
                line.clear();
                match std::io::stdin().read_line(&mut line) {
                    Ok(0) => {
                        stop_stdin.store(true, Ordering::SeqCst);
                        break;
                    }
                    Ok(_) => {
                        let has_ctrl_s = line.as_bytes().contains(&0x13);
                        let cmd = line.trim().to_lowercase();
                        if has_ctrl_s || cmd == "s" || cmd == "stop" || cmd == "q" || cmd == "quit" {
                            println!("[Scan] Stop requested. Finishing active probes & saving...");
                            stop_stdin.store(true, Ordering::SeqCst);
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        Some(guard)
    } else {
        None
    };

    match target {
        ScanTarget::Google => println!("[Scan] Stages: TCP -> TLS (Front SNI) -> HTTP 200/302 -> Stability Pass"),
        ScanTarget::Cloudflare => println!("[Scan] Stages: TCP -> TLS -> /cdn-cgi/trace (colo=) -> Stability Pass"),
        ScanTarget::Fastly => println!("[Scan] Stages: TCP -> TLS -> Fastly Edge HTTP -> Stability Pass"),
        ScanTarget::Vercel => println!("[Scan] Stages: TCP -> TLS -> Vercel Edge HTTP -> Stability Pass"),
    }

    let sem = Arc::new(Semaphore::new(concurrency));
    let completed = Arc::new(AtomicUsize::new(0));
    let found_count = Arc::new(AtomicUsize::new(0));
    let mut initial_clean: Vec<ScanResult> = Vec::new();
    let mut seen_ips = std::collections::HashSet::new();
    let mut wave = 0usize;

    loop {
        if stop_flag.load(Ordering::Relaxed) {
            break;
        }
        wave += 1;
        let batch_size = if mode == ScanMode::Abyssal { 300 } else { count };
        let candidates = sample_ips_from_cidrs(&cidrs, batch_size);
        if candidates.is_empty() {
            if wave == 1 {
                eprintln!("[Scan] No valid IP ranges to scan.");
                return Vec::new();
            }
            break;
        }
        if mode == ScanMode::Abyssal {
            println!("[Scan] Abyssal wave #{wave} ({} IPs)...", candidates.len());
        }

        let total_wave = candidates.len();
        let mut handles = Vec::with_capacity(total_wave);

        for (idx, ip) in candidates.into_iter().enumerate() {
            if stop_flag.load(Ordering::Relaxed) {
                break;
            }
            let permit = sem.clone().acquire_owned().await.unwrap();
            let conn = connector.clone();
            let sni = sni_list[idx % sni_list.len()].clone();
            let done_counter = completed.clone();
            let found_counter = found_count.clone();
            let sf = stop_flag.clone();

            handles.push(tokio::spawn(async move {
                if sf.load(Ordering::Relaxed) {
                    drop(permit);
                    return None;
                }
                let res = probe_single_ip(ip, target, &sni, fragment, &conn).await;
                if res.is_some() {
                    found_counter.fetch_add(1, Ordering::Relaxed);
                }
                let done = done_counter.fetch_add(1, Ordering::Relaxed) + 1;
                if done % 25 == 0 || (mode != ScanMode::Abyssal && done == total_wave) {
                    if interactive_stop {
                        println!(
                            "[Scan] Progress: {done}{} (found: {}) [Ctrl+S / 's': stop & save]",
                            if mode == ScanMode::Abyssal { String::new() } else { format!("/{total_wave}") },
                            found_counter.load(Ordering::Relaxed)
                        );
                    } else {
                        println!("[Scan] Progress: {done}/{total_wave} (found: {})", found_counter.load(Ordering::Relaxed));
                    }
                }
                drop(permit);
                res
            }));
        }

        for h in handles {
            if let Ok(Some(res)) = h.await {
                if seen_ips.insert(res.ip.clone()) {
                    initial_clean.push(res);
                }
            }
        }

        if mode != ScanMode::Abyssal {
            break;
        }
    }

    stop_flag.store(true, Ordering::SeqCst);
    drop(_tty_guard);

    if initial_clean.is_empty() {
        return Vec::new();
    }

    initial_clean.sort_by_key(|r| r.total_ms);

    let shortlist_len = initial_clean.len().min(30);
    println!("[Scan] Verifying stability & jitter on top {shortlist_len} candidates...");
    let mut verify_handles = Vec::with_capacity(shortlist_len);

    for mut cand in initial_clean.into_iter().take(shortlist_len) {
        let conn = connector.clone();
        verify_handles.push(tokio::spawn(async move {
            let ip = cand.ip.parse::<Ipv4Addr>().ok()?;
            let mut samples = vec![cand.total_ms];
            let mut passed = 1usize;
            for _ in 0..2 {
                if let Some(p2) = probe_single_ip(ip, target, &cand.sni, fragment, &conn).await {
                    samples.push(p2.total_ms);
                    passed += 1;
                }
            }
            if passed == 3 {
                let min_v = *samples.iter().min().unwrap_or(&cand.total_ms);
                let max_v = *samples.iter().max().unwrap_or(&cand.total_ms);
                let avg_v = samples.iter().sum::<u64>() / (samples.len() as u64);
                cand.total_ms = avg_v;
                cand.jitter_ms = max_v.saturating_sub(min_v);
                Some(cand)
            } else {
                None
            }
        }));
    }

    let mut verified = Vec::with_capacity(shortlist_len);
    for h in verify_handles {
        if let Ok(Some(c)) = h.await {
            verified.push(c);
        }
    }

    verified.sort_by_key(|r| r.total_ms + (r.jitter_ms / 2));
    verified
}

async fn probe_single_ip(
    ip: Ipv4Addr,
    target: ScanTarget,
    sni: &str,
    fragment: TlsFragmentConfig,
    connector: &TlsConnector,
) -> Option<ScanResult> {
    let addr = SocketAddr::from((ip, 443));
    let started = Instant::now();

    let tcp = tokio::time::timeout(Duration::from_millis(1200), TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let _ = tcp.set_nodelay(true);
    let tcp_ms = started.elapsed().as_millis() as u64;

    let frag_stream = FragmentStream::new(tcp, fragment);
    let server_name = ServerName::try_from(sni.to_string()).ok()?;
    let mut tls = tokio::time::timeout(
        Duration::from_millis(1800),
        connector.connect(server_name, frag_stream),
    )
    .await
    .ok()?
    .ok()?;
    let tls_ms = started.elapsed().as_millis() as u64;

    let probe_req = match target {
        ScanTarget::Google => {
            "HEAD / HTTP/1.1\r\nHost: script.google.com\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n".to_string()
        }
        ScanTarget::Cloudflare => {
            format!("GET /cdn-cgi/trace HTTP/1.1\r\nHost: {sni}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n")
        }
        ScanTarget::Fastly | ScanTarget::Vercel => {
            format!("HEAD / HTTP/1.1\r\nHost: {sni}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n")
        }
    };

    tokio::time::timeout(Duration::from_millis(1500), async {
        tls.write_all(probe_req.as_bytes()).await?;
        tls.flush().await
    })
    .await
    .ok()?
    .ok()?;

    // Read across multiple chunks so HTTP headers + body (e.g. /cdn-cgi/trace colo=) are never truncated
    let mut full_buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 1024];
    for _ in 0..4 {
        match tokio::time::timeout(Duration::from_millis(1200), tls.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                full_buf.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&full_buf);
                if target != ScanTarget::Cloudflare && text.contains("\r\n\r\n") {
                    break;
                }
                if target == ScanTarget::Cloudflare && text.contains("colo=") {
                    break;
                }
                if full_buf.len() >= 4096 {
                    break;
                }
            }
            Ok(Err(e)) if e.kind() == ErrorKind::UnexpectedEof => break,
            _ => break,
        }
    }

    if full_buf.is_empty() {
        return None;
    }

    let resp_text = String::from_utf8_lossy(&full_buf);
    let status = parse_http_status(&resp_text)?;
    let colo = match target {
        ScanTarget::Google => {
            if !matches!(status, 200 | 301 | 302) {
                return None;
            }
            "GFE".to_string()
        }
        ScanTarget::Cloudflare => {
            if status == 200 && resp_text.contains("colo=") {
                extract_colo(&resp_text).unwrap_or_else(|| "CF".to_string())
            } else {
                return None;
            }
        }
        ScanTarget::Fastly => {
            if !(200..500).contains(&status) || matches!(status, 403 | 407 | 429 | 451) {
                return None;
            }
            "FSL".to_string()
        }
        ScanTarget::Vercel => {
            if !(200..500).contains(&status) || matches!(status, 403 | 407 | 429 | 451) {
                return None;
            }
            "VRC".to_string()
        }
    };

    let total_ms = started.elapsed().as_millis() as u64;
    Some(ScanResult {
        ip: ip.to_string(),
        sni: sni.to_string(),
        colo,
        tcp_ms,
        tls_ms,
        total_ms,
        jitter_ms: 0,
        http_status: status,
    })
}

fn extract_colo(text: &str) -> Option<String> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("colo=") {
            let val = rest.trim();
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn parse_http_status(head: &str) -> Option<u16> {
    let line = head.lines().next()?;
    if !line.starts_with("HTTP/") {
        return None;
    }
    let code_str = line.split_whitespace().nth(1)?;
    code_str.parse::<u16>().ok()
}

fn sample_ips_from_cidrs(cidrs: &[&str], count: usize) -> Vec<Ipv4Addr> {
    let parsed: Vec<(u32, u32)> = cidrs.iter().filter_map(|c| parse_cidr(c)).collect();
    if parsed.is_empty() {
        return Vec::new();
    }

    let mut seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    if seed == 0 {
        seed = 1;
    }

    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;

        let (net, host_mask) = parsed[i % parsed.len()];
        let rand_host = (seed as u32) & host_mask;
        let mut ip_u32 = net | rand_host;
        if (ip_u32 & 0xFF) == 0 || (ip_u32 & 0xFF) == 255 {
            ip_u32 = (ip_u32 & !0xFF) | 1;
        }
        out.push(Ipv4Addr::from(ip_u32));
    }
    out
}

fn parse_cidr(cidr: &str) -> Option<(u32, u32)> {
    let (ip_str, prefix_str) = cidr.trim().split_once('/')?;
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let prefix: u32 = prefix_str.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let net_mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    let host_mask = !net_mask;
    Some((u32::from(ip) & net_mask, host_mask))
}

fn ip_in_cidrs(ip: Ipv4Addr, cidrs: &[&str]) -> bool {
    let ip_u32 = u32::from(ip);
    for cidr in cidrs {
        if let Some((net, host_mask)) = parse_cidr(cidr) {
            if (ip_u32 & !host_mask) == net {
                return true;
            }
        }
    }
    false
}

pub fn is_cloudflare_ip(ip: Ipv4Addr) -> bool {
    ip_in_cidrs(ip, DEFAULT_CLOUDFLARE_CIDRS)
}

pub fn is_google_ip(ip: Ipv4Addr) -> bool {
    ip_in_cidrs(ip, DEFAULT_GOOGLE_CIDRS)
}

pub fn is_fastly_ip(ip: Ipv4Addr) -> bool {
    ip_in_cidrs(ip, DEFAULT_FASTLY_CIDRS)
}

pub fn is_vercel_ip(ip: Ipv4Addr) -> bool {
    ip_in_cidrs(ip, DEFAULT_VERCEL_CIDRS)
}

fn extract_host(raw_url: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let host_port = without_scheme.split('/').next().unwrap_or("");
    let host = host_port.split(':').next().unwrap_or("").trim().to_lowercase();
    if host.is_empty() { None } else { Some(host) }
}

/// Automatically detects which supported CDN/Edge provider a URL is routed through.
pub async fn detect_url_provider(raw_url: &str) -> Option<ScanTarget> {
    let host = extract_host(raw_url)?;
    if host.ends_with(".workers.dev") || host.ends_with(".pages.dev") {
        return Some(ScanTarget::Cloudflare);
    }
    if host.ends_with(".vercel.app") {
        return Some(ScanTarget::Vercel);
    }
    if host == "script.google.com" || host.ends_with(".googleusercontent.com") {
        return Some(ScanTarget::Google);
    }

    if let Ok(addrs) = tokio::net::lookup_host(format!("{host}:443")).await {
        for addr in addrs {
            if let std::net::IpAddr::V4(v4) = addr.ip() {
                if is_cloudflare_ip(v4) {
                    return Some(ScanTarget::Cloudflare);
                }
                if is_fastly_ip(v4) {
                    return Some(ScanTarget::Fastly);
                }
                if is_vercel_ip(v4) {
                    return Some(ScanTarget::Vercel);
                }
                if is_google_ip(v4) {
                    return Some(ScanTarget::Google);
                }
            }
        }
    }

    // Fallback HTTP header probe
    let root_store = rustls::RootCertStore::from_iter(
        webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
    );
    let tls_cfg = Arc::new(
        ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    );
    let connector = TlsConnector::from(tls_cfg);
    if let Ok(Ok(tcp)) = tokio::time::timeout(
        Duration::from_millis(2000),
        TcpStream::connect(format!("{host}:443")),
    )
    .await
    {
        if let Ok(sni) = ServerName::try_from(host.clone()) {
            if let Ok(Ok(mut tls)) = tokio::time::timeout(
                Duration::from_millis(2500),
                connector.connect(sni, tcp),
            )
            .await
            {
                let req = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
                if tls.write_all(req.as_bytes()).await.is_ok() {
                    let mut buf = [0u8; 1024];
                    if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(2000), tls.read(&mut buf)).await {
                        let lower = String::from_utf8_lossy(&buf[..n]).to_lowercase();
                        if lower.contains("server: cloudflare") || lower.contains("cf-ray:") {
                            return Some(ScanTarget::Cloudflare);
                        }
                        if lower.contains("x-vercel-id:") || lower.contains("server: vercel") {
                            return Some(ScanTarget::Vercel);
                        }
                        if lower.contains("x-served-by: cache-") || lower.contains("via: 1.1 varnish") {
                            return Some(ScanTarget::Fastly);
                        }
                        if lower.contains("server: gse") || lower.contains("server: gws") {
                            return Some(ScanTarget::Google);
                        }
                    }
                }
            }
        }
    }

    None
}

/// Checks if a relay URL is hosted on Cloudflare or proxied behind Cloudflare's Orange Cloud.
pub async fn check_behind_cloudflare(raw_url: &str) -> Result<bool, String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("Relay URL is empty".to_string());
    }
    Ok(detect_url_provider(trimmed).await == Some(ScanTarget::Cloudflare))
}

#[cfg(windows)]
mod win_tty {
    use std::ffi::c_void;
    pub const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
    pub const ENABLE_PROCESSED_INPUT: u32 = 0x0001;
    pub const ENABLE_LINE_INPUT: u32 = 0x0002;
    pub const ENABLE_ECHO_INPUT: u32 = 0x0004;
    pub const ENABLE_WINDOW_INPUT: u32 = 0x0008;
    pub const ENABLE_MOUSE_INPUT: u32 = 0x0010;

    extern "system" {
        pub fn GetStdHandle(nStdHandle: u32) -> *mut c_void;
        pub fn GetConsoleMode(hConsoleHandle: *mut c_void, lpMode: *mut u32) -> i32;
        pub fn SetConsoleMode(hConsoleHandle: *mut c_void, dwMode: u32) -> i32;
        pub fn WaitForSingleObject(hHandle: *mut c_void, dwMilliseconds: u32) -> u32;
    }
}

#[cfg(windows)]
fn win_console_wait_input(timeout_ms: u32) -> bool {
    unsafe {
        let h = win_tty::GetStdHandle(win_tty::STD_INPUT_HANDLE);
        if h.is_null() || h == ((-1isize) as *mut std::ffi::c_void) {
            return false;
        }
        win_tty::WaitForSingleObject(h, timeout_ms) == 0
    }
}

struct RawTtyGuard {
    #[cfg(unix)]
    saved_mode: Option<String>,
    #[cfg(windows)]
    saved_win_mode: Option<u32>,
    #[cfg(not(any(unix, windows)))]
    _unused: (),
}

impl RawTtyGuard {
    #[cfg(unix)]
    fn enter() -> Self {
        use std::process::{Command, Stdio};
        let saved = std::fs::OpenOptions::new()
            .read(true)
            .open("/dev/tty")
            .ok()
            .and_then(|tty| {
                Command::new("stty")
                    .arg("-g")
                    .stdin(Stdio::from(tty))
                    .output()
                    .ok()
            })
            .filter(|out| out.status.success())
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
            .filter(|s| !s.is_empty());

        if let Some(ref _mode) = saved {
            for args in [
                vec!["-icanon", "-echo", "-ixon", "min", "0", "time", "2"],
                vec!["-icanon", "-echo", "-ixon"],
            ] {
                if let Ok(tty) = std::fs::OpenOptions::new().read(true).open("/dev/tty") {
                    let ok = Command::new("stty")
                        .args(&args)
                        .stdin(Stdio::from(tty))
                        .status()
                        .map(|s| s.success())
                        .unwrap_or(false);
                    if ok {
                        return Self { saved_mode: saved };
                    }
                }
            }
        }
        Self { saved_mode: None }
    }

    #[cfg(windows)]
    fn enter() -> Self {
        unsafe {
            let h = win_tty::GetStdHandle(win_tty::STD_INPUT_HANDLE);
            if !h.is_null() && h != ((-1isize) as *mut std::ffi::c_void) {
                let mut mode: u32 = 0;
                if win_tty::GetConsoleMode(h, &mut mode) != 0 {
                    let raw = mode
                        & !(win_tty::ENABLE_LINE_INPUT
                            | win_tty::ENABLE_ECHO_INPUT
                            | win_tty::ENABLE_PROCESSED_INPUT
                            | win_tty::ENABLE_WINDOW_INPUT
                            | win_tty::ENABLE_MOUSE_INPUT);
                    if win_tty::SetConsoleMode(h, raw) != 0 {
                        return Self { saved_win_mode: Some(mode) };
                    }
                }
            }
        }
        Self { saved_win_mode: None }
    }

    #[cfg(not(any(unix, windows)))]
    fn enter() -> Self {
        Self { _unused: () }
    }

    fn is_raw(&self) -> bool {
        #[cfg(unix)]
        { self.saved_mode.is_some() }
        #[cfg(windows)]
        { self.saved_win_mode.is_some() }
        #[cfg(not(any(unix, windows)))]
        { false }
    }
}

impl Drop for RawTtyGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(ref mode) = self.saved_mode {
            use std::process::{Command, Stdio};
            if let Ok(tty) = std::fs::OpenOptions::new().read(true).open("/dev/tty") {
                let _ = Command::new("stty")
                    .arg(mode)
                    .stdin(Stdio::from(tty))
                    .status();
            }
        }
        #[cfg(windows)]
        if let Some(mode) = self.saved_win_mode {
            unsafe {
                let h = win_tty::GetStdHandle(win_tty::STD_INPUT_HANDLE);
                if !h.is_null() && h != ((-1isize) as *mut std::ffi::c_void) {
                    let _ = win_tty::SetConsoleMode(h, mode);
                }
            }
        }
    }
}
