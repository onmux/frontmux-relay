use crate::config::{Config, TlsFragmentConfig};
use crate::fragment::FragmentStream;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

const MAX_MUX_POOL_SIZE: usize = 16;
const HALF_CLOSE_LINGER: Duration = Duration::from_secs(3);

struct IpHealthTracker {
    ip_cooldowns: Mutex<HashMap<String, Instant>>,
    ip_failures: Mutex<HashMap<String, u32>>,
    ip_blocked: Mutex<HashSet<String>>,
    auto_block_bad_ips: bool,
    bad_ip_fail_threshold: u32,
}

impl IpHealthTracker {
    fn new(auto_block_bad_ips: bool, bad_ip_fail_threshold: u32) -> Arc<Self> {
        Arc::new(Self {
            ip_cooldowns: Mutex::new(HashMap::new()),
            ip_failures: Mutex::new(HashMap::new()),
            ip_blocked: Mutex::new(HashSet::new()),
            auto_block_bad_ips,
            bad_ip_fail_threshold: bad_ip_fail_threshold.max(1),
        })
    }

    fn record_success(&self, ip: &str) {
        if !self.auto_block_bad_ips {
            return;
        }
        if let Ok(mut failures) = self.ip_failures.lock() {
            failures.remove(ip);
        }
    }

    fn mark_failure(&self, ip: &str, cooldown_secs: u64, reason: &str) {
        if !self.auto_block_bad_ips {
            return;
        }
        let cnt = if let Ok(mut failures) = self.ip_failures.lock() {
            let entry = failures.entry(ip.to_string()).or_insert(0);
            *entry = entry.saturating_add(1);
            *entry
        } else {
            1
        };
        let threshold = self.bad_ip_fail_threshold.max(1);
        if cnt >= threshold {
            if let Ok(mut blocked) = self.ip_blocked.lock() {
                if blocked.insert(ip.to_string()) {
                    eprintln!(
                        "[Pool] Clean IP {ip} blocked for this session after {cnt} failures ({reason}) — saved config untouched"
                    );
                }
            }
            return;
        }
        if let Ok(mut guard) = self.ip_cooldowns.lock() {
            guard.insert(ip.to_string(), Instant::now() + Duration::from_secs(cooldown_secs));
        }
    }

    fn pick_candidates(&self, pool: &[String], start: usize) -> Vec<String> {
        if pool.is_empty() {
            return Vec::new();
        }
        let n = pool.len();
        let start = start % n;
        let now = Instant::now();
        let mut healthy = Vec::with_capacity(n);
        let mut unblocked = Vec::with_capacity(n);
        let mut fallback = Vec::with_capacity(n);

        let guard = self.ip_cooldowns.lock().ok();
        let blocked = self.ip_blocked.lock().ok();
        for offset in 0..n {
            let cand = &pool[(start + offset) % n];
            fallback.push(cand.clone());
            if self.auto_block_bad_ips {
                if let Some(ref b) = blocked {
                    if b.contains(cand.as_str()) {
                        continue;
                    }
                }
            }
            unblocked.push(cand.clone());
            let is_cool = guard
                .as_ref()
                .and_then(|g| g.get(cand))
                .map(|until| *until <= now)
                .unwrap_or(true);
            if is_cool {
                healthy.push(cand.clone());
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
}
const MUX_OPEN: u8 = 0x01;
const MUX_OPEN_OK: u8 = 0x02;
const MUX_DATA: u8 = 0x03;
const MUX_CLOSE: u8 = 0x04;
const MUX_PING: u8 = 0x05;
const MUX_PONG: u8 = 0x06;

enum OutboundWs {
    Mux(Vec<u8>),
    Pong(Vec<u8>),
}

struct MuxSession {
    tx: mpsc::Sender<OutboundWs>,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>,
    alive: Arc<AtomicBool>,
    active_count: AtomicUsize,
    next_stream_id: AtomicU32,
    active_host: String,
    addr: SocketAddr,
}

struct MuxStreamLease {
    session: Arc<MuxSession>,
}

impl Drop for MuxStreamLease {
    fn drop(&mut self) {
        self.session.active_count.fetch_sub(1, Ordering::AcqRel);
    }
}

enum MuxAcquire {
    Lease(MuxStreamLease),
    SingleStream(TlsStream<FragmentStream<TcpStream>>, Vec<u8>, SocketAddr),
}

impl MuxSession {
    fn from_tls(
        ws_tls: TlsStream<FragmentStream<TcpStream>>,
        initial_ws_bytes: Vec<u8>,
        active_host: String,
        addr: SocketAddr,
        initial_active: usize,
        ip_health: Arc<IpHealthTracker>,
    ) -> Arc<Self> {
        let (tx, mut rx) = mpsc::channel::<OutboundWs>(1024);
        let streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));

        let session = Arc::new(Self {
            tx: tx.clone(),
            streams: streams.clone(),
            alive: alive.clone(),
            active_count: AtomicUsize::new(initial_active),
            next_stream_id: AtomicU32::new(1),
            active_host,
            addr,
        });

        let (mut ws_read, mut ws_write) = tokio::io::split(ws_tls);
        let alive_w = alive.clone();
        let streams_w = streams.clone();
        let ip_w = addr.ip().to_string();
        let ip_health_w = ip_health.clone();

        // Writer + 25s keepalive task
        tokio::spawn(async move {
            let mut mask_seed: u32 = 0x2468_ACE1;
            let mut keepalive = tokio::time::interval(Duration::from_secs(25));
            keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            keepalive.tick().await; // skip immediate first tick

            loop {
                tokio::select! {
                    msg = rx.recv() => {
                        match msg {
                            Some(OutboundWs::Mux(payload)) => {
                                mask_seed = mask_seed.wrapping_mul(1664525).wrapping_add(1013904223);
                                if let Err(e) = write_ws_frame(&mut ws_write, 0x82, &payload, mask_seed.to_be_bytes()).await {
                                    eprintln!("[cf-ws-mux] Write error: {e}");
                                    ip_health_w.mark_failure(&ip_w, 30, &format!("WS mux write error: {e}"));
                                    break;
                                }
                            }
                            Some(OutboundWs::Pong(payload)) => {
                                mask_seed = mask_seed.wrapping_mul(1664525).wrapping_add(1013904223);
                                if write_ws_frame(&mut ws_write, 0x8A, &payload, mask_seed.to_be_bytes()).await.is_err() {
                                    break;
                                }
                            }
                            None => {
                                let _ = ws_write.write_all(&[0x88, 0x80, 0, 0, 0, 0]).await;
                                let _ = ws_write.flush().await;
                                break;
                            }
                        }
                    }
                    _ = keepalive.tick() => {
                        let ping = [MUX_PING, 0, 0, 0, 1];
                        mask_seed = mask_seed.wrapping_mul(1664525).wrapping_add(1013904223);
                        if write_ws_frame(&mut ws_write, 0x82, &ping, mask_seed.to_be_bytes()).await.is_err() {
                            break;
                        }
                    }
                }
            }
            alive_w.store(false, Ordering::Release);
            if let Ok(mut guard) = streams_w.lock() {
                guard.clear();
            }
        });

        let alive_r = alive.clone();
        let streams_r = streams.clone();
        let tx_r = tx;
        let ip_r = addr.ip().to_string();
        let ip_health_r = ip_health;

        // Reader task
        tokio::spawn(async move {
            let mut ws_buf = initial_ws_bytes;
            let mut tmp = [0u8; 32768];
            let mut had_data = false;

            loop {
                while let Some((opcode, payload)) = try_parse_ws_frame(&mut ws_buf) {
                    match opcode {
                        0x0 | 0x2 => {
                            if payload.len() < 5 {
                                continue;
                            }
                            let ftype = payload[0];
                            let sid = u32::from_be_bytes([
                                payload[1], payload[2], payload[3], payload[4],
                            ]);
                            match ftype {
                                MUX_OPEN_OK | MUX_PONG => {}
                                MUX_DATA => {
                                    let data = payload[5..].to_vec();
                                    if data.is_empty() {
                                        continue;
                                    }
                                    if !had_data {
                                        had_data = true;
                                        ip_health_r.record_success(&ip_r);
                                    }
                                    let st_tx = streams_r
                                        .lock()
                                        .ok()
                                        .and_then(|g| g.get(&sid).cloned());
                                    if let Some(st_tx) = st_tx {
                                        if st_tx.send(data).await.is_err() {
                                            if let Ok(mut g) = streams_r.lock() {
                                                g.remove(&sid);
                                            }
                                            let _ = tx_r
                                                .try_send(OutboundWs::Mux(encode_mux_close(sid)));
                                        }
                                    }
                                }
                                MUX_CLOSE => {
                                    if let Ok(mut g) = streams_r.lock() {
                                        g.remove(&sid);
                                    }
                                }
                                _ => {}
                            }
                        }
                        0x9 => {
                            let _ = tx_r.try_send(OutboundWs::Pong(payload));
                        }
                        0x8 => {
                            alive_r.store(false, Ordering::Release);
                            if let Ok(mut g) = streams_r.lock() {
                                g.clear();
                            }
                            return;
                        }
                        _ => {}
                    }
                }

                match ws_read.read(&mut tmp).await {
                    Ok(0) => break,
                    Err(e) => {
                        eprintln!("[cf-ws-mux] Read error: {e}");
                        ip_health_r.mark_failure(&ip_r, 30, &format!("WS mux read error: {e}"));
                        break;
                    }
                    Ok(n) => ws_buf.extend_from_slice(&tmp[..n]),
                }
            }

            alive_r.store(false, Ordering::Release);
            if let Ok(mut g) = streams_r.lock() {
                g.clear();
            }
        });

        session
    }

    fn alloc_stream_id(&self) -> u32 {
        loop {
            let id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }
}

fn encode_mux_open(stream_id: u32, host: &str, port: u16) -> Vec<u8> {
    let hb = host.as_bytes();
    let mut out = Vec::with_capacity(7 + hb.len());
    out.push(MUX_OPEN);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(hb);
    out
}

fn encode_mux_data(stream_id: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + data.len());
    out.push(MUX_DATA);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn encode_mux_close(stream_id: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(5);
    out.push(MUX_CLOSE);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out
}

/// Zero-dependency RFC 6455 WebSocket client for tunneling raw TCP streams
/// through a Cloudflare Worker / Pages endpoint (with optional Custom Domain,
/// WebSocket Multiplexing, and TLS ClientHello fragmentation).
pub struct CfTunnelClient {
    endpoints: Vec<(String, String, String, Vec<String>)>,
    auth_key: String,
    clean_ips: Vec<String>,
    fragment: TlsFragmentConfig,
    ep_idx: AtomicUsize,
    ip_idx: AtomicUsize,
    ip_health: Arc<IpHealthTracker>,
    ep_cooldowns: Mutex<HashMap<usize, Instant>>,
    key_counter: AtomicU64,
    connector: TlsConnector,
    timeout: Duration,
    mux_enabled: bool,
    max_streams_per_mux: usize,
    mux_unsupported: AtomicBool,
    mux_sessions: Mutex<Vec<Arc<MuxSession>>>,
    mux_dial_lock: tokio::sync::Mutex<()>,
}

impl CfTunnelClient {
    pub fn new(config: &Config) -> Result<Arc<Self>, String> {
        let custom_sni = config.cf_sni.trim().to_string();
        let manual = config.cf_clean_ips.clone();
        let mut eps = Vec::new();
        for (idx, u) in config.all_cf_urls().iter().enumerate() {
            if let Ok((h, p)) =
                crate::config::parse_url_for_backend(u, crate::config::RelayBackend::Cloudflare)
            {
                let sni = if custom_sni.is_empty() { h.clone() } else { custom_sni.clone() };
                let ips = config.clean_ips_for_url_index(&manual, crate::config::RelayBackend::Cloudflare, idx);
                eps.push((h, p, sni, ips));
            }
        }
        if eps.is_empty() {
            let (h, p) = config.cf_host_and_path()?;
            let sni = config.effective_cf_sni()?;
            eps.push((h, p, sni, config.effective_cf_clean_ips()));
        }
        Self::from_endpoints(
            eps,
            config.effective_auth_key().to_string(),
            config.effective_cf_clean_ips(),
            config.cf_fragment,
            config.request_timeout_secs,
            config.effective_cf_ws_mux(),
            config.effective_mux_max_streams(crate::config::RelayBackend::Cloudflare),
            config.auto_block_bad_ips,
            config.bad_ip_fail_threshold,
        )
    }

    pub fn new_render(config: &Config) -> Result<Arc<Self>, String> {
        let custom_sni = config.render_sni.trim().to_string();
        let manual = config.render_clean_ips.clone();
        let mut eps = Vec::new();
        for (idx, u) in config.all_render_urls().iter().enumerate() {
            if let Ok((h, p)) =
                crate::config::parse_url_for_backend(u, crate::config::RelayBackend::Render)
            {
                let sni = if custom_sni.is_empty() { h.clone() } else { custom_sni.clone() };
                let ips = config.clean_ips_for_url_index(&manual, crate::config::RelayBackend::Render, idx);
                eps.push((h, p, sni, ips));
            }
        }
        if eps.is_empty() {
            let (h, p) = config.render_host_and_path()?;
            let sni = config.effective_render_sni()?;
            eps.push((h, p, sni, config.effective_render_clean_ips()));
        }
        Self::from_endpoints(
            eps,
            config.effective_auth_key().to_string(),
            config.effective_render_clean_ips(),
            config.render_fragment,
            config.request_timeout_secs,
            config.effective_render_ws_mux(),
            config.effective_mux_max_streams(crate::config::RelayBackend::Render),
            config.auto_block_bad_ips,
            config.bad_ip_fail_threshold,
        )
    }

    pub fn new_custom(config: &Config) -> Result<Arc<Self>, String> {
        let c = config.active_custom()?;
        let custom_sni = c.sni.trim().to_string();
        let manual = c.clean_ips.clone();
        let mut eps = Vec::new();
        for (idx, u) in c.all_urls().iter().enumerate() {
            if let Ok((h, p)) =
                crate::config::parse_url_for_backend(u, crate::config::RelayBackend::Custom)
            {
                let sni = if custom_sni.is_empty() { h.clone() } else { custom_sni.clone() };
                let ips = config.clean_ips_for_url_index(&manual, crate::config::RelayBackend::Custom, idx);
                eps.push((h, p, sni, ips));
            }
        }
        if eps.is_empty() {
            let (h, p) = c.host_and_path()?;
            let sni = c.effective_sni()?;
            eps.push((h, p, sni, config.effective_active_custom_clean_ips()));
        }
        Self::from_endpoints(
            eps,
            config.effective_auth_key().to_string(),
            config.effective_active_custom_clean_ips(),
            c.fragment,
            config.request_timeout_secs,
            c.effective_ws_mux(),
            config.effective_mux_max_streams(crate::config::RelayBackend::Custom),
            config.auto_block_bad_ips,
            config.bad_ip_fail_threshold,
        )
    }

    fn from_endpoints(
        endpoints: Vec<(String, String, String, Vec<String>)>,
        auth_key: String,
        clean_ips: Vec<String>,
        fragment: TlsFragmentConfig,
        timeout_secs: u64,
        mux_enabled: bool,
        max_streams_per_mux: usize,
        auto_block_bad_ips: bool,
        bad_ip_fail_threshold: u32,
    ) -> Result<Arc<Self>, String> {
        let root_store = rustls::RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        );
        let tls_cfg = Arc::new(
            ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );

        Ok(Arc::new(Self {
            endpoints,
            auth_key,
            clean_ips,
            fragment,
            ep_idx: AtomicUsize::new(0),
            ip_idx: AtomicUsize::new(0),
            ip_health: IpHealthTracker::new(auto_block_bad_ips, bad_ip_fail_threshold),
            ep_cooldowns: Mutex::new(HashMap::new()),
            key_counter: AtomicU64::new(1),
            connector: TlsConnector::from(tls_cfg),
            timeout: Duration::from_secs(timeout_secs),
            mux_enabled,
            max_streams_per_mux: max_streams_per_mux.clamp(1, 128),
            mux_unsupported: AtomicBool::new(false),
            mux_sessions: Mutex::new(Vec::new()),
            mux_dial_lock: tokio::sync::Mutex::new(()),
        }))
    }

    fn mark_endpoint_cooldown(&self, idx: usize, secs: u64, reason: &str) {
        if self.endpoints.len() <= 1 {
            return;
        }
        let (ref h, ref p, _, _) = self.endpoints[idx];
        eprintln!(
            "[cf-ws] Endpoint #{} (https://{h}{p}) OUT OF SERVICE for {secs}s: {reason} — switching to healthy endpoints",
            idx + 1
        );
        if let Ok(mut guard) = self.ep_cooldowns.lock() {
            guard.insert(idx, Instant::now() + Duration::from_secs(secs));
        }
    }

    fn is_endpoint_healthy(&self, idx: usize) -> bool {
        if let Ok(guard) = self.ep_cooldowns.lock() {
            if let Some(until) = guard.get(&idx) {
                return Instant::now() >= *until;
            }
        }
        true
    }

    fn record_ip_success(&self, ip: &str) {
        self.ip_health.record_success(ip);
    }

    fn mark_ip_cooldown(&self, ip: &str, reason: &str) {
        self.ip_health.mark_failure(ip, 30, reason);
    }

    fn pick_candidate_ips(&self, pool: &[String]) -> Vec<String> {
        let start = self.ip_idx.fetch_add(1, Ordering::Relaxed);
        self.ip_health.pick_candidates(pool, start)
    }

    async fn resolve_cf_addrs(&self, cf_host: &str, ep_ips: &[String]) -> Result<Vec<SocketAddr>, String> {
        if !ep_ips.is_empty() {
            let candidates = self.pick_candidate_ips(ep_ips);
            let mut out = Vec::with_capacity(candidates.len());
            for chosen in &candidates {
                if let Ok(addr) = format!("{chosen}:443").parse::<SocketAddr>() {
                    out.push(addr);
                } else {
                    self.mark_ip_cooldown(chosen, "invalid IP");
                }
            }
            if !out.is_empty() {
                return Ok(out);
            }
        }

        let target = format!("{cf_host}:443");
        let mut addrs = lookup_host(&target)
            .await
            .map_err(|e| format!("DNS error for {cf_host}: {e}"))?;
        let addr = addrs
            .find(|a| a.is_ipv4())
            .ok_or_else(|| format!("No IPv4 address found for {cf_host}"))?;
        Ok(vec![addr])
    }

    fn next_ws_key(&self) -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1);
        let cnt = self.key_counter.fetch_add(1, Ordering::Relaxed);
        let mut raw = [0u8; 16];
        raw[..8].copy_from_slice(&nanos.to_le_bytes());
        raw[8..].copy_from_slice(&cnt.to_le_bytes());
        B64.encode(raw)
    }

    fn try_lease_existing_mux(&self) -> Option<MuxStreamLease> {
        let mut guard = self.mux_sessions.lock().ok()?;
        guard.retain(|s| s.alive.load(Ordering::Acquire));
        let cap = self.max_streams_per_mux;
        let best = guard
            .iter()
            .filter(|s| s.active_count.load(Ordering::Acquire) < cap)
            .min_by_key(|s| s.active_count.load(Ordering::Acquire))
            .cloned();
        if let Some(sess) = best {
            sess.active_count.fetch_add(1, Ordering::AcqRel);
            Some(MuxStreamLease { session: sess })
        } else {
            None
        }
    }

    async fn acquire_mux_lease(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<MuxAcquire, String> {
        if let Some(lease) = self.try_lease_existing_mux() {
            return Ok(MuxAcquire::Lease(lease));
        }

        let _dial_guard = self.mux_dial_lock.lock().await;
        if let Some(lease) = self.try_lease_existing_mux() {
            return Ok(MuxAcquire::Lease(lease));
        }

        let pool_full = self
            .mux_sessions
            .lock()
            .map(|mut g| {
                g.retain(|s| s.alive.load(Ordering::Acquire));
                g.len() >= MAX_MUX_POOL_SIZE
            })
            .unwrap_or(false);

        if pool_full {
            drop(_dial_guard);
            let (tls, leftover, addr, _active_host, _) =
                self.dial_any_endpoint(target_host, target_port, false).await?;
            return Ok(MuxAcquire::SingleStream(tls, leftover, addr));
        }

        let (tls, leftover, addr, active_host, confirmed_mux) =
            self.dial_any_endpoint(target_host, target_port, true).await?;

        if confirmed_mux {
            let cap = self.max_streams_per_mux;
            let sess = MuxSession::from_tls(
                tls,
                leftover,
                active_host,
                addr,
                1,
                self.ip_health.clone(),
            );
            let pool_idx = if let Ok(mut g) = self.mux_sessions.lock() {
                g.push(sess.clone());
                g.len()
            } else {
                1
            };
            crate::log_info!(
                "[cf-ws-mux] Persistent tunnel #{pool_idx} ready via {addr} (cap: {cap} streams)"
            );
            Ok(MuxAcquire::Lease(MuxStreamLease { session: sess }))
        } else {
            self.mux_unsupported.store(true, Ordering::Relaxed);
            crate::log_info!("[cf-ws] Worker does not advertise X-Mux; using single-stream mode");
            Ok(MuxAcquire::SingleStream(tls, leftover, addr))
        }
    }

    /// Tunnels a local TCP stream over WebSocket (multiplexed if enabled & supported,
    /// otherwise falls back seamlessly to single-stream WebSocket).
    pub async fn tunnel_raw_tcp<S>(
        &self,
        client_stream: S,
        target_host: &str,
        target_port: u16,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut pending_stream = Some(client_stream);

        if self.mux_enabled && !self.mux_unsupported.load(Ordering::Relaxed) {
            for attempt in 0..2 {
                let s = match pending_stream.take() {
                    Some(s) => s,
                    None => break,
                };
                match self.acquire_mux_lease(target_host, target_port).await? {
                    MuxAcquire::Lease(lease) => {
                        match bridge_mux_stream(s, lease, target_host, target_port).await {
                            Ok(()) => return Ok(()),
                            Err(returned_s) => {
                                pending_stream = Some(returned_s);
                                if attempt == 0 {
                                    continue;
                                }
                            }
                        }
                    }
                    MuxAcquire::SingleStream(tls, leftover, addr) => {
                        crate::log_info!("[cf-ws] 101 OK -> {target_host}:{target_port} via {addr}");
                        bridge_ws_and_tcp(
                            s,
                            tls,
                            leftover,
                            target_host,
                            target_port,
                            &self.ip_health,
                            &addr.ip().to_string(),
                        )
                        .await;
                        return Ok(());
                    }
                }
            }
        }

        if let Some(s) = pending_stream {
            let (tls, leftover, addr, _active_host, _) =
                self.dial_any_endpoint(target_host, target_port, false).await?;
            crate::log_info!("[cf-ws] 101 OK -> {target_host}:{target_port} via {addr}");
            bridge_ws_and_tcp(
                s,
                tls,
                leftover,
                target_host,
                target_port,
                &self.ip_health,
                &addr.ip().to_string(),
            )
            .await;
        }
        Ok(())
    }

    async fn dial_any_endpoint(
        &self,
        target_host: &str,
        target_port: u16,
        request_mux: bool,
    ) -> Result<
        (
            TlsStream<FragmentStream<TcpStream>>,
            Vec<u8>,
            SocketAddr,
            String,
            bool,
        ),
        String,
    > {
        let n = self.endpoints.len();
        let start = self.ep_idx.fetch_add(1, Ordering::Relaxed);
        let mut last_err = String::from("No WebSocket relay endpoints configured");

        // Pass 1: try only healthy endpoints (0ms overhead skipping dead/broken ones)
        // Pass 2 (only if ALL endpoints are cooled down): retry all
        for pass in 0..2 {
            let mut tried_any = false;
            for offset in 0..n {
                let idx = (start + offset) % n;
                if pass == 0 && !self.is_endpoint_healthy(idx) {
                    continue;
                }
                tried_any = true;
                let (ref h, ref p, ref sni, ref ep_ips) = self.endpoints[idx];
                match self
                    .open_ws_tunnel_for(h, p, sni, ep_ips, target_host, target_port, request_mux)
                    .await
                {
                    Ok((tls, leftover, addr, confirmed_mux)) => {
                        return Ok((tls, leftover, addr, h.clone(), confirmed_mux));
                    }
                    Err(e) => {
                        if !e.contains("502 Bad Gateway") {
                            let cd = if e.contains("rejected WebSocket upgrade") { 300 } else { 60 };
                            self.mark_endpoint_cooldown(idx, cd, &e);
                        }
                        last_err = e;
                    }
                }
            }
            if pass == 0 && !tried_any {
                continue;
            }
            if pass == 0 {
                break;
            }
        }
        Err(last_err)
    }

    async fn open_ws_tunnel_for(
        &self,
        cf_host: &str,
        cf_path: &str,
        cf_sni: &str,
        ep_ips: &[String],
        target_host: &str,
        target_port: u16,
        request_mux: bool,
    ) -> Result<(TlsStream<FragmentStream<TcpStream>>, Vec<u8>, SocketAddr, bool), String> {
        let addrs = self.resolve_cf_addrs(cf_host, ep_ips).await?;
        let mut last_err = String::from("No WebSocket addresses available");

        for addr in addrs {
            let ip_str = addr.ip().to_string();
            crate::log_info!(
                "[cf-ws] Dialing {addr} (SNI: {cf_sni}, frag: {}, mux: {request_mux}) for {target_host}:{target_port}",
                self.fragment.enabled
            );
            let tcp = match tokio::time::timeout(self.timeout, TcpStream::connect(addr)).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    let msg = format!("TCP error to Cloudflare {addr}: {e}");
                    self.mark_ip_cooldown(&ip_str, &msg);
                    last_err = msg;
                    continue;
                }
                Err(_) => {
                    let msg = format!("Timeout connecting to Cloudflare {addr}");
                    self.mark_ip_cooldown(&ip_str, &msg);
                    last_err = msg;
                    continue;
                }
            };
            let _ = tcp.set_nodelay(true);

            let frag_stream = FragmentStream::new(tcp, self.fragment);
            let sni = ServerName::try_from(cf_sni.to_string())
                .map_err(|_| format!("Invalid CF SNI '{cf_sni}'"))?;
            let mut tls = match tokio::time::timeout(self.timeout, self.connector.connect(sni, frag_stream)).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    let msg = format!("Cloudflare TLS error: {e}");
                    self.mark_ip_cooldown(&ip_str, &msg);
                    last_err = msg;
                    continue;
                }
                Err(_) => {
                    let msg = "Cloudflare TLS handshake timeout".to_string();
                    self.mark_ip_cooldown(&ip_str, &msg);
                    last_err = msg;
                    continue;
                }
            };

            let ws_key = self.next_ws_key();
            let mux_hdr = if request_mux { "X-Mux: 1\r\n" } else { "" };
            let req = format!(
                "GET {cf_path} HTTP/1.1\r\n\
                 Host: {cf_host}\r\n\
                 User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\n\
                 Origin: https://{cf_host}\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Key: {ws_key}\r\n\
                 Sec-WebSocket-Version: 13\r\n\
                 X-Auth-Key: {}\r\n\
                 {mux_hdr}\
                 X-Target-Host: {target_host}\r\n\
                 X-Target-Port: {target_port}\r\n\r\n",
                self.auth_key
            );

            if let Err(e) = tls.write_all(req.as_bytes()).await {
                let msg = format!("WS upgrade write error: {e}");
                self.mark_ip_cooldown(&ip_str, &msg);
                last_err = msg;
                continue;
            }
            if let Err(e) = tls.flush().await {
                let msg = format!("WS upgrade flush error: {e}");
                self.mark_ip_cooldown(&ip_str, &msg);
                last_err = msg;
                continue;
            }

            let mut buf = Vec::with_capacity(2048);
            let mut tmp = [0u8; 1024];
            let mut upgrade_err: Option<String> = None;
            let header_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(pos + 4);
                }
                match tokio::time::timeout(self.timeout, tls.read(&mut tmp)).await {
                    Ok(Ok(0)) => {
                        upgrade_err = Some("Cloudflare closed connection during WebSocket upgrade".to_string());
                        break None;
                    }
                    Ok(Ok(n)) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.len() > 16384 {
                            upgrade_err = Some("WS upgrade header too large".to_string());
                            break None;
                        }
                    }
                    Ok(Err(e)) => {
                        upgrade_err = Some(format!("WS upgrade read error: {e}"));
                        break None;
                    }
                    Err(_) => {
                        upgrade_err = Some("WS upgrade response timeout".to_string());
                        break None;
                    }
                }
            };

            let Some(header_end) = header_end else {
                let msg = upgrade_err.unwrap_or_else(|| "WS upgrade failed".to_string());
                self.mark_ip_cooldown(&ip_str, &msg);
                last_err = msg;
                continue;
            };

            let head = String::from_utf8_lossy(&buf[..header_end]);
            if !head.contains("101") {
                let line = head.lines().next().unwrap_or("");
                if line.contains("502") {
                    self.record_ip_success(&ip_str);
                    return Err(format!(
                        "Cloudflare ({addr}) rejected WebSocket upgrade: {line}"
                    ));
                }
                if line.contains("403") || line.contains("429") || line.contains("503") {
                    self.mark_ip_cooldown(&ip_str, line);
                }
                last_err = format!("Cloudflare ({addr}) rejected WebSocket upgrade: {line}");
                continue;
            }
            self.record_ip_success(&ip_str);

            let confirmed_mux = request_mux
                && head.lines().any(|line| {
                    let lower = line.to_ascii_lowercase();
                    lower.starts_with("x-mux:")
                        && lower
                            .split(':')
                            .nth(1)
                            .map(|v| v.trim() == "1")
                            .unwrap_or(false)
                });

            let leftover = buf.split_off(header_end);
            return Ok((tls, leftover, addr, confirmed_mux));
        }

        Err(last_err)
    }
}

async fn bridge_mux_stream<S>(
    client_stream: S,
    lease: MuxStreamLease,
    target_host: &str,
    target_port: u16,
) -> Result<(), S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let session = &lease.session;
    if !session.alive.load(Ordering::Acquire) {
        return Err(client_stream);
    }

    let sid = session.alloc_stream_id();
    let (st_tx, mut st_rx) = mpsc::channel::<Vec<u8>>(256);
    if let Ok(mut g) = session.streams.lock() {
        g.insert(sid, st_tx);
    }

    if session
        .tx
        .send(OutboundWs::Mux(encode_mux_open(sid, target_host, target_port)))
        .await
        .is_err()
    {
        if let Ok(mut g) = session.streams.lock() {
            g.remove(&sid);
        }
        session.alive.store(false, Ordering::Release);
        return Err(client_stream);
    }

    crate::log_info!(
        "[cf-ws-mux] Stream #{sid} -> {target_host}:{target_port} via {} ({})",
        session.active_host,
        session.addr
    );

    let (mut cli_read, mut cli_write) = tokio::io::split(client_stream);
    let mut cli_buf = vec![0u8; 16384];
    let mut up_bytes: u64 = 0;
    let mut down_bytes: u64 = 0;
    let mut cli_eof = false;
    let linger = tokio::time::sleep(HALF_CLOSE_LINGER);
    tokio::pin!(linger);

    loop {
        tokio::select! {
            res = cli_read.read(&mut cli_buf), if !cli_eof => {
                match res {
                    Ok(0) => {
                        cli_eof = true;
                        linger.as_mut().reset(tokio::time::Instant::now() + HALF_CLOSE_LINGER);
                    }
                    Err(_) => {
                        let _ = session.tx.try_send(OutboundWs::Mux(encode_mux_close(sid)));
                        break;
                    }
                    Ok(n) => {
                        up_bytes += n as u64;
                        if session.tx.send(OutboundWs::Mux(encode_mux_data(sid, &cli_buf[..n]))).await.is_err() {
                            break;
                        }
                    }
                }
            }
            maybe_data = st_rx.recv() => {
                match maybe_data {
                    Some(data) => {
                        down_bytes += data.len() as u64;
                        if cli_write.write_all(&data).await.is_err() {
                            let _ = session.tx.try_send(OutboundWs::Mux(encode_mux_close(sid)));
                            break;
                        }
                    }
                    None => {
                        break;
                    }
                }
            }
            _ = &mut linger, if cli_eof => {
                let _ = session.tx.try_send(OutboundWs::Mux(encode_mux_close(sid)));
                break;
            }
        }
    }

    if let Ok(mut g) = session.streams.lock() {
        g.remove(&sid);
    }
    let _ = cli_write.shutdown().await;
    crate::log_info!(
        "[cf-ws-mux] Closed #{sid} {target_host}:{target_port} (up: {up_bytes} B, down: {down_bytes} B)"
    );
    Ok(())
}

/// Bridges a local raw TCP/TLS stream and a remote single-stream WebSocket TLS stream
/// using `tokio::select!` for immediate bidirectional teardown and Ping/Pong support.
async fn bridge_ws_and_tcp<S>(
    client_stream: S,
    ws_tls: TlsStream<FragmentStream<TcpStream>>,
    initial_ws_bytes: Vec<u8>,
    target_host: &str,
    target_port: u16,
    ip_health: &IpHealthTracker,
    ip_str: &str,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut had_data = false;
    let (mut cli_read, mut cli_write) = tokio::io::split(client_stream);
    let (mut ws_read, mut ws_write) = tokio::io::split(ws_tls);
    let mut up_bytes: u64 = 0;
    let mut down_bytes: u64 = 0;

    let mut ws_buf = initial_ws_bytes;
    let mut cli_buf = vec![0u8; 16384];
    let mut ws_tmp = [0u8; 16384];
    let mut mask_seed: u32 = 0x1357_9BDF;
    let mut cli_eof = false;
    let linger = tokio::time::sleep(HALF_CLOSE_LINGER);
    tokio::pin!(linger);

    'bridge: loop {
        while let Some((opcode, payload)) = try_parse_ws_frame(&mut ws_buf) {
            match opcode {
                0x0 | 0x2 => {
                    if !payload.is_empty() {
                        if !had_data {
                            had_data = true;
                            ip_health.record_success(ip_str);
                        }
                        down_bytes += payload.len() as u64;
                        if let Err(e) = cli_write.write_all(&payload).await {
                            eprintln!("[cf-ws] Local write error: {e}");
                            break 'bridge;
                        }
                    }
                }
                0x1 => {
                    let msg = String::from_utf8_lossy(&payload);
                    eprintln!("[cf-ws worker] {msg}");
                }
                0x9 => {
                    mask_seed = mask_seed.wrapping_mul(1664525).wrapping_add(1013904223);
                    if write_ws_frame(&mut ws_write, 0x8A, &payload, mask_seed.to_be_bytes())
                        .await
                        .is_err()
                    {
                        break 'bridge;
                    }
                }
                0x8 => {
                    if payload.len() >= 2 {
                        let code = u16::from_be_bytes([payload[0], payload[1]]);
                        let reason = String::from_utf8_lossy(&payload[2..]);
                        eprintln!("[cf-ws close] {code}: {reason}");
                    }
                    break 'bridge;
                }
                _ => {}
            }
        }

        tokio::select! {
            res = cli_read.read(&mut cli_buf), if !cli_eof => {
                match res {
                    Ok(0) => {
                        cli_eof = true;
                        linger.as_mut().reset(tokio::time::Instant::now() + HALF_CLOSE_LINGER);
                    }
                    Err(_) => {
                        let _ = ws_write.write_all(&[0x88, 0x80, 0, 0, 0, 0]).await;
                        let _ = ws_write.flush().await;
                        break 'bridge;
                    }
                    Ok(n) => {
                        up_bytes += n as u64;
                        mask_seed = mask_seed.wrapping_mul(1664525).wrapping_add(1013904223);
                        if let Err(e) = write_ws_frame(&mut ws_write, 0x82, &cli_buf[..n], mask_seed.to_be_bytes()).await {
                            eprintln!("[cf-ws] Upstream write error: {e}");
                            ip_health.mark_failure(ip_str, 30, &format!("WS write error: {e}"));
                            break 'bridge;
                        }
                    }
                }
            }
            res = ws_read.read(&mut ws_tmp) => {
                match res {
                    Ok(0) => break 'bridge,
                    Err(e) => {
                        eprintln!("[cf-ws] Upstream read error: {e}");
                        ip_health.mark_failure(ip_str, 30, &format!("WS read error: {e}"));
                        break 'bridge;
                    }
                    Ok(n) => ws_buf.extend_from_slice(&ws_tmp[..n]),
                }
            }
            _ = &mut linger, if cli_eof => {
                let _ = ws_write.write_all(&[0x88, 0x80, 0, 0, 0, 0]).await;
                let _ = ws_write.flush().await;
                break 'bridge;
            }
        }
    }

    let _ = cli_write.shutdown().await;
    crate::log_info!("[cf-ws] Closed {target_host}:{target_port} (up: {up_bytes} B, down: {down_bytes} B)");
}

async fn write_ws_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    first_byte: u8,
    payload: &[u8],
    mask: [u8; 4],
) -> std::io::Result<()> {
    let len = payload.len();
    let mut frame = Vec::with_capacity(14 + len);
    frame.push(first_byte);

    if len < 126 {
        frame.push(0x80 | (len as u8));
    } else if len <= 65535 {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask);

    for (i, &b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i & 3]);
    }

    writer.write_all(&frame).await?;
    writer.flush().await
}

fn try_parse_ws_frame(buf: &mut Vec<u8>) -> Option<(u8, Vec<u8>)> {
    if buf.len() < 2 {
        return None;
    }
    let opcode = buf[0] & 0x0F;
    let masked = (buf[1] & 0x80) != 0;
    let mut len = (buf[1] & 0x7F) as usize;
    let mut offset = 2usize;

    if len == 126 {
        if buf.len() < 4 {
            return None;
        }
        len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        offset = 4;
    } else if len == 127 {
        if buf.len() < 10 {
            return None;
        }
        len = u64::from_be_bytes(buf[2..10].try_into().ok()?) as usize;
        offset = 10;
    }

    let mask_key = if masked {
        if buf.len() < offset + 4 {
            return None;
        }
        let k = [buf[offset], buf[offset + 1], buf[offset + 2], buf[offset + 3]];
        offset += 4;
        Some(k)
    } else {
        None
    };

    if buf.len() < offset + len {
        return None;
    }

    let mut payload = buf[offset..offset + len].to_vec();
    if let Some(k) = mask_key {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= k[i & 3];
        }
    }

    buf.drain(..offset + len);
    Some((opcode, payload))
}
