use crate::config::{Config, TlsFragmentConfig};
use crate::fragment::FragmentStream;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

const MUX_POOL_SIZE: usize = 2;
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
    next_stream_id: AtomicU32,
    active_host: String,
    addr: SocketAddr,
}

impl MuxSession {
    fn from_tls(
        ws_tls: TlsStream<FragmentStream<TcpStream>>,
        initial_ws_bytes: Vec<u8>,
        active_host: String,
        addr: SocketAddr,
    ) -> Arc<Self> {
        let (tx, mut rx) = mpsc::channel::<OutboundWs>(1024);
        let streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let alive = Arc::new(AtomicBool::new(true));

        let session = Arc::new(Self {
            tx: tx.clone(),
            streams: streams.clone(),
            alive: alive.clone(),
            next_stream_id: AtomicU32::new(1),
            active_host,
            addr,
        });

        let (mut ws_read, mut ws_write) = tokio::io::split(ws_tls);
        let alive_w = alive.clone();
        let streams_w = streams.clone();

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

        // Reader task
        tokio::spawn(async move {
            let mut ws_buf = initial_ws_bytes;
            let mut tmp = [0u8; 32768];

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
    ip_cooldowns: Mutex<HashMap<String, Instant>>,
    ep_cooldowns: Mutex<HashMap<usize, Instant>>,
    key_counter: AtomicU64,
    connector: TlsConnector,
    timeout: Duration,
    mux_enabled: bool,
    mux_unsupported: AtomicBool,
    mux_slots: Vec<Arc<tokio::sync::Mutex<Option<Arc<MuxSession>>>>>,
    mux_slot_idx: AtomicUsize,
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
        )
    }

    fn from_endpoints(
        endpoints: Vec<(String, String, String, Vec<String>)>,
        auth_key: String,
        clean_ips: Vec<String>,
        fragment: TlsFragmentConfig,
        timeout_secs: u64,
        mux_enabled: bool,
    ) -> Result<Arc<Self>, String> {
        let root_store = rustls::RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        );
        let tls_cfg = Arc::new(
            ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );

        let mux_slots = if mux_enabled {
            (0..MUX_POOL_SIZE)
                .map(|_| Arc::new(tokio::sync::Mutex::new(None)))
                .collect()
        } else {
            Vec::new()
        };

        Ok(Arc::new(Self {
            endpoints,
            auth_key,
            clean_ips,
            fragment,
            ep_idx: AtomicUsize::new(0),
            ip_idx: AtomicUsize::new(0),
            ip_cooldowns: Mutex::new(HashMap::new()),
            ep_cooldowns: Mutex::new(HashMap::new()),
            key_counter: AtomicU64::new(1),
            connector: TlsConnector::from(tls_cfg),
            timeout: Duration::from_secs(timeout_secs),
            mux_enabled,
            mux_unsupported: AtomicBool::new(false),
            mux_slots,
            mux_slot_idx: AtomicUsize::new(0),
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

    fn mark_ip_cooldown(&self, ip: &str) {
        if self.clean_ips.len() <= 1 {
            return;
        }
        if let Ok(mut guard) = self.ip_cooldowns.lock() {
            guard.insert(ip.to_string(), Instant::now() + Duration::from_secs(30));
        }
    }

    async fn resolve_cf_addr(&self, cf_host: &str, ep_ips: &[String]) -> Result<SocketAddr, String> {
        let pool = ep_ips;
        if !pool.is_empty() {
            let n = pool.len();
            let start = self.ip_idx.fetch_add(1, Ordering::Relaxed);
            let now = Instant::now();
            let mut chosen = &pool[start % n];
            if let Ok(guard) = self.ip_cooldowns.lock() {
                for offset in 0..n {
                    let cand = &pool[(start + offset) % n];
                    if guard.get(cand).map(|until| *until <= now).unwrap_or(true) {
                        chosen = cand;
                        break;
                    }
                }
            }
            return format!("{chosen}:443")
                .parse()
                .map_err(|e| format!("Invalid cf_clean_ip '{chosen}': {e}"));
        }

        let target = format!("{cf_host}:443");
        let mut addrs = lookup_host(&target)
            .await
            .map_err(|e| format!("DNS error for {cf_host}: {e}"))?;
        addrs
            .find(|a| a.is_ipv4())
            .ok_or_else(|| format!("No IPv4 address found for {cf_host}"))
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
        if self.mux_enabled && !self.mux_unsupported.load(Ordering::Relaxed) && !self.mux_slots.is_empty() {
            let slot_i = self.mux_slot_idx.fetch_add(1, Ordering::Relaxed) % self.mux_slots.len();
            let slot = &self.mux_slots[slot_i];
            let mut guard = slot.lock().await;

            if let Some(ref existing) = *guard {
                if existing.alive.load(Ordering::Acquire) {
                    let sess = existing.clone();
                    drop(guard);
                    bridge_mux_stream(client_stream, sess, target_host, target_port).await;
                    return Ok(());
                }
            }

            // Dial a new persistent Mux session for this slot
            let (tls, leftover, addr, active_host, confirmed_mux) =
                self.dial_any_endpoint(target_host, target_port, true).await?;

            if confirmed_mux {
                let sess = MuxSession::from_tls(tls, leftover, active_host.clone(), addr);
                *guard = Some(sess.clone());
                drop(guard);
                crate::log_info!("[cf-ws-mux] Persistent tunnel #{slot_i} ready via {addr}");
                bridge_mux_stream(client_stream, sess, target_host, target_port).await;
                return Ok(());
            } else {
                // Legacy worker without X-Mux: 1 support — fall back smoothly on this very socket
                self.mux_unsupported.store(true, Ordering::Relaxed);
                drop(guard);
                crate::log_info!("[cf-ws] Worker does not advertise X-Mux; using single-stream mode");
                bridge_ws_and_tcp(client_stream, tls, leftover, target_host, target_port).await;
                return Ok(());
            }
        }

        let (tls, leftover, addr, active_host, _) =
            self.dial_any_endpoint(target_host, target_port, false).await?;
        crate::log_info!("[cf-ws] 101 OK -> {target_host}:{target_port} via {addr}");
        bridge_ws_and_tcp(client_stream, tls, leftover, target_host, target_port).await;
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
                        let cd = if e.contains("rejected WebSocket upgrade") { 300 } else { 60 };
                        self.mark_endpoint_cooldown(idx, cd, &e);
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
        let addr = self.resolve_cf_addr(cf_host, ep_ips).await?;
        crate::log_info!(
            "[cf-ws] Dialing {addr} (SNI: {cf_sni}, frag: {}, mux: {request_mux}) for {target_host}:{target_port}",
            self.fragment.enabled
        );
        let tcp = match tokio::time::timeout(self.timeout, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                self.mark_ip_cooldown(&addr.ip().to_string());
                return Err(format!("TCP error to Cloudflare {addr}: {e}"));
            }
            Err(_) => {
                self.mark_ip_cooldown(&addr.ip().to_string());
                return Err(format!("Timeout connecting to Cloudflare {addr}"));
            }
        };
        let _ = tcp.set_nodelay(true);

        let frag_stream = FragmentStream::new(tcp, self.fragment);
        let sni = ServerName::try_from(cf_sni.to_string())
            .map_err(|_| format!("Invalid CF SNI '{cf_sni}'"))?;
        let mut tls = tokio::time::timeout(self.timeout, self.connector.connect(sni, frag_stream))
            .await
            .map_err(|_| "Cloudflare TLS handshake timeout".to_string())?
            .map_err(|e| format!("Cloudflare TLS error: {e}"))?;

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

        tls.write_all(req.as_bytes())
            .await
            .map_err(|e| format!("WS upgrade write error: {e}"))?;
        tls.flush()
            .await
            .map_err(|e| format!("WS upgrade flush error: {e}"))?;

        let mut buf = Vec::with_capacity(2048);
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            let n = tokio::time::timeout(self.timeout, tls.read(&mut tmp))
                .await
                .map_err(|_| "WS upgrade response timeout".to_string())?
                .map_err(|e| format!("WS upgrade read error: {e}"))?;
            if n == 0 {
                return Err("Cloudflare closed connection during WebSocket upgrade".to_string());
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.len() > 16384 {
                return Err("WS upgrade header too large".to_string());
            }
        };

        let head = String::from_utf8_lossy(&buf[..header_end]);
        if !head.contains("101") {
            return Err(format!(
                "Cloudflare ({addr}) rejected WebSocket upgrade: {}",
                head.lines().next().unwrap_or("")
            ));
        }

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
        Ok((tls, leftover, addr, confirmed_mux))
    }
}

async fn bridge_mux_stream<S>(
    client_stream: S,
    session: Arc<MuxSession>,
    target_host: &str,
    target_port: u16,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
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
        return;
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

    loop {
        tokio::select! {
            res = cli_read.read(&mut cli_buf) => {
                match res {
                    Ok(0) | Err(_) => {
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
        }
    }

    if let Ok(mut g) = session.streams.lock() {
        g.remove(&sid);
    }
    let _ = cli_write.shutdown().await;
    crate::log_info!(
        "[cf-ws-mux] Closed #{sid} {target_host}:{target_port} (up: {up_bytes} B, down: {down_bytes} B)"
    );
}

/// Bridges a local raw TCP/TLS stream and a remote single-stream WebSocket TLS stream
/// using `tokio::select!` for immediate bidirectional teardown and Ping/Pong support.
async fn bridge_ws_and_tcp<S>(
    client_stream: S,
    ws_tls: TlsStream<FragmentStream<TcpStream>>,
    initial_ws_bytes: Vec<u8>,
    target_host: &str,
    target_port: u16,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut cli_read, mut cli_write) = tokio::io::split(client_stream);
    let (mut ws_read, mut ws_write) = tokio::io::split(ws_tls);
    let mut up_bytes: u64 = 0;
    let mut down_bytes: u64 = 0;

    let mut ws_buf = initial_ws_bytes;
    let mut cli_buf = vec![0u8; 16384];
    let mut ws_tmp = [0u8; 16384];
    let mut mask_seed: u32 = 0x1357_9BDF;

    'bridge: loop {
        while let Some((opcode, payload)) = try_parse_ws_frame(&mut ws_buf) {
            match opcode {
                0x0 | 0x2 => {
                    if !payload.is_empty() {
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
            res = cli_read.read(&mut cli_buf) => {
                match res {
                    Ok(0) | Err(_) => {
                        let _ = ws_write.write_all(&[0x88, 0x80, 0, 0, 0, 0]).await;
                        let _ = ws_write.flush().await;
                        break 'bridge;
                    }
                    Ok(n) => {
                        up_bytes += n as u64;
                        mask_seed = mask_seed.wrapping_mul(1664525).wrapping_add(1013904223);
                        if let Err(e) = write_ws_frame(&mut ws_write, 0x82, &cli_buf[..n], mask_seed.to_be_bytes()).await {
                            eprintln!("[cf-ws] Upstream write error: {e}");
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
                        break 'bridge;
                    }
                    Ok(n) => ws_buf.extend_from_slice(&ws_tmp[..n]),
                }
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
    let mut header = Vec::with_capacity(14);
    header.push(first_byte);

    if len < 126 {
        header.push(0x80 | (len as u8));
    } else if len <= 65535 {
        header.push(0x80 | 126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(0x80 | 127);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }
    header.extend_from_slice(&mask);

    let mut masked = Vec::with_capacity(len);
    for (i, &b) in payload.iter().enumerate() {
        masked.push(b ^ mask[i & 3]);
    }

    writer.write_all(&header).await?;
    writer.write_all(&masked).await?;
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
