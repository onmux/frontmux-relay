use crate::ca::CertAuthority;
use crate::cf_tunnel::CfTunnelClient;
use crate::config::{CfTransport, Config, RelayBackend};
use crate::relay::RelayClient;
use crate::serve_http_loop;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;

/// Handles a SOCKS5 client connection (RFC 1928) and routes traffic through the active backend.
pub async fn handle_socks5(
    mut stream: TcpStream,
    ca: Arc<CertAuthority>,
    config: Arc<Config>,
    relay: Option<RelayClient>,
    cf_tunnel: Option<Arc<CfTunnelClient>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut ver_nmethods = [0u8; 2];
    stream.read_exact(&mut ver_nmethods).await?;
    if ver_nmethods[0] != 0x05 {
        return Err("Unsupported SOCKS version".into());
    }

    let mut methods = vec![0u8; ver_nmethods[1] as usize];
    stream.read_exact(&mut methods).await?;
    stream.write_all(&[0x05, 0x00]).await?;

    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    if header[0] != 0x05 {
        return Err("Invalid SOCKS5 request header".into());
    }

    if header[1] != 0x01 {
        let _ = stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err("Only SOCKS5 CONNECT command is supported".into());
    }

    let host = match header[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            stream.read_exact(&mut domain).await?;
            String::from_utf8_lossy(&domain).to_string()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip).await?;
            Ipv6Addr::from(ip).to_string()
        }
        _ => {
            let _ = stream
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err("Unsupported SOCKS5 address type".into());
        }
    };

    let mut port_bytes = [0u8; 2];
    stream.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);

    crate::log_info!("[socks5] CONNECT {host}:{port}");
    stream
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;

    // WebSocket backends forward raw TCP directly without MITM or CA certificates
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
        return crate::tunnel_passthrough(stream, &host, port, config.passthrough_fragment).await;
    }

    let relay = relay.ok_or("HTTP relay client is not initialized")?;
    let mut peek_buf = [0u8; 2];
    if stream.peek(&mut peek_buf).await? == 0 {
        return Ok(());
    }

    let is_tls = peek_buf[0] == 0x16 && peek_buf[1] == 0x03;
    let host_header = if (is_tls && port == 443) || (!is_tls && port == 80) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    if is_tls {
        let server_cfg = ca.server_config_for_host(&host).await?;
        let acceptor = TlsAcceptor::from(server_cfg);
        let mut tls_stream = acceptor.accept(stream).await?;

        if config.relay_backend == RelayBackend::Google && config.is_direct_domain(&host) {
            let mut upstream = relay.open_direct_tls().await?;
            let _ = copy_bidirectional(&mut tls_stream, &mut upstream).await;
            return Ok(());
        }

        serve_http_loop(
            &mut tls_stream,
            &host_header,
            true,
            &relay,
            config.follow_redirects,
        )
        .await?;
    } else {
        serve_http_loop(
            &mut stream,
            &host_header,
            false,
            &relay,
            config.follow_redirects,
        )
        .await?;
    }

    Ok(())
}
