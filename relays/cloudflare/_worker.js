// Project: https://github.com/onmux/frontmux-relay
/**
 * frontmux-relay — Cloudflare Worker (Dual-Mode: HTTP Relay + Multiplexed TCP-over-WebSocket)
 *
 * Mode 1: HTTP / Batch Relay (100% compatible with frontmux-relay & Code.gs protocol)
 *   - Single : POST { k, m, u, h, b, ct, r }       -> { s, h, b }
 *   - Batch  : POST { k, q: [{m,u,h,b,ct,r}, ...] } -> { q: [{s,h,b}, ...] }
 *
 * Mode 2: Raw TCP Tunnel over WebSocket (No MITM / No CA Certificate needed!)
 *   - Supports both Multiplexed mode (header "X-Mux: 1", many streams over 1-2 WS connections)
 *     and Legacy single-stream mode ("X-Target-Host" & "X-Target-Port").
 *   - Uses Cloudflare's native `connect()` TCP Socket API for full passthrough.
 *
 * Deployment (Cloudflare Dashboard -> Workers & Pages -> Create Worker):
 *   1. Paste this entire file into the Worker editor (ES Module format).
 *   2. Change AUTH_KEY below (or set an Environment Variable named AUTH_KEY).
 *   3. Click "Deploy".
 */

import { connect } from "cloudflare:sockets";

const DEFAULT_AUTH_KEY = "CHANGE_ME_AUTH_KEY";
const DIAGNOSTIC_MODE = false;

// Mux binary frame types (over WebSocket binary frames)
const MUX_OPEN = 0x01;
const MUX_OPEN_OK = 0x02;
const MUX_DATA = 0x03;
const MUX_CLOSE = 0x04;
const MUX_PING = 0x05;
const MUX_PONG = 0x06;

const textDecoder = new TextDecoder();
const textEncoder = new TextEncoder();

// Strip hop-by-hop and IP-leaking headers before forwarding HTTP requests
const SKIP_HEADERS = new Set([
  "host",
  "connection",
  "content-length",
  "transfer-encoding",
  "proxy-connection",
  "proxy-authorization",
  "priority",
  "te",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
  "x-forwarded-port",
  "x-real-ip",
  "forwarded",
  "via",
  "cf-connecting-ip",
  "cf-ipcountry",
  "cf-ray",
  "cf-visitor",
]);

const DECOY_HTML =
  "<!DOCTYPE html><html><head><title>Welcome</title></head>" +
  "<body><h1>Service Ready</h1><p>Static edge endpoint is online.</p></body></html>";

export default {
  async fetch(request, env, ctx) {
    try {
      const authKey = (env && env.AUTH_KEY) || DEFAULT_AUTH_KEY;

      // Mode 2: Raw TCP-over-WebSocket Tunnel (Mux or Single-Stream)
      const upgradeHeader = request.headers.get("Upgrade") || "";
      if (upgradeHeader.toLowerCase() === "websocket") {
        return await handleWebSocketTunnel(request, authKey, ctx);
      }

      // Mode 1: HTTP / Batch Relay (POST JSON)
      if (request.method === "POST") {
        return await handleHttpRelay(request, authKey);
      }

      // Active-probing defense: return harmless HTML for GET/HEAD/other probes
      return decoyResponse();
    } catch (err) {
      if (DIAGNOSTIC_MODE) {
        return jsonResponse({ e: String(err) }, 500);
      }
      return decoyResponse();
    }
  },
};

function decoyResponse(jsonErr) {
  if (DIAGNOSTIC_MODE && jsonErr) {
    return jsonResponse(jsonErr, 400);
  }
  return new Response(DECOY_HTML, {
    status: 200,
    headers: { "Content-Type": "text/html; charset=utf-8" },
  });
}

function jsonResponse(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

// ── Mode 1: HTTP & Batch Relay ───────────────────────────────────────────────

async function handleHttpRelay(request, authKey) {
  let req;
  try {
    req = await request.json();
  } catch {
    return decoyResponse({ e: "invalid json" });
  }

  if (!req || req.k !== authKey) {
    return decoyResponse({ e: "unauthorized" });
  }

  if (req.action === "stats" || req.action === "ping") {
    return jsonResponse({ ok: true, engine: "cloudflare-worker" });
  }

  if (Array.isArray(req.q)) {
    const results = await Promise.all(req.q.map((item) => executeSingleFetch(item)));
    return jsonResponse({ q: results });
  }

  const single = await executeSingleFetch(req);
  return jsonResponse(single);
}

async function executeSingleFetch(req) {
  if (!req || typeof req !== "object" || !isAllowedUrl(req.u)) {
    return { e: "bad or blocked url" };
  }

  const method = String(req.m || "GET").toUpperCase();
  const headers = new Headers();

  if (req.h && typeof req.h === "object") {
    for (const [k, v] of Object.entries(req.h)) {
      if (!SKIP_HEADERS.has(k.toLowerCase()) && v !== undefined && v !== null) {
        try {
          headers.set(k, String(v));
        } catch {
          // Skip invalid header names
        }
      }
    }
  }

  const init = {
    method,
    headers,
    redirect: req.r === false ? "manual" : "follow",
  };

  if (req.b && method !== "GET" && method !== "HEAD") {
    init.body = base64ToBytes(req.b);
    if (req.ct && !headers.has("content-type")) {
      headers.set("Content-Type", req.ct);
    }
  }

  try {
    const resp = await fetch(req.u, init);
    const buf = await resp.arrayBuffer();
    const respHeaders = {};
    resp.headers.forEach((value, key) => {
      respHeaders[key] = value;
    });

    return {
      s: resp.status,
      h: respHeaders,
      b: bytesToBase64(new Uint8Array(buf)),
    };
  } catch (err) {
    return { e: String(err) };
  }
}

// ── Mode 2: Raw TCP Tunnel over WebSocket (Mux + Legacy) ─────────────────────

async function handleWebSocketTunnel(request, authKey, ctx) {
  const url = new URL(request.url);
  const key = request.headers.get("X-Auth-Key") || url.searchParams.get("k");
  if (key !== authKey) {
    return decoyResponse({ e: "unauthorized" });
  }

  const isMux = (request.headers.get("X-Mux") || url.searchParams.get("mux")) === "1";
  if (isMux) {
    return handleMuxWebSocket(ctx);
  }

  const targetHost = request.headers.get("X-Target-Host") || url.searchParams.get("host");
  const targetPort = parseInt(
    request.headers.get("X-Target-Port") || url.searchParams.get("port") || "443",
    10
  );

  if (!targetHost || !isAllowedHost(targetHost) || !(targetPort >= 1 && targetPort <= 65535)) {
    return new Response("Invalid or blocked target host", { status: 400 });
  }

  let tcpSocket;
  try {
    tcpSocket = connect({ hostname: targetHost, port: targetPort });
    await tcpSocket.opened;
  } catch (err) {
    return new Response(`TCP connect failed: ${String(err)}`, { status: 502 });
  }

  const tcpWriter = tcpSocket.writable.getWriter();
  const pair = new WebSocketPair();
  const clientWs = pair[0];
  const serverWs = pair[1];

  serverWs.binaryType = "arraybuffer";
  serverWs.accept();

  const pumpPromise = pumpTcpToWs(tcpSocket.readable, serverWs);
  if (ctx && typeof ctx.waitUntil === "function") {
    ctx.waitUntil(pumpPromise);
  }

  let writeChain = Promise.resolve();
  serverWs.addEventListener("message", (event) => {
    const data = event.data;
    writeChain = writeChain
      .then(async () => {
        const bytes = await toUint8Array(data);
        if (bytes.byteLength > 0) {
          await tcpWriter.write(bytes);
        }
      })
      .catch(() => {
        try {
          serverWs.close(1011, "TCP write error");
        } catch {}
      });
  });

  serverWs.addEventListener("close", () => {
    try {
      tcpWriter.releaseLock();
      tcpSocket.close();
    } catch {}
  });

  return new Response(null, { status: 101, webSocket: clientWs });
}

function handleMuxWebSocket(ctx) {
  const pair = new WebSocketPair();
  const clientWs = pair[0];
  const serverWs = pair[1];

  serverWs.binaryType = "arraybuffer";
  serverWs.accept();

  const streams = new Map();

  serverWs.addEventListener("message", (event) => {
    Promise.resolve(toUint8Array(event.data)).then((bytes) => {
      if (bytes.byteLength < 5) return;
      const frameType = bytes[0];
      const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      const streamId = view.getUint32(1, false);

      if (frameType === MUX_OPEN) {
        if (bytes.byteLength < 8) {
          sendMuxClose(serverWs, streamId, "malformed open");
          return;
        }
        const port = view.getUint16(5, false);
        const host = textDecoder.decode(bytes.subarray(7)).trim();
        if (!host || !isAllowedHost(host) || !(port >= 1 && port <= 65535)) {
          sendMuxClose(serverWs, streamId, "blocked host");
          return;
        }
        const st = {
          state: "opening",
          queue: [],
          socket: null,
          writer: null,
          writeChain: Promise.resolve(),
          closed: false,
        };
        streams.set(streamId, st);

        const openPromise = (async () => {
          try {
            const sock = connect({ hostname: host, port });
            await sock.opened;
            if (st.closed || !streams.has(streamId)) {
              try {
                sock.close();
              } catch {}
              return;
            }
            st.socket = sock;
            st.writer = sock.writable.getWriter();
            st.state = "open";

            // Flush any 0-RTT DATA frames queued while connecting
            if (st.queue.length > 0) {
              const queued = st.queue;
              st.queue = [];
              for (const chunk of queued) {
                st.writeChain = st.writeChain
                  .then(() => st.writer.write(chunk))
                  .catch(() => {
                    closeMuxStream(streams, streamId);
                    sendMuxClose(serverWs, streamId, "queued write error");
                  });
              }
            }

            sendMuxFrame(serverWs, MUX_OPEN_OK, streamId);
            await pumpMuxTcpToWs(streamId, sock.readable, serverWs, streams);
          } catch (err) {
            closeMuxStream(streams, streamId);
            sendMuxClose(serverWs, streamId, String(err));
          }
        })();

        if (ctx && typeof ctx.waitUntil === "function") {
          ctx.waitUntil(openPromise);
        }
      } else if (frameType === MUX_DATA) {
        const st = streams.get(streamId);
        if (!st || st.closed) return;
        const payload = bytes.subarray(5);
        if (payload.byteLength === 0) return;

        if (st.state === "opening") {
          st.queue.push(payload.slice());
        } else {
          const copy = payload.slice();
          st.writeChain = st.writeChain
            .then(() => st.writer.write(copy))
            .catch(() => {
              closeMuxStream(streams, streamId);
              sendMuxClose(serverWs, streamId, "tcp write error");
            });
        }
      } else if (frameType === MUX_CLOSE) {
        closeMuxStream(streams, streamId);
      } else if (frameType === MUX_PING) {
        sendMuxFrame(serverWs, MUX_PONG, streamId);
      }
    }).catch(() => {});
  });

  const cleanupAll = () => {
    for (const st of streams.values()) {
      st.closed = true;
      try {
        if (st.writer) st.writer.releaseLock();
        if (st.socket) st.socket.close();
      } catch {}
    }
    streams.clear();
  };

  serverWs.addEventListener("close", cleanupAll);
  serverWs.addEventListener("error", cleanupAll);

  return new Response(null, {
    status: 101,
    webSocket: clientWs,
    headers: { "X-Mux": "1" },
  });
}

function sendMuxFrame(ws, frameType, streamId, payload) {
  const payloadLen = payload ? payload.byteLength : 0;
  const out = new Uint8Array(5 + payloadLen);
  out[0] = frameType;
  const view = new DataView(out.buffer);
  view.setUint32(1, streamId >>> 0, false);
  if (payload && payloadLen > 0) {
    out.set(payload, 5);
  }
  try {
    ws.send(out.buffer);
  } catch {}
}

function sendMuxClose(ws, streamId, reason) {
  const msgBytes = reason ? textEncoder.encode(String(reason).slice(0, 128)) : null;
  sendMuxFrame(ws, MUX_CLOSE, streamId, msgBytes);
}

function closeMuxStream(streams, streamId) {
  const st = streams.get(streamId);
  if (!st) return;
  st.closed = true;
  streams.delete(streamId);
  try {
    if (st.writer) st.writer.releaseLock();
    if (st.socket) st.socket.close();
  } catch {}
}

async function pumpMuxTcpToWs(streamId, readable, ws, streams) {
  const reader = readable.getReader();
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        sendMuxFrame(ws, MUX_DATA, streamId, value);
      }
    }
  } catch (err) {
    closeMuxStream(streams, streamId);
    sendMuxClose(ws, streamId, String(err));
    return;
  } finally {
    try {
      reader.releaseLock();
    } catch {}
  }
  closeMuxStream(streams, streamId);
  sendMuxClose(ws, streamId, "EOF");
}

async function toUint8Array(data) {
  if (data instanceof ArrayBuffer) {
    return new Uint8Array(data);
  }
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  if (typeof data === "string") {
    return textEncoder.encode(data);
  }
  if (data && typeof data.arrayBuffer === "function") {
    return new Uint8Array(await data.arrayBuffer());
  }
  return new Uint8Array(0);
}

async function pumpTcpToWs(readable, ws) {
  const reader = readable.getReader();
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        const ab = value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength);
        ws.send(ab);
      }
    }
  } catch (err) {
    try {
      ws.close(1011, `TCP read error: ${String(err)}`);
    } catch {}
    return;
  } finally {
    try {
      reader.releaseLock();
    } catch {}
  }
  try {
    ws.close(1000, "EOF");
  } catch {}
}

// ── Security & Base64 Helpers ────────────────────────────────────────────────

function isAllowedUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return false;
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
  return isAllowedHost(parsed.hostname);
}

function isAllowedHost(host) {
  if (!host || typeof host !== "string") return false;
  const h = host.toLowerCase().trim();
  if (
    h === "localhost" ||
    h === "127.0.0.1" ||
    h === "::1" ||
    h.startsWith("127.") ||
    h.startsWith("10.") ||
    h.startsWith("192.168.") ||
    h.startsWith("169.254.") ||
    h.endsWith(".local")
  ) {
    return false;
  }
  return true;
}

function base64ToBytes(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function bytesToBase64(bytes) {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}