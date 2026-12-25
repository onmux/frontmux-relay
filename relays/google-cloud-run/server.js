// Project: https://github.com/onmux/frontmux-relay
/**
 * frontmux-relay - Google Cloud Run Relay (Zero-Dependency Node.js, WebSocket + HTTP/Batch)
 *
 * Mode 1: HTTP / Batch Relay (POST JSON)
 *   - Single : POST { k, m, u, h, b, ct, r }          -> { s, h, b }
 *   - Batch  : POST { k, q: [{ m, u, h, b, ct, r }] } -> { q: [{ s, h, b }, ...] }
 *   - Health : POST { k, action: "ping" | "stats" }   -> { ok: true, engine: "cloud-run-node" }
 *
 * Mode 2: Raw TCP Tunnel over WebSocket (No MITM / No CA Certificate needed!)
 *   - Upgrade: websocket
 *   - Auth in header "X-Auth-Key" (or query "?k=...")
 *   - Target in headers "X-Target-Host" & "X-Target-Port" (or query "?host=...&port=...")
 *
 * Deployment (Render Free Web Service):
 *   1. Push this folder to GitHub and create a New Web Service on Render.
 *   2. Start Command: `node server.js` (Build Command can be empty).
 *   3. Add Environment Variable `AUTH_KEY` in Render Dashboard.
 */

const http = require("http");
const net = require("net");
const crypto = require("crypto");

const PORT = parseInt(process.env.PORT || "8080", 10);
const AUTH_KEY = process.env.AUTH_KEY || "CHANGE_ME_AUTH_KEY";
const WS_MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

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
  "render-proxy-ttl",
  "rndr-id",
]);

const DECOY_HTML =
  "<!DOCTYPE html><html><head><title>Service Status</title></head>" +
  "<body><h1>Service Ready</h1><p>Relay endpoint is online.</p></body></html>";

const server = http.createServer(async (req, res) => {
  try {
    if (req.method !== "POST") {
      return sendDecoy(res);
    }

    const bodyText = await readBodyText(req);
    let payload;
    try {
      payload = JSON.parse(bodyText);
    } catch {
      return sendDecoy(res);
    }

    const headerKey = req.headers["x-auth-key"];
    const providedKey = (payload && payload.k) || headerKey;
    if (!payload || providedKey !== AUTH_KEY) {
      return sendDecoy(res);
    }

    if (payload.action === "stats" || payload.action === "ping") {
      return sendJson(res, { ok: true, engine: "cloud-run-node" });
    }

    if (Array.isArray(payload.q)) {
      const results = await Promise.all(payload.q.map((item) => executeSingleFetch(item)));
      return sendJson(res, { q: results });
    }

    const single = await executeSingleFetch(payload);
    return sendJson(res, single);
  } catch (err) {
    return sendJson(res, { e: String(err) });
  }
});

// Mode 2: RFC 6455 WebSocket-to-TCP Tunnel (zero external npm packages)
server.on("upgrade", (req, socket, head) => {
  const url = new URL(req.url || "/", "http://localhost");
  const key = req.headers["x-auth-key"] || url.searchParams.get("k");
  if (key !== AUTH_KEY) {
    socket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
    socket.destroy();
    return;
  }

  const wsKey = req.headers["sec-websocket-key"];
  if (!wsKey) {
    socket.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
    socket.destroy();
    return;
  }

  const isMux = (req.headers["x-mux"] || url.searchParams.get("mux")) === "1";
  if (isMux) {
    handleNodeMux(socket, head, wsKey);
    return;
  }

  const targetHost = req.headers["x-target-host"] || url.searchParams.get("host");
  const targetPort = parseInt(
    req.headers["x-target-port"] || url.searchParams.get("port") || "443",
    10
  );

  if (!targetHost || !isAllowedHost(targetHost) || !(targetPort >= 1 && targetPort <= 65535)) {
    socket.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
    socket.destroy();
    return;
  }

  const tcp = net.createConnection({ host: targetHost, port: targetPort, autoSelectFamily: true, autoSelectFamilyAttemptTimeout: 500 });
  tcp.setNoDelay(true);

  let upgraded = false;

  tcp.once("connect", () => {
    const accept = crypto
      .createHash("sha1")
      .update(wsKey + WS_MAGIC)
      .digest("base64");

    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\n" +
        "Upgrade: websocket\r\n" +
        "Connection: Upgrade\r\n" +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
    );
    socket.setNoDelay(true);
    upgraded = true;

    let wsBuffer = head && head.length > 0 ? Buffer.from(head) : Buffer.alloc(0);

    const processWsBuffer = () => {
      while (true) {
        const frame = tryParseWsFrame(wsBuffer);
        if (!frame) break;
        wsBuffer = frame.rest;
        if (frame.opcode === 0x8) {
          try {
            socket.write(encodeWsFrame(0x8, Buffer.from([0x03, 0xe8])));
          } catch {}
          socket.end();
          tcp.end();
          return;
        } else if (frame.opcode === 0x9) {
          socket.write(encodeWsFrame(0x0a, frame.payload));
        } else if (frame.opcode === 0x0 || frame.opcode === 0x1 || frame.opcode === 0x2) {
          if (frame.payload.length > 0 && !tcp.destroyed) {
            tcp.write(frame.payload);
          }
        }
      }
    };

    if (wsBuffer.length > 0) {
      processWsBuffer();
    }

    socket.on("data", (chunk) => {
      wsBuffer = Buffer.concat([wsBuffer, chunk]);
      processWsBuffer();
    });

    tcp.on("data", (chunk) => {
      if (!socket.destroyed && chunk.length > 0) {
        socket.write(encodeWsFrame(0x2, chunk));
      }
    });
  });

  tcp.on("end", () => {
    if (upgraded && !socket.destroyed) {
      try {
        socket.write(encodeWsFrame(0x8, Buffer.from([0x03, 0xe8])));
      } catch {}
      socket.end();
    }
  });

  tcp.on("error", (err) => {
    if (!upgraded) {
      const code = String((err && (err.code || err.message)) || "connect_error").replace(/[\r\n]/g, " ").slice(0, 96);
      try {
        socket.write(`HTTP/1.1 502 Bad Gateway\r\nX-Relay-Error: ${code}\r\nConnection: close\r\n\r\n`);
      } catch {}
    }
    socket.destroy();
  });

  socket.on("close", () => {
    if (!tcp.destroyed) tcp.destroy();
  });

  socket.on("error", () => {
    if (!tcp.destroyed) tcp.destroy();
  });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`frontmux-relay Cloud Run server listening on port ${PORT}`);
});

function sendDecoy(res) {
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
  res.end(DECOY_HTML);
}

function sendJson(res, obj) {
  res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(obj));
}

function readBodyText(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

async function executeSingleFetch(item) {
  if (!item || typeof item !== "object" || !isAllowedUrl(item.u)) {
    return { e: "bad or blocked url" };
  }

  const method = String(item.m || "GET").toUpperCase();
  const headers = new Headers();

  if (item.h && typeof item.h === "object") {
    for (const [k, v] of Object.entries(item.h)) {
      if (!SKIP_HEADERS.has(k.toLowerCase()) && v !== undefined && v !== null) {
        try {
          headers.set(k, String(v));
        } catch {}
      }
    }
  }

  const init = {
    method,
    headers,
    redirect: item.r === false ? "manual" : "follow",
  };

  if (item.b && method !== "GET" && method !== "HEAD") {
    init.body = Buffer.from(item.b, "base64");
    if (item.ct && !headers.has("content-type")) {
      headers.set("Content-Type", item.ct);
    }
  }

  try {
    const resp = await fetch(item.u, init);
    const buf = Buffer.from(await resp.arrayBuffer());
    const respHeaders = {};
    resp.headers.forEach((value, key) => {
      respHeaders[key] = value;
    });
    return {
      s: resp.status,
      h: respHeaders,
      b: buf.toString("base64"),
    };
  } catch (err) {
    return { e: String(err) };
  }
}

function tryParseWsFrame(buf) {
  if (buf.length < 2) return null;
  const opcode = buf[0] & 0x0f;
  const masked = (buf[1] & 0x80) !== 0;
  let len = buf[1] & 0x7f;
  let offset = 2;

  if (len === 126) {
    if (buf.length < 4) return null;
    len = buf.readUInt16BE(2);
    offset = 4;
  } else if (len === 127) {
    if (buf.length < 10) return null;
    len = Number(buf.readBigUInt64BE(2));
    offset = 10;
  }

  let maskKey = null;
  if (masked) {
    if (buf.length < offset + 4) return null;
    maskKey = buf.subarray(offset, offset + 4);
    offset += 4;
  }

  if (buf.length < offset + len) return null;

  const payload = Buffer.from(buf.subarray(offset, offset + len));
  if (maskKey) {
    for (let i = 0; i < payload.length; i++) {
      payload[i] ^= maskKey[i & 3];
    }
  }

  return { opcode, payload, rest: buf.subarray(offset + len) };
}

function encodeWsFrame(opcode, payload) {
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x80 | opcode;
    header[1] = len;
  } else if (len <= 65535) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | opcode;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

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
    h === "[::1]" ||
    h.startsWith("127.") ||
    h.startsWith("10.") ||
    h.startsWith("192.168.") ||
    h.startsWith("169.254.") ||
    h.endsWith(".local") ||
    isPrivate172(h)
  ) {
    return false;
  }
  return true;
}

function isPrivate172(host) {
  const m = /^172\.(\d+)\./.exec(host);
  if (!m) return false;
  const second = parseInt(m[1], 10);
  return second >= 16 && second <= 31;
}


function sendMuxWsFrame(socket, type, streamId, payload) {
  if (socket.destroyed) return;
  const plen = payload ? payload.length : 0;
  const out = Buffer.allocUnsafe(5 + plen);
  out[0] = type;
  out.writeUInt32BE(streamId >>> 0, 1);
  if (payload && plen > 0) payload.copy(out, 5);
  try {
    socket.write(encodeWsFrame(0x2, out));
  } catch {}
}

function handleNodeMux(socket, head, wsKey) {
  const accept = crypto.createHash("sha1").update(wsKey + WS_MAGIC).digest("base64");
  socket.write(
    "HTTP/1.1 101 Switching Protocols\r\n" +
      "Upgrade: websocket\r\n" +
      "Connection: Upgrade\r\n" +
      `Sec-WebSocket-Accept: ${accept}\r\n` +
      "X-Mux: 1\r\n\r\n"
  );
  socket.setNoDelay(true);

  const streams = new Map();
  let wsBuffer = head && head.length > 0 ? Buffer.from(head) : Buffer.alloc(0);
  const pingTimer = setInterval(() => {
    if (!socket.destroyed) {
      try { socket.write(encodeWsFrame(0x9, Buffer.from("fm"))); } catch {}
    }
  }, 25000);
  if (pingTimer.unref) pingTimer.unref();

  const closeStream = (sid) => {
    const st = streams.get(sid);
    if (!st) return;
    streams.delete(sid);
    if (st.tcp && !st.tcp.destroyed) st.tcp.destroy();
  };

  const processMux = () => {
    while (true) {
      const frame = tryParseWsFrame(wsBuffer);
      if (!frame) break;
      wsBuffer = frame.rest;
      if (frame.opcode === 0x8) {
        try {
          socket.write(encodeWsFrame(0x8, Buffer.from([0x03, 0xe8])));
        } catch {}
        socket.end();
        for (const sid of Array.from(streams.keys())) closeStream(sid);
        return;
      } else if (frame.opcode === 0x9) {
        socket.write(encodeWsFrame(0x0a, frame.payload));
      } else if (frame.opcode === 0x0 || frame.opcode === 0x2) {
        const b = frame.payload;
        if (b.length < 5) continue;
        const ftype = b[0];
        const sid = b.readUInt32BE(1);
        if (ftype === 0x01) {
          if (b.length < 8) {
            sendMuxWsFrame(socket, 0x04, sid, Buffer.from("malformed open"));
            continue;
          }
          const port = b.readUInt16BE(5);
          const host = b.subarray(7).toString("utf8").trim();
          if (!host || !isAllowedHost(host) || !(port >= 1 && port <= 65535)) {
            sendMuxWsFrame(socket, 0x04, sid, Buffer.from("blocked host"));
            continue;
          }
          const tcp = net.createConnection({ host, port, autoSelectFamily: true, autoSelectFamilyAttemptTimeout: 500 });
          tcp.setNoDelay(true);
          const st = { tcp, connected: false, queue: [] };
          streams.set(sid, st);

          tcp.once("connect", () => {
            if (!streams.has(sid)) {
              tcp.destroy();
              return;
            }
            st.connected = true;
            for (const q of st.queue) {
              if (!tcp.destroyed) tcp.write(q);
            }
            st.queue = [];
            sendMuxWsFrame(socket, 0x02, sid);
          });
          tcp.on("data", (chunk) => {
            if (chunk.length > 0 && !socket.destroyed) {
              sendMuxWsFrame(socket, 0x03, sid, chunk);
            }
          });
          tcp.on("end", () => {
            if (!streams.has(sid)) return;
            closeStream(sid);
            sendMuxWsFrame(socket, 0x04, sid, Buffer.from("EOF"));
          });
          tcp.on("error", (err) => {
            if (!streams.has(sid)) return;
            closeStream(sid);
            sendMuxWsFrame(socket, 0x04, sid, Buffer.from(String(err).slice(0, 120)));
          });
        } else if (ftype === 0x03) {
          const st = streams.get(sid);
          if (!st) continue;
          const payload = b.subarray(5);
          if (payload.length === 0) continue;
          if (!st.connected) {
            st.queue.push(Buffer.from(payload));
          } else if (!st.tcp.destroyed) {
            st.tcp.write(payload);
          }
        } else if (ftype === 0x04) {
          closeStream(sid);
        } else if (ftype === 0x05) {
          sendMuxWsFrame(socket, 0x06, sid);
        }
      }
    }
  };

  if (wsBuffer.length > 0) processMux();
  socket.on("data", (chunk) => {
    wsBuffer = Buffer.concat([wsBuffer, chunk]);
    processMux();
  });
  const cleanup = () => {
    clearInterval(pingTimer);
    for (const sid of Array.from(streams.keys())) closeStream(sid);
  };
  socket.on("close", cleanup);
  socket.on("error", cleanup);
}
