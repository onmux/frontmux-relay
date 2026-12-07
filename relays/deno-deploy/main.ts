// Project: https://github.com/onmux/frontmux-relay
// frontmux-relay - Deno Deploy / Deno Server Relay (HTTP/Batch JSON + WebSocket Raw TCP)
// Set Environment Variable: AUTH_KEY

const AUTH_KEY = Deno.env.get("AUTH_KEY") || "CHANGE_ME_AUTH_KEY";
const DECOY_HTML = "<!DOCTYPE html><html><head><title>Service</title></head><body><h1>OK</h1></body></html>";
const SKIP_HEADERS = new Set([
  "host", "connection", "content-length", "transfer-encoding",
  "proxy-connection", "proxy-authorization", "x-forwarded-for",
  "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port",
]);

function decoy(): Response {
  return new Response(DECOY_HTML, { status: 200, headers: { "content-type": "text/html; charset=utf-8" } });
}
function jsonResp(obj: unknown): Response {
  return new Response(JSON.stringify(obj), { status: 200, headers: { "content-type": "application/json; charset=utf-8" } });
}

function isAllowedUrl(raw: string): boolean {
  try {
    const u = new URL(raw);
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    const h = u.hostname.toLowerCase();
    return !(h === "localhost" || h === "127.0.0.1" || h === "::1" || h.startsWith("169.254.") || h.startsWith("10."));
  } catch {
    return false;
  }
}

async function execOne(item: Record<string, unknown>) {
  const url = String(item?.u || "");
  if (!isAllowedUrl(url)) return { e: "bad or blocked url" };
  const headers = new Headers();
  if (item.h && typeof item.h === "object") {
    for (const [k, v] of Object.entries(item.h as Record<string, string>)) {
      if (!SKIP_HEADERS.has(k.toLowerCase()) && v != null) {
        try { headers.set(k, String(v)); } catch {}
      }
    }
  }
  const method = String(item.m || "GET").toUpperCase();
  const init: RequestInit = { method, headers, redirect: item.r === false ? "manual" : "follow" };
  if (item.b && !["GET", "HEAD"].includes(method)) {
    const bin = atob(String(item.b));
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    init.body = bytes;
  }
  try {
    const resp = await fetch(url, init);
    const bytes = new Uint8Array(await resp.arrayBuffer());
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    const outH: Record<string, string> = {};
    resp.headers.forEach((v, k) => {
      if (!["content-encoding", "transfer-encoding", "connection"].includes(k.toLowerCase())) outH[k] = v;
    });
    return { s: resp.status, h: outH, b: btoa(bin) };
  } catch (err) {
    return { e: String(err) };
  }
}

Deno.serve(async (req: Request): Promise<Response> => {
  const url = new URL(req.url);
  if (req.headers.get("upgrade")?.toLowerCase() === "websocket") {
    const key = req.headers.get("x-auth-key") || url.searchParams.get("k");
    if (key !== AUTH_KEY) return new Response("Forbidden", { status: 403 });
    const host = req.headers.get("x-target-host") || url.searchParams.get("host") || "";
    const port = parseInt(req.headers.get("x-target-port") || url.searchParams.get("port") || "443", 10);
    if (!host || !(port >= 1 && port <= 65535)) return new Response("Bad target", { status: 400 });

    const { socket, response } = Deno.upgradeWebSocket(req);
    socket.binaryType = "arraybuffer";
    let conn: Deno.TcpConn | null = null;
    const pending: Uint8Array[] = [];

    socket.onopen = async () => {
      try {
        conn = await Deno.connect({ hostname: host, port });
        for (const chunk of pending) await conn.write(chunk);
        pending.length = 0;
        const buf = new Uint8Array(32768);
        while (true) {
          const n = await conn.read(buf);
          if (n === null) break;
          if (socket.readyState === WebSocket.OPEN) socket.send(buf.slice(0, n));
        }
      } catch {} finally {
        try { socket.close(); } catch {}
        try { conn?.close(); } catch {}
      }
    };
    socket.onmessage = async (ev) => {
      const data = ev.data instanceof ArrayBuffer ? new Uint8Array(ev.data) : new TextEncoder().encode(String(ev.data));
      if (conn) {
        try { await conn.write(data); } catch {}
      } else {
        pending.push(data);
      }
    };
    socket.onclose = () => { try { conn?.close(); } catch {} };
    return response;
  }

  if (req.method !== "POST") return decoy();
  let payload: Record<string, unknown>;
  try { payload = await req.json(); } catch { return decoy(); }
  if ((payload?.k || req.headers.get("x-auth-key")) !== AUTH_KEY) return decoy();
  if (payload.action === "ping" || payload.action === "stats") return jsonResp({ ok: true, engine: "deno-deploy" });
  if (Array.isArray(payload.q)) {
    const q = await Promise.all(payload.q.map((it) => execOne(it as Record<string, unknown>)));
    return jsonResp({ q });
  }
  return jsonResp(await execOne(payload));
});
