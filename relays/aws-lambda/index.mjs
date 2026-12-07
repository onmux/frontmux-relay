// Project: https://github.com/onmux/frontmux-relay
// frontmux-relay - AWS Lambda Function URL Relay (HTTP / Batch JSON)
// Set Environment Variable: AUTH_KEY

const AUTH_KEY = process.env.AUTH_KEY || "CHANGE_ME_AUTH_KEY";
const SKIP_HEADERS = new Set([
  "host", "connection", "content-length", "transfer-encoding",
  "proxy-connection", "proxy-authorization", "x-forwarded-for",
  "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port",
]);
const DECOY_HTML = "<!DOCTYPE html><html><head><title>Service</title></head><body><h1>OK</h1></body></html>";

function decoy() {
  return { statusCode: 200, headers: { "content-type": "text/html; charset=utf-8" }, body: DECOY_HTML };
}
function jsonResp(obj) {
  return { statusCode: 200, headers: { "content-type": "application/json; charset=utf-8" }, body: JSON.stringify(obj) };
}

function isAllowedUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    const h = u.hostname.toLowerCase();
    return !(h === "localhost" || h === "127.0.0.1" || h === "::1" || h.startsWith("169.254.") || h.startsWith("10."));
  } catch {
    return false;
  }
}

async function execOne(item) {
  if (!item || typeof item !== "object" || !isAllowedUrl(item.u)) return { e: "bad or blocked url" };
  const headers = new Headers();
  if (item.h && typeof item.h === "object") {
    for (const [k, v] of Object.entries(item.h)) {
      if (!SKIP_HEADERS.has(k.toLowerCase()) && v != null) {
        try { headers.set(k, String(v)); } catch {}
      }
    }
  }
  const init = {
    method: String(item.m || "GET").toUpperCase(),
    headers,
    redirect: item.r === false ? "manual" : "follow",
  };
  if (item.b && !["GET", "HEAD"].includes(init.method)) {
    init.body = Buffer.from(item.b, "base64");
  }
  try {
    const resp = await fetch(item.u, init);
    const ab = await resp.arrayBuffer();
    const outHeaders = {};
    resp.headers.forEach((v, k) => {
      if (!["content-encoding", "transfer-encoding", "connection"].includes(k.toLowerCase())) outHeaders[k] = v;
    });
    return { s: resp.status, h: outHeaders, b: Buffer.from(ab).toString("base64") };
  } catch (err) {
    return { e: String(err) };
  }
}

export const handler = async (event) => {
  const method = event?.requestContext?.http?.method || event?.httpMethod || "GET";
  if (method !== "POST") return decoy();
  const rawBody = event.isBase64Encoded
    ? Buffer.from(event.body || "", "base64").toString("utf8")
    : (event.body || "");
  let payload;
  try { payload = JSON.parse(rawBody); } catch { return decoy(); }
  const hKey = event.headers?.["x-auth-key"] || event.headers?.["X-Auth-Key"];
  if (!payload || ((payload.k || hKey) !== AUTH_KEY)) return decoy();
  if (payload.action === "ping" || payload.action === "stats") return jsonResp({ ok: true, engine: "aws-lambda" });
  if (Array.isArray(payload.q)) {
    const q = await Promise.all(payload.q.map(execOne));
    return jsonResp({ q });
  }
  return jsonResp(await execOne(payload));
};
