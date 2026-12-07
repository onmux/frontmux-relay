// Project: https://github.com/onmux/frontmux-relay
/**
 * frontmux-relay - Vercel Edge Relay (V8 Edge Runtime)
 *
 * Built in the same Web-Standard Edge style as Cloudflare Workers:
 *   - Runs on Vercel Edge Runtime (V8 isolates, zero cold start, global PoPs).
 *   - Protocol (100% compatible with frontmux-relay HTTP & Batch JSON mode):
 *     - Single : POST { k, m, u, h, b, ct, r }          -> { s, h, b }
 *     - Batch  : POST { k, q: [{ m, u, h, b, ct, r }] } -> { q: [{ s, h, b }, ...] }
 *     - Health : POST { k, action: "ping" | "stats" }   -> { ok: true, engine: "vercel-edge" }
 *
 * Deployment:
 *   1. Set Environment Variable AUTH_KEY in Vercel Project Settings.
 *   2. Deploy via Vercel Drop (vercel.com/drop) or GitHub.
 *   3. Use `https://your-project.vercel.app/api/relay` (or your Custom Domain) in frontmux-relay.
 */

export const config = {
  runtime: "edge",
};

const DEFAULT_AUTH_KEY =
  (typeof process !== "undefined" && process.env && process.env.AUTH_KEY) ||
  "CHANGE_ME_AUTH_KEY";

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
  "x-vercel-id",
  "x-vercel-ip-country",
  "x-vercel-ip-city",
  "x-vercel-ip-latitude",
  "x-vercel-ip-longitude",
  "x-vercel-forwarded-for",
  "x-vercel-deployment-url",
]);

const DECOY_HTML =
  "<!DOCTYPE html><html><head><title>Welcome</title></head>" +
  "<body><h1>Service Ready</h1><p>Edge endpoint is online.</p></body></html>";

export default async function handler(request) {
  try {
    if (request.method !== "POST") {
      return decoyResponse();
    }

    let req;
    try {
      req = await request.json();
    } catch {
      return decoyResponse();
    }

    const headerKey = request.headers.get("X-Auth-Key");
    const authKey = (req && req.k) || headerKey;
    if (!req || authKey !== DEFAULT_AUTH_KEY) {
      return decoyResponse();
    }

    if (req.action === "stats" || req.action === "ping") {
      return jsonResponse({
        ok: true,
        engine: "vercel-edge",
        region:
          (typeof process !== "undefined" && process.env && process.env.VERCEL_REGION) ||
          "edge",
      });
    }

    if (Array.isArray(req.q)) {
      const results = await Promise.all(req.q.map((item) => executeSingleFetch(item)));
      return jsonResponse({ q: results });
    }

    const single = await executeSingleFetch(req);
    return jsonResponse(single);
  } catch (err) {
    return jsonResponse({ e: String(err) }, 200);
  }
}

function decoyResponse() {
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
