// Project: https://github.com/onmux/frontmux-relay
/**
 * frontmux-relay - Netlify Edge Function Relay (Deno Edge Runtime)
 *
 * Protocol (100% compatible with frontmux-relay HTTP & Batch JSON mode):
 *   - Single : POST { k, m, u, h, b, ct, r }          -> { s, h, b }
 *   - Batch  : POST { k, q: [{ m, u, h, b, ct, r }] } -> { q: [{ s, h, b }, ...] }
 *   - Health : POST { k, action: "ping" | "stats" }   -> { ok: true, engine: "netlify-edge" }
 *
 * Deployment:
 *   1. Set Environment Variable AUTH_KEY in Netlify Site Configuration.
 *   2. Deploy via Netlify Drop or Git repository.
 *   3. Configure the deployed URL (with /api/relay) in frontmux-relay.
 */

export const config = {
  path: ["/api/relay", "/"],
};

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
  "x-nf-request-id",
  "x-nf-client-connection-ip",
  "x-nf-account-id",
  "x-nf-site-id",
  "x-nf-deploy-id",
  "x-country",
  "x-language",
]);

const DECOY_HTML =
  "<!DOCTYPE html><html><head><title>Service Status</title></head>" +
  "<body><h1>Service Ready</h1><p>Edge endpoint is online.</p></body></html>";

function getConfiguredAuthKey() {
  if (typeof Netlify !== "undefined" && Netlify.env && typeof Netlify.env.get === "function") {
    return Netlify.env.get("AUTH_KEY") || "CHANGE_ME_AUTH_KEY";
  }
  return "CHANGE_ME_AUTH_KEY";
}

export default async (request, _context) => {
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

    const expectedKey = getConfiguredAuthKey();
    const headerKey = request.headers.get("X-Auth-Key");
    const providedKey = (req && req.k) || headerKey;

    if (!req || providedKey !== expectedKey) {
      return decoyResponse();
    }

    if (req.action === "stats" || req.action === "ping") {
      return jsonResponse({
        ok: true,
        engine: "netlify-edge",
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
};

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
          // Ignore invalid header names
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
