// Project: https://github.com/onmux/frontmux-relay
/**
 * GFront Relay — Google Apps Script (Enhanced Edition)
 *
 * Modes:
 *   1. Single : POST { k, m, u, h, b, ct, r }       -> { s, h, b, quota_used }
 *   2. Batch  : POST { k, q: [{m,u,h,b,ct,r}, ...] } -> { q: [{s,h,b}, ...], quota_used }
 *   3. Stats  : POST { k, action: "stats" }          -> { ok: true, date, quota_used, cache_mode }
 *
 * Key Features:
 *   - Two-tier caching for public GET requests:
 *       L1: Fast in-memory ScriptCache (always on, zero setup, up to 6 hours)
 *       L2: Optional Google Sheet circular buffer (set CACHE_SPREADSHEET_ID)
 *   - Daily server-side UrlFetch counter stored in PropertiesService
 *     (resets daily based on America/Los_Angeles time, matching Google quotas).
 *   - Active-probing defense (returns harmless decoy HTML on invalid key or GET).
 *   - Strips proxy/IP-leaking headers and blocks private/localhost URLs.
 */

const AUTH_KEY = "CHANGE_ME_AUTH_KEY";

// Set to true only while debugging initial setup; keep false in production
// so scanners receive decoy HTML instead of JSON errors.
const DIAGNOSTIC_MODE = false;

// ── Caching Settings ─────────────────────────────────────────
// L1 in-memory cache (CacheService) is fast and requires no Spreadsheet.
const ENABLE_MEMORY_CACHE = true;
const MEMORY_CACHE_MAX_TTL = 21600; // Google ScriptCache limit: 6 hours (seconds)

// L2 optional Spreadsheet cache (leave as-is to disable L2).
const CACHE_SPREADSHEET_ID = "CHANGE_ME_TO_CACHE_SPREADSHEET_ID";
const CACHE_SHEET_NAME = "RelayCache";
const CACHE_META_SHEET_NAME = "RelayMeta";
const CACHE_META_CURSOR_CELL = "A1";
const CACHE_MAX_ROWS = 5000;
const CACHE_MAX_BODY_BYTES = 35000;
const CACHE_DEFAULT_TTL_SECONDS = 86400;

const VARY_KEY_HEADERS = ["accept-encoding", "accept-language"];

// Hop-by-hop and IP-leaking headers stripped before forwarding.
const SKIP_HEADERS = {
  host: 1, connection: 1, "content-length": 1,
  "transfer-encoding": 1, "proxy-connection": 1, "proxy-authorization": 1,
  "priority": 1, te: 1,
  "x-forwarded-for": 1, "x-forwarded-host": 1, "x-forwarded-proto": 1,
  "x-forwarded-port": 1, "x-real-ip": 1, "forwarded": 1, "via": 1,
};

// Only idempotent methods are replayed individually if fetchAll() fails.
const SAFE_REPLAY_METHODS = { GET: 1, HEAD: 1, OPTIONS: 1 };

// Requests with these headers bypass caching completely.
const CACHE_BUSTING_HEADERS = {
  authorization: 1, cookie: 1, "x-api-key": 1,
  "proxy-authorization": 1, "set-cookie": 1,
};

const DECOY_HTML =
  "<!DOCTYPE html><html><head><title>Web App</title></head>" +
  "<body><p>The script completed but did not return anything.</p>" +
  "</body></html>";

// ── Entry Points ─────────────────────────────────────────────

function doGet() {
  return ContentService
    .createTextOutput(DECOY_HTML)
    .setMimeType(ContentService.MimeType.HTML);
}

function doPost(e) {
  try {
    if (!e || !e.postData || !e.postData.contents) {
      return _decoyOrError({ e: "empty body" });
    }

    var req = JSON.parse(e.postData.contents);
    if (req.k !== AUTH_KEY) {
      return _decoyOrError({ e: "unauthorized" });
    }

    // Zero-quota stats/ping action for monitoring clients
    if (req.action === "stats" || req.action === "ping") {
      return _json({
        ok: true,
        date: _quotaDateKey(),
        quota_used: _getQuotaUsed(),
        memory_cache: ENABLE_MEMORY_CACHE,
        sheet_cache: _isSheetCacheEnabled(),
      });
    }

    if (Array.isArray(req.q)) {
      return _doBatch(req.q);
    }

    return _doSingle(req);
  } catch (err) {
    return _decoyOrError({ e: String(err) });
  }
}

function _decoyOrError(jsonBody) {
  if (DIAGNOSTIC_MODE) return _json(jsonBody);
  return ContentService
    .createTextOutput(DECOY_HTML)
    .setMimeType(ContentService.MimeType.HTML);
}

// ── Single Request Handler ───────────────────────────────────

function _doSingle(req) {
  if (!_isAllowedUrl(req.u)) {
    return _json({ e: "bad or blocked url" });
  }

  // Check L1 memory cache and L2 sheet cache for public GET requests
  if (_canUseCache(req)) {
    var cached = _getFromAnyCache(req.u, req.h);
    if (cached) {
      return _json({
        s: cached.status,
        h: JSON.parse(cached.headers),
        b: cached.body,
        cached: true,
        quota_used: _getQuotaUsed(),
      });
    }

    var fetched = _fetchAndStoreCache(req.u, req.h, req);
    if (fetched) {
      var usedAfterCacheFetch = _addQuotaUsed(1);
      return _json({
        s: fetched.status,
        h: JSON.parse(fetched.headers),
        b: fetched.body,
        cached: false,
        quota_used: usedAfterCacheFetch,
      });
    }
  }

  // Standard uncached relay
  var opts = _buildOpts(req);
  var resp = UrlFetchApp.fetch(req.u, opts);
  var used = _addQuotaUsed(1);

  return _json({
    s: resp.getResponseCode(),
    h: _respHeaders(resp),
    b: Utilities.base64Encode(resp.getContent()),
    quota_used: used,
  });
}

// ── Batch Request Handler ────────────────────────────────────

function _doBatch(items) {
  var fetchArgs = [];
  var fetchIndex = [];
  var fetchMethods = [];
  var errorMap = {};

  for (var i = 0; i < items.length; i++) {
    var item = items[i];
    if (!item || typeof item !== "object") {
      errorMap[i] = "bad item";
      continue;
    }
    if (!_isAllowedUrl(item.u)) {
      errorMap[i] = "bad or blocked url";
      continue;
    }
    try {
      var opts = _buildOpts(item);
      opts.url = item.u;
      fetchArgs.push(opts);
      fetchIndex.push(i);
      fetchMethods.push(String(item.m || "GET").toUpperCase());
    } catch (buildErr) {
      errorMap[i] = String(buildErr);
    }
  }

  var responses = [];
  var actualCalls = 0;

  if (fetchArgs.length > 0) {
    try {
      responses = UrlFetchApp.fetchAll(fetchArgs);
      actualCalls = fetchArgs.length;
    } catch (fetchAllErr) {
      // Fallback: replay only safe idempotent methods one by one
      responses = [];
      for (var j = 0; j < fetchArgs.length; j++) {
        try {
          if (!SAFE_REPLAY_METHODS[fetchMethods[j]]) {
            errorMap[fetchIndex[j]] = "batch failed; unsafe method not replayed";
            responses[j] = null;
            continue;
          }
          var fallbackReq = fetchArgs[j];
          var fallbackOpts = {};
          for (var key in fallbackReq) {
            if (Object.prototype.hasOwnProperty.call(fallbackReq, key) && key !== "url") {
              fallbackOpts[key] = fallbackReq[key];
            }
          }
          responses[j] = UrlFetchApp.fetch(fallbackReq.url, fallbackOpts);
          actualCalls++;
        } catch (singleErr) {
          errorMap[fetchIndex[j]] = String(singleErr);
          responses[j] = null;
        }
      }
    }
  }

  var used = actualCalls > 0 ? _addQuotaUsed(actualCalls) : _getQuotaUsed();
  var results = [];
  var rIdx = 0;

  for (var i = 0; i < items.length; i++) {
    if (Object.prototype.hasOwnProperty.call(errorMap, i)) {
      results.push({ e: errorMap[i] });
    } else {
      var resp = responses[rIdx++];
      if (!resp) {
        results.push({ e: "fetch failed" });
      } else {
        results.push({
          s: resp.getResponseCode(),
          h: _respHeaders(resp),
          b: Utilities.base64Encode(resp.getContent()),
        });
      }
    }
  }

  return _json({ q: results, quota_used: used });
}

// ── Security & Request Builders ──────────────────────────────

function _isAllowedUrl(url) {
  if (!url || typeof url !== "string") return false;
  if (!url.match(/^https?:\/\//i)) return false;

  // Block localhost and common private/internal IP ranges (SSRF guard)
  var hostMatch = url.match(/^https?:\/\/([^\/:?#]+)/i);
  if (!hostMatch) return false;
  var host = hostMatch[1].toLowerCase();

  if (
    host === "localhost" ||
    host === "127.0.0.1" ||
    host === "::1" ||
    host.indexOf("127.") === 0 ||
    host.indexOf("10.") === 0 ||
    host.indexOf("192.168.") === 0 ||
    host.indexOf("169.254.") === 0
  ) {
    return false;
  }
  return true;
}

function _buildOpts(req) {
  var opts = {
    method: (req.m || "GET").toLowerCase(),
    muteHttpExceptions: true,
    followRedirects: req.r !== false,
    validateHttpsCertificates: true,
    escaping: false,
  };
  if (req.h && typeof req.h === "object") {
    var headers = {};
    for (var k in req.h) {
      if (Object.prototype.hasOwnProperty.call(req.h, k) && !SKIP_HEADERS[k.toLowerCase()]) {
        headers[k] = req.h[k];
      }
    }
    opts.headers = headers;
  }
  if (req.b) {
    opts.payload = Utilities.base64Decode(req.b);
    if (req.ct) opts.contentType = req.ct;
  }
  return opts;
}

function _respHeaders(resp) {
  try {
    if (typeof resp.getAllHeaders === "function") return resp.getAllHeaders();
  } catch (err) {}
  return resp.getHeaders();
}

function _json(obj) {
  return ContentService
    .createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}

// ── Daily Quota Counter (PropertiesService) ──────────────────

function _quotaDateKey() {
  // Google Apps Script daily quotas reset at midnight Pacific Time
  return Utilities.formatDate(new Date(), "America/Los_Angeles", "yyyy-MM-dd");
}

function _getQuotaUsed() {
  try {
    var props = PropertiesService.getScriptProperties();
    var key = "quota_" + _quotaDateKey();
    var val = parseInt(props.getProperty(key) || "0", 10);
    return isNaN(val) ? 0 : val;
  } catch (e) {
    return 0;
  }
}

function _addQuotaUsed(delta) {
  try {
    var props = PropertiesService.getScriptProperties();
    var key = "quota_" + _quotaDateKey();
    var current = parseInt(props.getProperty(key) || "0", 10);
    if (isNaN(current)) current = 0;
    var updated = current + delta;
    props.setProperty(key, String(updated));
    return updated;
  } catch (e) {
    return 0;
  }
}

// ── Two-Tier Cache (L1 Memory + L2 Spreadsheet) ──────────────

function _isSheetCacheEnabled() {
  return CACHE_SPREADSHEET_ID && CACHE_SPREADSHEET_ID !== "CHANGE_ME_TO_CACHE_SPREADSHEET_ID";
}

function _canUseCache(req) {
  if (!ENABLE_MEMORY_CACHE && !_isSheetCacheEnabled()) return false;
  if ((req.m || "GET").toUpperCase() !== "GET") return false;
  if (req.b) return false;

  if (req.h && typeof req.h === "object") {
    for (var k in req.h) {
      if (Object.prototype.hasOwnProperty.call(req.h, k) && CACHE_BUSTING_HEADERS[k.toLowerCase()]) {
        return false;
      }
    }
  }
  return true;
}

function _getFromAnyCache(url, reqHeaders) {
  var hash = _getCacheKey(url, reqHeaders);

  // L1: Fast in-memory ScriptCache
  if (ENABLE_MEMORY_CACHE) {
    try {
      var mem = CacheService.getScriptCache().get("c_" + hash);
      if (mem) {
        var entry = JSON.parse(mem);
        entry.headers = _refreshCachedHeaders(entry.headers, entry.timestamp, "HIT from memory-cache");
        return entry;
      }
    } catch (e) {}
  }

  // L2: Optional Google Sheet cache
  if (_isSheetCacheEnabled()) {
    return _getFromSheetCache(hash);
  }
  return null;
}

function _fetchAndStoreCache(url, reqHeaders, req) {
  try {
    var opts = _buildOpts(req);
    var response = UrlFetchApp.fetch(url, opts);
    var status = response.getResponseCode();
    var headers = _respHeaders(response);
    var body = Utilities.base64Encode(response.getContent());
    var headersJson = JSON.stringify(headers);

    var cacheControl = headers["Cache-Control"] || headers["cache-control"] || null;
    var ttlSeconds = _parseMaxAge(cacheControl);

    if (ttlSeconds > 0 && body.length <= CACHE_MAX_BODY_BYTES) {
      var hash = _getCacheKey(url, reqHeaders);
      var nowIso = new Date().toISOString();

      // Store in L1 memory cache (up to 6 hours)
      if (ENABLE_MEMORY_CACHE) {
        try {
          var memPayload = JSON.stringify({
            status: status,
            headers: headersJson,
            body: body,
            timestamp: nowIso,
          });
          if (memPayload.length < 95000) {
            CacheService.getScriptCache().put(
              "c_" + hash,
              memPayload,
              Math.min(ttlSeconds, MEMORY_CACHE_MAX_TTL)
            );
          }
        } catch (e) {}
      }

      // Store in L2 Google Sheet cache if enabled
      if (_isSheetCacheEnabled()) {
        _writeToSheetCache(hash, url, status, headersJson, body, nowIso, ttlSeconds);
      }
    }

    return { status: status, headers: headersJson, body: body };
  } catch (e) {
    return null;
  }
}

function _getHeaderCaseInsensitive(headers, targetKey) {
  var target = targetKey.toLowerCase();
  for (var k in headers) {
    if (Object.prototype.hasOwnProperty.call(headers, k) && k.toLowerCase() === target) {
      return headers[k];
    }
  }
  return null;
}

function _getCacheKey(url, reqHeaders) {
  var parts = [url];
  if (reqHeaders && typeof reqHeaders === "object") {
    for (var i = 0; i < VARY_KEY_HEADERS.length; i++) {
      var name = VARY_KEY_HEADERS[i];
      var val = _getHeaderCaseInsensitive(reqHeaders, name);
      parts.push(name + ":" + (val && String(val).trim() !== "" ? val.toLowerCase().replace(/\s/g, "") : "<none>"));
    }
  } else {
    for (var j = 0; j < VARY_KEY_HEADERS.length; j++) {
      parts.push(VARY_KEY_HEADERS[j] + ":<none>");
    }
  }
  return _md5Hex(parts.join("|"));
}

function _md5Hex(input) {
  var rawHash = Utilities.computeDigest(Utilities.DigestAlgorithm.MD5, input);
  return rawHash.map(function (b) {
    var v = b < 0 ? 256 + b : b;
    return ("0" + v.toString(16)).slice(-2);
  }).join("");
}

function _parseMaxAge(cacheControlHeader) {
  if (!cacheControlHeader) return CACHE_DEFAULT_TTL_SECONDS;
  var lower = cacheControlHeader.toLowerCase();
  if (lower.indexOf("no-cache") !== -1 || lower.indexOf("no-store") !== -1 || lower.indexOf("private") !== -1) {
    return 0;
  }
  var match = lower.match(/max-age=(\d+)/);
  if (match) {
    return Math.max(60, Math.min(parseInt(match[1], 10), 2592000));
  }
  return CACHE_DEFAULT_TTL_SECONDS;
}

function _refreshCachedHeaders(headersJson, timestamp, hitLabel) {
  var headers = JSON.parse(headersJson);
  var cachedAt = new Date(timestamp);
  var now = new Date();
  var ageSeconds = Math.max(0, Math.floor((now.getTime() - cachedAt.getTime()) / 1000));

  headers["Date"] = now.toUTCString();
  headers["Age"] = String(ageSeconds);
  var originalCc = headers["Cache-Control"] || headers["cache-control"];
  if (originalCc) headers["X-Original-Cache-Control"] = originalCc;

  headers["Cache-Control"] = "public, max-age=" + Math.max(0, _parseMaxAge(originalCc) - ageSeconds);
  headers["X-Cache"] = hitLabel || "HIT";
  headers["X-Cached-At"] = cachedAt.toUTCString();
  return JSON.stringify(headers);
}

// ── L2 Spreadsheet Cache Helpers ─────────────────────────────

function _initCacheSheet() {
  if (!_isSheetCacheEnabled()) return null;
  try {
    var ss = SpreadsheetApp.openById(CACHE_SPREADSHEET_ID);
    var sheet = ss.getSheetByName(CACHE_SHEET_NAME);
    if (!sheet) {
      sheet = ss.insertSheet(CACHE_SHEET_NAME);
      sheet.getRange(1, 1, 1, 7).setValues([[
        "URL_Hash", "URL", "Status", "Headers", "Body", "Timestamp", "Expires_At"
      ]]);
    }
    return sheet;
  } catch (e) {
    return null;
  }
}

function _getMetaSheet() {
  if (!_isSheetCacheEnabled()) return null;
  try {
    var ss = SpreadsheetApp.openById(CACHE_SPREADSHEET_ID);
    var sheet = ss.getSheetByName(CACHE_META_SHEET_NAME);
    if (!sheet) {
      sheet = ss.insertSheet(CACHE_META_SHEET_NAME);
      sheet.getRange(CACHE_META_CURSOR_CELL).setValue(2);
      sheet.hideSheet();
    }
    return sheet;
  } catch (e) {
    return null;
  }
}

function _getFromSheetCache(hash) {
  var sheet = _initCacheSheet();
  if (!sheet) return null;
  var found = sheet.createTextFinder(hash).matchEntireCell(true).findNext();
  if (!found) return null;

  var row = sheet.getRange(found.getRow(), 1, 1, 7).getValues()[0];
  var expiresAt = row[6];
  if (expiresAt && expiresAt instanceof Date && expiresAt < new Date()) return null;

  return {
    status: row[2],
    headers: _refreshCachedHeaders(row[3], row[5], "HIT from relay-spreadsheet"),
    body: row[4],
  };
}

function _writeToSheetCache(hash, url, status, headersJson, body, nowIso, ttlSeconds) {
  var sheet = _initCacheSheet();
  if (!sheet) return;
  var expiresAt = new Date(new Date().getTime() + ttlSeconds * 1000);
  var rowData = [hash, url, status, headersJson, body, nowIso, expiresAt];

  var metaSheet = _getMetaSheet();
  if (metaSheet) {
    var totalRows = sheet.getDataRange().getNumRows();
    if (totalRows < CACHE_MAX_ROWS + 1) {
      sheet.insertRowsAfter(totalRows, CACHE_MAX_ROWS + 1 - totalRows);
    }
    var cursor = metaSheet.getRange(CACHE_META_CURSOR_CELL).getValue();
    if (typeof cursor !== "number" || cursor < 2) cursor = 2;
    var writeRow = totalRows < CACHE_MAX_ROWS + 1 ? totalRows + 1 : cursor;

    sheet.getRange(writeRow, 1, 1, 7).setValues([rowData]);
    var nextRow = writeRow + 1 > CACHE_MAX_ROWS + 1 ? 2 : writeRow + 1;
    metaSheet.getRange(CACHE_META_CURSOR_CELL).setValue(nextRow);
  } else {
    sheet.appendRow(rowData);
  }
}