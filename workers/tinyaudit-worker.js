const REPORT_TTL_SECONDS = 60 * 60 * 24 * 7;
const FETCH_TIMEOUT_MS = 5000;
const MAX_BODY_CHARS = 750000;
const SHARE_ORIGIN = "https://tinyaudit.archework.ai";

const CHECK_NAMES = [
  "SSL",
  "Trackers",
  "Cookie Consent",
  "CMS",
  "Core Web Vitals",
  "Security Headers",
  "External Scripts",
  "Privacy Policy"
];

const TRACKERS = [
  { name: "Google Analytics", re: /googletagmanager\.com|google-analytics\.com|gtag\(/i },
  { name: "Meta Pixel", re: /connect\.facebook\.net|fbq\(/i },
  { name: "TikTok Pixel", re: /analytics\.tiktok\.com|ttq\./i },
  { name: "LinkedIn Insight", re: /snap\.licdn\.com|linkedin_partner_id/i },
  { name: "Hotjar", re: /static\.hotjar\.com|hj\(/i },
  { name: "Segment", re: /cdn\.segment\.com|analytics\.load/i },
  { name: "HubSpot", re: /js\.hs-scripts\.com|hubspot/i },
  { name: "Plausible", re: /plausible\.io/i }
];

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders() });
    }

    try {
      if (request.method === "POST" && url.pathname === "/scan") {
        return json(await scan(request));
      }

      if (request.method === "POST" && url.pathname === "/save") {
        return json(await save(request, env));
      }

      if (request.method === "GET" && url.pathname.startsWith("/r/")) {
        return json(await readReport(url.pathname.slice(3), env));
      }

      return json({ error: "Not found" }, 404);
    } catch (error) {
      return json({ error: error.message || "Scan failed" }, error.status || 500);
    }
  }
};

async function scan(request) {
  const { url } = await request.json().catch(() => ({}));
  const target = normalizeTargetUrl(url);
  const started = Date.now();
  const response = await fetchWithTimeout(target.toString(), {
    headers: {
      "accept": "text/html,application/xhtml+xml"
    },
    redirect: "follow"
  });
  const responseTime = Date.now() - started;
  const finalUrl = new URL(response.url || target.toString());
  const contentType = response.headers.get("content-type") || "";
  const html = contentType.includes("text/html") ? await readLimited(response) : "";
  const scriptSources = extractScriptSources(html, finalUrl);

  const checks = [
    checkSsl(finalUrl, response),
    checkTrackers(html),
    checkCookieConsent(html),
    checkCms(html, response.headers),
    checkVitals(html, scriptSources, responseTime),
    checkSecurityHeaders(response.headers),
    checkExternalScripts(scriptSources),
    await checkPrivacy(finalUrl, html)
  ];

  return {
    url: finalUrl.toString(),
    score: calculateScore(checks),
    checks,
    scannedAt: new Date().toISOString()
  };
}

async function save(request, env) {
  assertKv(env);
  const report = await request.json().catch(() => null);
  if (!report || !Array.isArray(report.checks)) throw httpError("Invalid report", 400);

  const sanitized = {
    url: String(report.url || ""),
    score: Number.isFinite(report.score) ? Math.max(0, Math.min(100, Math.round(report.score))) : calculateScore(report.checks),
    checks: report.checks.slice(0, 8).map((check) => ({
      name: String(check.name || "").slice(0, 80),
      status: ["pass", "warn", "fail"].includes(check.status) ? check.status : "warn",
      detail: String(check.detail || "").slice(0, 400)
    })),
    scannedAt: report.scannedAt || new Date().toISOString()
  };
  const id = crypto.randomUUID().replaceAll("-", "").slice(0, 8);
  await env.TINYAUDIT_SCANS.put(id, JSON.stringify(sanitized), { expirationTtl: REPORT_TTL_SECONDS });
  return { id, shareUrl: `${SHARE_ORIGIN}/r/${id}` };
}

async function readReport(id, env) {
  assertKv(env);
  if (!/^[a-z0-9]{6,24}$/i.test(id)) throw httpError("Invalid report id", 400);
  const value = await env.TINYAUDIT_SCANS.get(id);
  if (!value) throw httpError("Report not found", 404);
  return JSON.parse(value);
}

function normalizeTargetUrl(value) {
  if (!value || typeof value !== "string") throw httpError("URL is required", 400);
  const withProtocol = /^https?:\/\//i.test(value.trim()) ? value.trim() : `https://${value.trim()}`;
  let url;
  try {
    url = new URL(withProtocol);
  } catch {
    throw httpError("Invalid URL", 400);
  }
  if (!["http:", "https:"].includes(url.protocol)) throw httpError("Unsupported URL protocol", 400);
  url.hash = "";
  return url;
}

async function fetchWithTimeout(url, init = {}) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort("Timed out"), FETCH_TIMEOUT_MS);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timeout);
  }
}

async function readLimited(response) {
  const text = await response.text();
  return text.slice(0, MAX_BODY_CHARS);
}

function checkSsl(url, response) {
  if (url.protocol !== "https:") {
    return result("SSL", "fail", "The final URL is not using HTTPS.");
  }

  const cert = response.cf && response.cf.tlsVersion ? `TLS ${response.cf.tlsVersion}` : "HTTPS connection accepted";
  return result("SSL", "pass", `${cert}. Certificate issuer and expiry are not exposed by standard Worker fetch responses.`);
}

function checkTrackers(html) {
  const found = TRACKERS.filter((tracker) => tracker.re.test(html)).map((tracker) => tracker.name);
  if (found.length === 0) return result("Trackers", "pass", "No common tracker scripts were detected in the initial HTML.");
  if (found.length <= 2) return result("Trackers", "warn", `${found.length} tracker pattern(s): ${found.join(", ")}.`);
  return result("Trackers", "fail", `${found.length} tracker pattern(s): ${found.slice(0, 5).join(", ")}.`);
}

function checkCookieConsent(html) {
  const patterns = /cookie consent|cookie banner|cookiebot|onetrust|osano|iubenda|didomi|privacy preferences|accept cookies|reject cookies/i;
  if (patterns.test(html)) return result("Cookie Consent", "pass", "Cookie consent or privacy preference UI text was found.");
  return result("Cookie Consent", "warn", "No common cookie consent banner markers were found in the initial HTML.");
}

function checkCms(html, headers) {
  const generator = html.match(/<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i);
  const poweredBy = headers.get("x-powered-by");
  const hints = [];

  if (generator) hints.push(generator[1].trim());
  if (/wp-content|wp-includes|wordpress/i.test(html)) hints.push("WordPress");
  if (/cdn\.shopify\.com|Shopify\.theme|x-shopify/i.test(html)) hints.push("Shopify");
  if (/static\.wixstatic\.com|wix-code/i.test(html)) hints.push("Wix");
  if (/squarespace\.com|static1\.squarespace\.com/i.test(html)) hints.push("Squarespace");
  if (/webflow\.js|uploads-ssl\.webflow\.com/i.test(html)) hints.push("Webflow");
  if (poweredBy) hints.push(`X-Powered-By: ${poweredBy}`);

  const unique = [...new Set(hints)].slice(0, 4);
  if (unique.length === 0) return result("CMS", "warn", "No CMS fingerprint was detected from common HTML or header markers.");
  return result("CMS", "pass", `Detected hints: ${unique.join(", ")}.`);
}

function checkVitals(html, scriptSources, responseTime) {
  const kb = Math.round(new TextEncoder().encode(html).length / 1024);
  let score = 0;
  if (responseTime > 2500) score += 2;
  else if (responseTime > 1200) score += 1;
  if (kb > 600) score += 2;
  else if (kb > 250) score += 1;
  if (scriptSources.length > 35) score += 2;
  else if (scriptSources.length > 18) score += 1;

  if (score <= 1) {
    return result("Core Web Vitals", "pass", `Estimated good: FCP ${responseTime}ms, LCP likely acceptable, CLS not measurable from static HTML.`);
  }
  if (score <= 3) {
    return result("Core Web Vitals", "warn", `Estimated needs improvement: ${responseTime}ms response, ${kb}KB HTML, ${scriptSources.length} scripts.`);
  }
  return result("Core Web Vitals", "fail", `Estimated poor: ${responseTime}ms response, ${kb}KB HTML, ${scriptSources.length} scripts.`);
}

function checkSecurityHeaders(headers) {
  const present = [];
  const missing = [];
  [
    ["content-security-policy", "CSP"],
    ["strict-transport-security", "HSTS"],
    ["x-frame-options", "X-Frame-Options"]
  ].forEach(([header, label]) => {
    if (headers.get(header)) present.push(label);
    else missing.push(label);
  });

  if (missing.length === 0) return result("Security Headers", "pass", `Present: ${present.join(", ")}.`);
  if (present.length > 0) return result("Security Headers", "warn", `Present: ${present.join(", ")}. Missing: ${missing.join(", ")}.`);
  return result("Security Headers", "fail", `Missing: ${missing.join(", ")}.`);
}

function checkExternalScripts(scriptSources) {
  const origins = [...new Set(scriptSources.filter((src) => src.external).map((src) => src.origin))];
  if (origins.length === 0) return result("External Scripts", "pass", "No external script origins were found in the initial HTML.");
  if (origins.length <= 5) return result("External Scripts", "warn", `${origins.length} external origin(s): ${origins.join(", ")}.`);
  return result("External Scripts", "fail", `${origins.length} external origin(s): ${origins.slice(0, 6).join(", ")}.`);
}

async function checkPrivacy(finalUrl, html) {
  if (/href=["'][^"']*(privacy|privacy-policy|privacy_notice)[^"']*["']/i.test(html)) {
    return result("Privacy Policy", "pass", "A privacy policy link was found in the initial HTML.");
  }

  const paths = ["/privacy", "/privacy-policy", "/privacy-notice"];
  for (const path of paths) {
    try {
      const probe = new URL(path, finalUrl);
      const response = await fetchWithTimeout(probe.toString(), { method: "HEAD", redirect: "follow" });
      if (response.ok) return result("Privacy Policy", "pass", `Found a reachable privacy page at ${path}.`);
    } catch {
      // Continue trying the remaining common paths.
    }
  }
  return result("Privacy Policy", "warn", "No privacy policy link or common privacy path was found.");
}

function extractScriptSources(html, baseUrl) {
  const matches = html.matchAll(/<script\b[^>]*\bsrc=["']([^"']+)["'][^>]*>/gi);
  return [...matches].map((match) => {
    const raw = match[1].trim();
    try {
      const src = new URL(raw, baseUrl);
      return {
        url: src.toString(),
        origin: src.origin,
        external: src.origin !== baseUrl.origin
      };
    } catch {
      return {
        url: raw,
        origin: "invalid",
        external: false
      };
    }
  });
}

function calculateScore(checks) {
  const points = checks.reduce((total, check) => {
    if (check.status === "pass") return total + 12.5;
    if (check.status === "warn") return total + 6.25;
    return total;
  }, 0);
  return Math.max(0, Math.min(100, Math.round(points)));
}

function result(name, status, detail) {
  return { name, status, detail };
}

function assertKv(env) {
  if (!env.TINYAUDIT_SCANS) throw httpError("TINYAUDIT_SCANS KV binding is not configured", 500);
}

function httpError(message, status) {
  const error = new Error(message);
  error.status = status;
  return error;
}

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      ...corsHeaders(),
      "content-type": "application/json; charset=utf-8"
    }
  });
}

function corsHeaders() {
  return {
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-allow-headers": "content-type"
  };
}
