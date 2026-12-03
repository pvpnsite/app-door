"use strict";

// P VPN app API door: a narrow, allowlisted reverse proxy in front of
// https://api.pvpnsite.store. Installed apps fall back to this door when the
// main API address is unreachable. It only forwards the exact calls the app
// makes (see polpo-vpn ApiClient/VpnApi); everything else — the website,
// payments webhooks, admin — is refused here and never reaches the backend.

const http = require("http");
const https = require("https");
const net = require("net");

const upstream = new URL(process.env.UPSTREAM || "https://api.pvpnsite.store");
const port = Number(process.env.PORT || 10000);

// Shared secret with the backend (its DOOR_PROXY_SECRET, 32+ characters).
// With it set, the door tells the backend each caller's own address, so the
// backend's per-IP limits stay per person. Without it every caller behind
// this door shares the door's address and one set of limits.
const doorKey = (process.env.DOOR_KEY || "").trim();

// Header the hosting platform fills with the caller's address and that the
// caller cannot set themselves. On Render use "cf-connecting-ip". Do not use
// "x-forwarded-for": Render appends to whatever the caller sent, so its first
// entry can be made up. Empty means "use the socket address".
const clientIpHeader = (process.env.CLIENT_IP_HEADER || "").trim().toLowerCase();

/** The caller's address as this door can prove it, or "" when it cannot. */
function clientIpOf(req) {
  if (clientIpHeader) {
    const value = req.headers[clientIpHeader];
    const ip = typeof value === "string" ? value.trim() : "";
    if (net.isIP(ip)) return ip;
  }
  const peer = String((req.socket && req.socket.remoteAddress) || "").replace(/^::ffff:/i, "");
  return net.isIP(peer) ? peer : "";
}

/** Exact "METHOD path" calls the app makes. */
const allowed = new Set([
  "POST /v1/auth/login",
  "POST /v1/auth/register",
  "POST /v1/auth/refresh",
  "POST /v1/auth/logout",
  "POST /v1/auth/forgot-password",
  "POST /v1/auth/resend-verification",
  "POST /v1/auth/web-handoff",
  "GET /v1/plans",
  "GET /v1/me",
  "DELETE /v1/me",
  "GET /v1/subscription",
  "POST /v1/devices",
  "GET /v1/devices",
  "GET /v1/servers",
  "GET /v1/time",
  "POST /v1/connect",
  "POST /v1/connect/outcome",
  "GET /v1/app/update",
  "POST /v1/feedback",
  "POST /v1/orders",
  "GET /v1/telegram/link",
  "POST /v1/telegram/link",
  "DELETE /v1/telegram/link",
  "POST /v1/gift-codes/redeem",
  "POST /v1/billing/huawei/verify",
  "POST /v1/billing/huawei/restore",
]);

/** Parameterised calls: DELETE /v1/devices/{deviceId} (remove a device). */
const allowedPatterns = [/^DELETE \/v1\/devices\/[^/]+$/];

function isAllowed(method, pathname) {
  const key = `${method} ${pathname}`;
  return allowed.has(key) || allowedPatterns.some((re) => re.test(key));
}

// Request headers the app sends and the backend relies on. Idempotency-Key
// matters: without it a retried POST /v1/orders is no longer deduplicated.
const forwardRequest = [
  "accept",
  "authorization",
  "content-type",
  "x-encrypted",
  "x-device-token",
  "idempotency-key",
  "user-agent",
];

// Response headers the app relies on. X-Request-Id is load-bearing: an empty
// 2xx reply only counts as "our API" for the app when it carries one, so
// dropping it makes the app forget this door mid-flow.
const forwardResponse = ["content-type", "x-request-id", "retry-after"];

function send(res, status, body) {
  const payload = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json; charset=utf-8" });
  res.end(payload);
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, "http://localhost");
  if ((req.method === "GET" || req.method === "HEAD") && url.pathname === "/health") {
    res.writeHead(200, {
      "content-type": "text/plain; charset=utf-8",
      "content-length": Buffer.byteLength("ok"),
    });
    res.end(req.method === "HEAD" ? undefined : "ok");
    return;
  }

  if (!isAllowed(req.method, url.pathname)) {
    send(res, 404, { error: { code: "NOT_FOUND", message: "Not found." } });
    return;
  }

  const headers = { host: upstream.host, "accept-encoding": "identity" };
  for (const name of forwardRequest) {
    const value = req.headers[name];
    if (value) headers[name] = value;
  }
  // Informational only (upstream logs): the backend does not trust this chain.
  const peerIp = req.socket.remoteAddress;
  if (peerIp) {
    headers["x-forwarded-for"] = req.headers["x-forwarded-for"]
      ? `${req.headers["x-forwarded-for"]}, ${peerIp}`
      : peerIp;
  }
  // What the backend does trust: the caller's address, proven with the shared
  // secret. Callers cannot send these two themselves: only the headers listed
  // in forwardRequest are copied from the incoming request.
  const clientIp = clientIpOf(req);
  if (doorKey.length >= 32 && clientIp) {
    headers["x-door-key"] = doorKey;
    headers["x-door-client-ip"] = clientIp;
  }

  const outgoing = https.request(
    {
      protocol: upstream.protocol,
      hostname: upstream.hostname,
      port: upstream.port || 443,
      method: req.method,
      path: url.pathname + url.search,
      headers,
      timeout: 25000,
    },
    (incoming) => {
      const responseHeaders = {};
      for (const name of forwardResponse) {
        if (incoming.headers[name]) responseHeaders[name] = incoming.headers[name];
      }
      res.writeHead(incoming.statusCode || 502, responseHeaders);
      incoming.pipe(res);
    }
  );

  outgoing.on("timeout", () => outgoing.destroy(new Error("upstream timeout")));
  outgoing.on("error", () => {
    if (!res.headersSent) {
      send(res, 502, { error: { code: "UPSTREAM", message: "The service is unavailable." } });
    } else {
      res.destroy();
    }
  });
  req.on("aborted", () => outgoing.destroy());
  req.pipe(outgoing);
});

if (require.main === module) {
  server.listen(port);
}

module.exports = { server, clientIpOf, isAllowed };
