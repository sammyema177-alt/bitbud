import crypto from "crypto";

const BASE_URL = "https://tws.trustwallet.com";

const ALLOWED_ROUTES = {
  "search-assets": { method: "GET", path: "/v1/search/assets" },
  "route": { method: "POST", path: "/amber-api/v1/route" },
  "route-step": { method: "POST", path: "/amber-api/v1/route/step" },
  "domains": { method: "GET", path: "/amber-api/v1/domains" }
};

function buildSortedQuery(params) {
  const entries = Object.entries(params || {})
    .filter(([, value]) => value !== undefined && value !== null && value !== "")
    .sort(([a], [b]) => a.localeCompare(b));

  const searchParams = new URLSearchParams();
  for (const [key, value] of entries) {
    searchParams.append(key, String(value));
  }
  return searchParams.toString();
}

function signRequest({ secret, method, path, query, credentialId, nonce, date }) {
  const signingString = [method, path, query, credentialId, nonce, date].join(";");
  return crypto
    .createHmac("sha256", secret)
    .update(signingString)
    .digest("base64");
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const accessId = process.env.TRUST_ACCESS_ID;
  const hmacSecret = process.env.TRUST_HMAC_SECRET;

  if (!accessId || !hmacSecret) {
    return res.status(500).json({ error: "Missing TRUST_ACCESS_ID or TRUST_HMAC_SECRET in Vercel" });
  }

  try {
    const body = typeof req.body === "string" ? JSON.parse(req.body || "{}") : (req.body || {});
    const action = body.action || "search-assets";
    const route = ALLOWED_ROUTES[action];

    if (!route) {
      return res.status(400).json({ error: "Unsupported action" });
    }

    const query = route.method === "GET" ? buildSortedQuery(body.params || {}) : "";
    const nonce = crypto.randomUUID();
    const date = new Date().toUTCString();
    const signature = signRequest({
      secret: hmacSecret,
      method: route.method,
      path: route.path,
      query,
      credentialId: accessId,
      nonce,
      date
    });

    const targetUrl = `${BASE_URL}${route.path}${query ? `?${query}` : ""}`;
    const headers = {
      "X-TW-CREDENTIAL": accessId,
      "X-TW-NONCE": nonce,
      "X-TW-DATE": date,
      "Authorization": `HMAC-SHA256 Signature=${signature}`
    };

    const fetchOptions = { method: route.method, headers };
    if (route.method === "POST") {
      headers["Content-Type"] = "application/json";
      fetchOptions.body = JSON.stringify(body.payload || {});
    }

    const upstream = await fetch(targetUrl, fetchOptions);
    const text = await upstream.text();

    if (upstream.status === 403) {
      console.error("TW_403_DEBUG", {
        action,
        method: route.method,
        path: route.path,
        query,
        credentialPrefix: `${accessId.slice(0, 6)}...`,
        nonce,
        date,
        targetUrl,
        body: text
      });
    } else if (!upstream.ok) {
      console.error("TW_UPSTREAM_ERROR", upstream.status, text);
    }

    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = { raw: text };
    }

    return res.status(upstream.status).json(parsed);
  } catch (err) {
    return res.status(500).json({ error: err.message || "Upstream request failed" });
  }
}
