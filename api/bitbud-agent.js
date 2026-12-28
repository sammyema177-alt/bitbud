import crypto from "crypto";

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
    const timestamp = Date.now().toString();
    const payload = JSON.stringify(body);

    // HMAC-SHA256 signature generated safely on the server
    const signature = crypto
      .createHmac("sha256", hmacSecret)
      .update(`${timestamp}.${payload}`)
      .digest("hex");

    return res.status(200).json({
      ok: true,
      message: "api/bitbud-agent.js is live and reading Vercel credentials",
      timestamp,
      accessIdConfigured: Boolean(accessId),
      signaturePreview: signature.slice(0, 12) + "..."
    });
  } catch (err) {
    return res.status(400).json({ error: err.message || "Invalid request" });
  }
}
