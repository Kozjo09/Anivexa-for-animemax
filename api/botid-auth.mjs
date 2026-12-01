import "dotenv/config";
import { createHash, createHmac } from "node:crypto";
import { checkBotId } from "botid/server";

export const config = {
  api: { bodyParser: false },
};

async function readBody(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 2 * 1024 * 1024) {
      const error = new Error("Request body too large");
      error.statusCode = 413;
      throw error;
    }
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }

  const target = Array.isArray(req.query?.target)
    ? req.query.target[0]
    : req.query?.target;
  if (target !== "login" && target !== "register") {
    return res.status(404).json({ error: "Not found" });
  }

  try {
    const { isBot } = await checkBotId();
    if (isBot) {
      return res.status(403).json({ error: "Automated traffic was blocked. Please try again in a normal browser." });
    }

    // Reuse the existing JWT signing secret; no additional Vercel variable is needed.
    const secret = process.env.JWT_SECRET;
    if (!secret || secret === "YOUR_JWT_SECRET") {
      console.error("[BotID gateway] JWT_SECRET is not available to the Node function.");
      return res.status(503).json({ error: "Authentication is temporarily unavailable." });
    }

    const body = await readBody(req);
    const internalPath = `/_internal/auth/${target}`;
    const timestamp = String(Math.floor(Date.now() / 1000));
    const bodyHash = createHash("sha256").update(body).digest("hex");
    const message = `${timestamp}\nPOST\n${internalPath}\n${bodyHash}`;
    const signature = createHmac("sha256", secret).update(message).digest("hex");

    const host = req.headers.host;
    if (!host) return res.status(400).json({ error: "Invalid request host." });

    const upstream = await fetch(`https://${host}${internalPath}`, {
      method: "POST",
      headers: {
        "Content-Type": req.headers["content-type"] || "application/json",
        "X-KV-Gateway-Timestamp": timestamp,
        "X-KV-Gateway-Signature": signature,
        "X-KV-Client-IP": req.headers["x-real-ip"] || (req.headers["x-forwarded-for"] || "").split(",")[0].trim() || "unknown",
      },
      body,
      redirect: "manual",
    });

    const responseText = await upstream.text();
    res.status(upstream.status);
    res.setHeader("Content-Type", upstream.headers.get("content-type") || "application/json");
    res.setHeader("Cache-Control", "no-store");
    return res.send(responseText);
  } catch (error) {
    console.error("[BotID gateway] Authentication request failed:", error);
    return res.status(error.statusCode || 503).json({
      error: error.statusCode === 413
        ? "Request body too large."
        : "Authentication is temporarily unavailable. Please try again.",
    });
  }
}
