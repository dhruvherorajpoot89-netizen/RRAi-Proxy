require("dotenv").config();
const fs = require("fs");
const path = require("path");
const express = require("express");
const admin = require("firebase-admin");
const jwt = require("jsonwebtoken");

const app = express();
app.use(express.json({ limit: "2mb" }));

const PORT = process.env.PORT || 8080;
const TOKEN_SECRET = process.env.LICENSE_TOKEN_SECRET;
const SA_PATH = process.env.FIREBASE_SERVICE_ACCOUNT_PATH || "./secrets/rrai-licens-admin.json";

if (!TOKEN_SECRET) {
  console.error("[FATAL] LICENSE_TOKEN_SECRET missing in .env");
  process.exit(1);
}

let serviceAccount;
if (process.env.FIREBASE_SERVICE_ACCOUNT_JSON) {
  serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT_JSON);
} else {
  const resolvedSaPath = path.resolve(__dirname, SA_PATH);
  if (!fs.existsSync(resolvedSaPath)) {
    console.error(`[FATAL] Service account JSON not found at: ${resolvedSaPath}`);
    process.exit(1);
  }
  serviceAccount = JSON.parse(fs.readFileSync(resolvedSaPath, "utf8"));
}
admin.initializeApp({
  credential: admin.credential.cert(serviceAccount),
});
const db = admin.firestore();

const PLAN_MS = {
  "1-day": 1 * 24 * 60 * 60 * 1000,
  "7-day": 7 * 24 * 60 * 60 * 1000,
  "30-day": 30 * 24 * 60 * 60 * 1000,
  "lifetime": null,
};

function toMillis(val) {
  if (!val) return null;
  if (typeof val === "number") return val;
  if (typeof val.toMillis === "function") return val.toMillis();
  return null;
}

function requireLicenseToken(req, res, next) {
  const auth = req.headers.authorization || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : null;
  if (!token) return res.status(401).json({ ok: false, error: "missing_token" });
  try {
    const payload = jwt.verify(token, TOKEN_SECRET);
    if (payload.expiresAt && Date.now() > payload.expiresAt) {
      return res.status(403).json({ ok: false, error: "license_expired" });
    }
    req.license = payload;
    next();
  } catch {
    return res.status(401).json({ ok: false, error: "invalid_token" });
  }
}

app.get("/health", (req, res) => {
  res.json({
    ok: true,
    service: "RRAi-Proxy",
    groqReady: Boolean(process.env.GROQ_API_KEY),
    geminiReady: Boolean(process.env.GEMINI_API_KEY),
    ttsReady: Boolean(process.env.GOOGLE_CLOUD_TTS_API_KEY),
  });
});

app.post("/license/activate", async (req, res) => {
  try {
    const rawKey = String(req.body.licenseKey || "").trim().toUpperCase();
    const deviceIdHash = String(req.body.deviceIdHash || "").trim();
    if (!rawKey || !deviceIdHash) {
      return res.status(400).json({ ok: false, error: "licenseKey_and_deviceIdHash_required" });
    }

    const docRef = db.collection("licenses").doc(rawKey);
    const result = await db.runTransaction(async (tx) => {
      const snap = await tx.get(docRef);
      if (!snap.exists) return { status: 404, body: { ok: false, error: "invalid_key" } };

      const data = snap.data();
      if (data.status !== "active") return { status: 403, body: { ok: false, error: "license_revoked" } };

      const now = Date.now();
      let boundDevice = data.deviceIdHash || null;
      let activatedAt = toMillis(data.activatedAt);
      let expiresAt = toMillis(data.expiresAt);

      if (boundDevice && boundDevice !== deviceIdHash) {
        return { status: 403, body: { ok: false, error: "already_used_on_another_device" } };
      }

      if (!boundDevice) {
        const duration = PLAN_MS[data.plan];
        if (duration === undefined) return { status: 400, body: { ok: false, error: "unknown_plan" } };
        boundDevice = deviceIdHash;
        activatedAt = now;
        expiresAt = duration === null ? null : now + duration;
        tx.update(docRef, { deviceIdHash: boundDevice, activatedAt, expiresAt });
      }

      if (expiresAt && now > expiresAt) {
        return { status: 403, body: { ok: false, error: "license_expired" } };
      }

      const token = jwt.sign(
        { key: rawKey, plan: data.plan, deviceIdHash: boundDevice, expiresAt },
        TOKEN_SECRET,
        { expiresIn: "30d" }
      );
      return { status: 200, body: { ok: true, token, plan: data.plan, activatedAt, expiresAt } };
    });

    return res.status(result.status).json(result.body);
  } catch (err) {
    console.error("[/license/activate]", err.message);
    return res.status(500).json({ ok: false, error: "server_error" });
  }
});

app.post("/license/verify", requireLicenseToken, async (req, res) => {
  try {
    const { key, deviceIdHash } = req.license;
    const snap = await db.collection("licenses").doc(key).get();
    if (!snap.exists) return res.status(404).json({ ok: false, error: "invalid_key" });

    const data = snap.data();
    const expiresAt = toMillis(data.expiresAt);
    if (data.status !== "active") return res.status(403).json({ ok: false, error: "license_revoked" });
    if (data.deviceIdHash !== deviceIdHash) return res.status(403).json({ ok: false, error: "device_mismatch" });
    if (expiresAt && Date.now() > expiresAt) return res.status(403).json({ ok: false, error: "license_expired" });

    return res.json({ ok: true, plan: data.plan, expiresAt });
  } catch (err) {
    console.error("[/license/verify]", err.message);
    return res.status(500).json({ ok: false, error: "server_error" });
  }
});

app.post("/brain", requireLicenseToken, async (req, res) => {
  const { messages, systemPrompt = "You are RRAi, a sharp Hinglish AI assistant." } = req.body;
  if (!Array.isArray(messages) || messages.length === 0) {
    return res.status(400).json({ ok: false, error: "messages_array_required" });
  }

  if (process.env.GROQ_API_KEY) {
    try {
      const groqRes = await fetch("https://api.groq.com/openai/v1/chat/completions", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${process.env.GROQ_API_KEY}`,
        },
        body: JSON.stringify({
          model: "llama-3.3-70b-versatile",
          messages: [{ role: "system", content: systemPrompt }, ...messages],
          temperature: 0.7,
        }),
      });
      if (groqRes.ok) {
        const data = await groqRes.json();
        return res.json({ ok: true, provider: "groq", reply: data.choices?.[0]?.message?.content || "" });
      }
    } catch (err) {
      console.warn("[/brain] Groq failed:", err.message);
    }
  }

  if (process.env.GEMINI_API_KEY) {
    try {
      const contents = messages.map((m) => ({
        role: m.role === "assistant" ? "model" : "user",
        parts: [{ text: String(m.content || "") }],
      }));
      const gemRes = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${process.env.GEMINI_API_KEY}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            systemInstruction: { parts: [{ text: systemPrompt }] },
            contents,
          }),
        }
      );
      if (gemRes.ok) {
        const data = await gemRes.json();
        return res.json({ ok: true, provider: "gemini", reply: data.candidates?.[0]?.content?.parts?.[0]?.text || "" });
      }
    } catch (err) {
      console.error("[/brain] Gemini failed:", err.message);
    }
  }

  return res.status(502).json({ ok: false, error: "all_ai_providers_failed" });
});

app.post("/tts", requireLicenseToken, async (req, res) => {
  const apiKey = process.env.GOOGLE_CLOUD_TTS_API_KEY;
  if (!apiKey) return res.status(503).json({ ok: false, error: "tts_key_not_configured" });

  const text = String(req.body.text || "").trim();
  const voiceName = req.body.voiceName || "hi-IN-Neural2-B";
  if (!text) return res.status(400).json({ ok: false, error: "text_required" });

  try {
    const ttsRes = await fetch(
      `https://texttospeech.googleapis.com/v1/text:synthesize?key=${apiKey}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          input: { text },
          voice: { languageCode: "hi-IN", name: voiceName },
          audioConfig: { audioEncoding: "MP3" },
        }),
      }
    );
    const data = await ttsRes.json();
    if (!ttsRes.ok) return res.status(ttsRes.status).json({ ok: false, error: data.error?.message || "tts_error" });
    return res.json({ ok: true, audioContent: data.audioContent });
  } catch (err) {
    console.error("[/tts]", err.message);
    return res.status(500).json({ ok: false, error: "tts_server_error" });
  }
});


app.get("/app-update", async (req, res) => {
  try {
    const snap = await db.collection("app_config").doc("latest").get();
    if (!snap.exists) return res.json({ ok: true, latestVersionCode: 1 });
    return res.json({ ok: true, ...snap.data() });
  } catch (e) {
    return res.status(500).json({ ok: false, error: "update_check_failed" });
  }
});
app.listen(PORT, () => {
  console.log(`RRAi-Proxy running on http://localhost:${PORT}`);
});


