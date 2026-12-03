const express = require("express");
const crypto = require("node:crypto");
const admin = require("firebase-admin");

const app = express();
app.disable("x-powered-by");
app.use(express.json({ limit: "1mb" }));

function requiredEnv(name) {
  const value = process.env[name];
  if (!value) throw new Error("Missing environment variable: " + name);
  return value;
}

let firebaseReady = false;
try {
  const serviceAccount = JSON.parse(requiredEnv("FIREBASE_SERVICE_ACCOUNT_JSON"));
  admin.initializeApp({ credential: admin.credential.cert(serviceAccount) });
  firebaseReady = true;
} catch (error) {
  console.error("Firebase Admin configuration is missing or invalid:", error.message);
}
const db = firebaseReady ? admin.firestore() : null;
const SITE_URL = process.env.SITE_URL || "https://meu-treino-do6i.onrender.com";
app.use((req, res, next) => {
  const origin = req.get("origin");
  if (origin === SITE_URL) {
    res.set("Access-Control-Allow-Origin", SITE_URL);
    res.set("Vary", "Origin");
    res.set("Access-Control-Allow-Headers", "Authorization, Content-Type");
    res.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  }
  if (req.method === "OPTIONS") return origin === SITE_URL ? res.sendStatus(204) : res.sendStatus(403);
  return next();
});

async function requireUser(req, res, next) {
  try {
    if (!firebaseReady) return res.status(503).json({ message: "Servidor ainda não configurado." });
    const header = req.get("authorization") || "";
    const match = header.match(/^Bearer\s+(.+)$/i);
    if (!match) return res.status(401).json({ message: "Entre novamente na sua conta." });
    req.user = await admin.auth().verifyIdToken(match[1]);
    return next();
  } catch (_) {
    return res.status(401).json({ message: "Sua sessão expirou. Entre novamente." });
  }
}

app.get("/api/health", (_req, res) => res.json({ ok: true }));

app.post("/api/vip/checkout", requireUser, async (req, res) => {
  try {
    const accessToken = requiredEnv("MP_ACCESS_TOKEN");
    const uid = req.user.uid;
    const accountEmail = req.user.email;
    const email = process.env.MP_TEST_PAYER_EMAIL || accountEmail;
    if (!email) return res.status(400).json({ message: "A conta precisa ter um e-mail válido." });

    const ref = db.doc("usuarios/" + uid + "/privado/assinatura");
    const snap = await ref.get();
    const previous = snap.exists ? snap.data() : {};
    if (previous.status === "authorized" && previous.active === true) {
      return res.status(409).json({ message: "Sua assinatura VIP já está ativa." });
    }
    if (previous.status === "pending" && previous.checkoutUrl) {
      return res.json({ checkoutUrl: previous.checkoutUrl });
    }

    const response = await fetch("https://api.mercadopago.com/preapproval", {
      method: "POST",
      headers: { Authorization: "Bearer " + accessToken, "Content-Type": "application/json" },
      body: JSON.stringify({
        reason: "Meu Treino VIP",
        external_reference: uid,
        payer_email: email,
        auto_recurring: { frequency: 1, frequency_type: "months", transaction_amount: 9.90, currency_id: "BRL" },
        back_url: SITE_URL,
        notification_url: "https://meu-treino-api-2e1k.onrender.com/api/mercadopago/webhook",
        status: "pending"
      })
    });
    const subscription = await response.json();
    if (!response.ok || !subscription.init_point || !subscription.id) {
      const mpErrorDetails = {
        error: subscription.error,
        message: subscription.message,
        cause: Array.isArray(subscription.cause)
          ? subscription.cause.map((item) => ({ code: item.code, description: item.description }))
          : undefined
      };
      console.error("Mercado Pago subscription creation failed:", response.status, JSON.stringify(mpErrorDetails));
      return res.status(502).json({ message: "Não foi possível iniciar o checkout." });
    }

    await ref.set({
      provider: "mercado_pago",
      providerSubscriptionId: String(subscription.id),
      status: "pending",
      active: false,
      checkoutUrl: subscription.init_point,
      amount: 9.90,
      currency: "BRL",
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    }, { merge: true });
    return res.json({ checkoutUrl: subscription.init_point });
  } catch (error) {
    console.error("VIP checkout error:", error.message);
    return res.status(503).json({ message: "Checkout indisponível no momento." });
  }
});

function validWebhookSignature(req, dataId, secret) {
  const signature = req.get("x-signature") || "";
  const requestId = req.get("x-request-id") || "";
  const parts = Object.fromEntries(signature.split(",").map((part) => {
    const index = part.indexOf("=");
    return index < 0 ? ["", ""] : [part.slice(0, index).trim(), part.slice(index + 1).trim()];
  }));
  if (!parts.ts || !parts.v1 || !requestId || !dataId) return false;
  const manifest = "id:" + String(dataId).toLowerCase() + ";request-id:" + requestId + ";ts:" + parts.ts + ";";
  const expected = crypto.createHmac("sha256", secret).update(manifest).digest("hex");
  const received = Buffer.from(parts.v1, "hex");
  const calculated = Buffer.from(expected, "hex");
  return received.length === calculated.length && crypto.timingSafeEqual(received, calculated);
}

app.post("/api/mercadopago/webhook", async (req, res) => {
  try {
    if (!firebaseReady) return res.sendStatus(503);
    const accessToken = requiredEnv("MP_ACCESS_TOKEN");
    const webhookSecret = requiredEnv("MP_WEBHOOK_SECRET");
    const dataId = req.query["data.id"] || (req.body && req.body.data && req.body.data.id);
    const eventType = String(req.query.type || (req.body && req.body.type) || "");

    if (!validWebhookSignature(req, dataId, webhookSecret)) {
      return res.status(401).send("Invalid signature");
    }

    let subscriptionId = null;
    let invoice = null;

    if (eventType === "subscription_preapproval") {
      subscriptionId = String(dataId);
    } else if (eventType === "subscription_authorized_payment") {
      const invoiceResponse = await fetch(
        "https://api.mercadopago.com/authorized_payments/" + encodeURIComponent(String(dataId)),
        { headers: { Authorization: "Bearer " + accessToken } }
      );
      invoice = await invoiceResponse.json();
      if (!invoiceResponse.ok) return res.sendStatus(502);
      subscriptionId = String(invoice.preapproval_id || "");
      if (!subscriptionId) return res.sendStatus(200);
    } else {
      // Outros tópicos não fazem parte do fluxo de assinatura deste aplicativo.
      return res.sendStatus(200);
    }

    const lookup = await fetch(
      "https://api.mercadopago.com/preapproval/" + encodeURIComponent(subscriptionId),
      { headers: { Authorization: "Bearer " + accessToken } }
    );
    const subscription = await lookup.json();
    if (!lookup.ok) return res.sendStatus(502);

    const uid = String(subscription.external_reference || "");
    if (!uid || !/^[A-Za-z0-9_-]{10,128}$/.test(uid)) return res.sendStatus(200);

    const ref = db.doc("usuarios/" + uid + "/privado/assinatura");
    const current = await ref.get();
    if (!current.exists || current.data().providerSubscriptionId !== String(subscription.id)) {
      return res.sendStatus(200);
    }

    const status = String(subscription.status || "unknown").toLowerCase();
    const update = {
      status,
      active: status === "authorized",
      nextPaymentDate: subscription.next_payment_date || null,
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    };

    if (invoice) {
      update.lastAuthorizedPaymentId = String(invoice.id || dataId);
      update.lastAuthorizedPaymentStatus = String(invoice.status || "unknown").toLowerCase();
    }

    await ref.set(update, { merge: true });
    return res.sendStatus(200);
  } catch (error) {
    console.error("Mercado Pago webhook error:", error.message);
    return res.sendStatus(500);
  }
});

app.use(express.static(__dirname, { index: "index.html" }));
const port = Number(process.env.PORT || 10000);
app.listen(port, "0.0.0.0", () => console.log("Meu Treino server listening on " + port));
