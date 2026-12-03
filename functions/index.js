const { onCall, onRequest, HttpsError } = require("firebase-functions/v2/https");
const { defineSecret } = require("firebase-functions/params");
const { initializeApp } = require("firebase-admin/app");
const { getFirestore, FieldValue } = require("firebase-admin/firestore");
const crypto = require("node:crypto");

initializeApp();
const db = getFirestore();
const MP_ACCESS_TOKEN = defineSecret("MP_ACCESS_TOKEN");
const MP_WEBHOOK_SECRET = defineSecret("MP_WEBHOOK_SECRET");
const REGION = "southamerica-east1";
const SITE_URL = "https://meu-treino-do6i.onrender.com";

exports.createVipSubscription = onCall(
  { region: REGION, secrets: [MP_ACCESS_TOKEN], cors: [SITE_URL] },
  async (request) => {
    if (!request.auth) throw new HttpsError("unauthenticated", "Entre na sua conta.");
    const uid = request.auth.uid;
    const email = request.auth.token.email;
    if (!email) throw new HttpsError("failed-precondition", "A conta precisa ter um e-mail válido.");

    const subscriptionRef = db.doc("usuarios/" + uid + "/privado/assinatura");
    const existing = await subscriptionRef.get();
    const previous = existing.exists ? existing.data() : {};
    if (previous.status === "authorized" && previous.active === true) {
      throw new HttpsError("already-exists", "Sua assinatura VIP já está ativa.");
    }
    if (previous.status === "pending" && previous.checkoutUrl) {
      return { checkoutUrl: previous.checkoutUrl };
    }

    const response = await fetch("https://api.mercadopago.com/preapproval", {
      method: "POST",
      headers: {
        Authorization: "Bearer " + MP_ACCESS_TOKEN.value(),
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        reason: "Meu Treino VIP",
        external_reference: uid,
        payer_email: email,
        auto_recurring: { frequency: 1, frequency_type: "months", transaction_amount: 9.90, currency_id: "BRL" },
        back_url: SITE_URL,
        status: "pending"
      })
    });

    const subscription = await response.json();
    if (!response.ok || !subscription.init_point || !subscription.id) {
      console.error("Mercado Pago subscription creation failed", response.status, subscription);
      throw new HttpsError("unavailable", "Não foi possível iniciar o checkout.");
    }

    await subscriptionRef.set({
      provider: "mercado_pago",
      providerSubscriptionId: String(subscription.id),
      status: "pending",
      active: false,
      checkoutUrl: subscription.init_point,
      amount: 9.90,
      currency: "BRL",
      updatedAt: FieldValue.serverTimestamp()
    }, { merge: true });
    return { checkoutUrl: subscription.init_point };
  }
);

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

exports.mercadoPagoWebhook = onRequest(
  { region: REGION, secrets: [MP_ACCESS_TOKEN, MP_WEBHOOK_SECRET], cors: false },
  async (req, res) => {
    if (req.method !== "POST") return res.sendStatus(405);
    const dataId = req.query["data.id"] || (req.body && req.body.data && req.body.data.id);
    if (!validWebhookSignature(req, dataId, MP_WEBHOOK_SECRET.value())) return res.status(401).send("Invalid signature");

    try {
      const lookup = await fetch("https://api.mercadopago.com/preapproval/" + encodeURIComponent(String(dataId)), {
        headers: { Authorization: "Bearer " + MP_ACCESS_TOKEN.value() }
      });
      const subscription = await lookup.json();
      if (!lookup.ok) {
        console.error("Could not verify subscription with Mercado Pago", lookup.status);
        return res.sendStatus(502);
      }
      const uid = String(subscription.external_reference || "");
      if (!uid || !/^[A-Za-z0-9_-]{10,128}$/.test(uid)) return res.sendStatus(200);
      const ref = db.doc("usuarios/" + uid + "/privado/assinatura");
      const current = await ref.get();
      if (!current.exists || current.data().providerSubscriptionId !== String(subscription.id)) return res.sendStatus(200);
      const status = String(subscription.status || "unknown").toLowerCase();
      await ref.set({
        status,
        active: status === "authorized",
        nextPaymentDate: subscription.next_payment_date || null,
        updatedAt: FieldValue.serverTimestamp()
      }, { merge: true });
      return res.sendStatus(200);
    } catch (error) {
      console.error("Webhook processing error", error);
      return res.sendStatus(500);
    }
  }
);
