import crypto from "node:crypto";
import { DEFAULT_SERVICE_CATALOG } from "../config.js";

export function normalizeClassList(classes) {
  if (!Array.isArray(classes)) return [];
  const seen = new Set();
  const out = [];
  for (const raw of classes) {
    const cls = String(raw || "").trim().toLowerCase();
    if (!cls || seen.has(cls)) continue;
    seen.add(cls);
    out.push(cls);
  }
  return out;
}

export function calculatePlanPricing(
  selectedClasses,
  cameraCount = 1,
  serviceCatalog = DEFAULT_SERVICE_CATALOG
) {
  const normalized = normalizeClassList(selectedClasses);
  const cams = Number(cameraCount);
  if (!Number.isInteger(cams) || cams < 1 || cams > 60) {
    throw new TypeError("camera_count must be an integer between 1 and 60");
  }
  const services = Array.isArray(serviceCatalog)
    ? serviceCatalog
    : Object.entries(serviceCatalog || {}).map(([serviceId, monthlyInr]) => ({
        service_id: serviceId,
        display_name: serviceId,
        inference_class: serviceId,
        monthly_price_paise: Math.round(Number(monthlyInr) * 100),
        currency: "INR",
        catalog_version: 1,
      }));
  const servicesById = new Map(services.map((service) => [service.service_id, service]));
  const unknownClass = normalized.find((cls) => !servicesById.has(cls));
  if (unknownClass) {
    throw new TypeError(`Unsupported detection class: ${unknownClass}`);
  }
  const items = normalized.map((cls) => {
    const service = servicesById.get(cls);
    if (!Number.isSafeInteger(service.monthly_price_paise) || service.monthly_price_paise < 0) {
      throw new TypeError(`Invalid monthly price for detection class: ${cls}`);
    }
    return {
      class_name: cls,
      display_name: service.display_name || cls,
      inference_class: service.inference_class || cls,
      monthly_price_paise: service.monthly_price_paise,
      monthly_inr: service.monthly_price_paise / 100,
      catalog_version: service.catalog_version || 1,
    };
  });
  const perCameraPaise = items.reduce((acc, item) => acc + item.monthly_price_paise, 0);
  const totalPaise = perCameraPaise * cams;
  if (!Number.isSafeInteger(totalPaise)) {
    throw new TypeError("Calculated subscription amount exceeds the supported range");
  }
  return {
    selected_classes: normalized,
    camera_count: cams,
    items,
    per_camera_inr: perCameraPaise / 100,
    amount_inr: totalPaise / 100,
    amount_paise: totalPaise,
    currency: "INR",
  };
}

export function verifyCheckoutSignature({
  orderId,
  paymentId,
  signature,
  keySecret,
}) {
  if (!orderId || !paymentId || !signature || !keySecret) return false;
  const expected = crypto
    .createHmac("sha256", keySecret)
    .update(`${orderId}|${paymentId}`)
    .digest("hex");

  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(String(signature), "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function verifySubscriptionSignature({
  paymentId,
  subscriptionId,
  signature,
  keySecret,
}) {
  if (!paymentId || !subscriptionId || !signature || !keySecret) return false;
  const expected = crypto
    .createHmac("sha256", keySecret)
    .update(`${paymentId}|${subscriptionId}`)
    .digest("hex");

  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(String(signature), "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function verifyWebhookSignature({ rawBody, signature, webhookSecret }) {
  if (!rawBody || !signature || !webhookSecret) return false;
  const bodyBuf = Buffer.isBuffer(rawBody) ? rawBody : Buffer.from(String(rawBody), "utf8");
  const expected = crypto
    .createHmac("sha256", webhookSecret)
    .update(bodyBuf)
    .digest("hex");

  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(String(signature), "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export class RazorpayClient {
  constructor(razorpayConfig) {
    this.keyId = razorpayConfig.keyId;
    this.keySecret = razorpayConfig.keySecret;
    this.webhookSecret = razorpayConfig.webhookSecret;
    this.currency = razorpayConfig.currency || "INR";
  }

  isConfigured() {
    return Boolean(this.keyId && this.keySecret);
  }

  async createOrder({ amountPaise, currency = "INR", receipt, notes = {} }) {
    if (!this.isConfigured()) {
      throw new Error(
        "Razorpay credentials (RAZORPAY_KEY_ID / RAZORPAY_KEY_SECRET) are not configured on backend"
      );
    }
    if (!Number.isInteger(amountPaise) || amountPaise < 100) {
      throw new TypeError("amountPaise must be an integer of at least 100 paise");
    }

    const auth = Buffer.from(`${this.keyId}:${this.keySecret}`).toString("base64");
    const resp = await fetch("https://api.razorpay.com/v1/orders", {
      method: "POST",
      headers: {
        Authorization: `Basic ${auth}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        amount: amountPaise,
        currency,
        receipt,
        notes,
      }),
    });

    if (!resp.ok) {
      const errText = await resp.text();
      throw new Error(`Razorpay createOrder failed (${resp.status}): ${errText}`);
    }
    return resp.json();
  }

  async createPlan({ amountPaise, currency = "INR", name, description, notes = {} }) {
    if (!this.isConfigured()) {
      throw new Error(
        "Razorpay credentials (RAZORPAY_KEY_ID / RAZORPAY_KEY_SECRET) are not configured on backend"
      );
    }
    if (!Number.isInteger(amountPaise) || amountPaise < 100) {
      throw new TypeError("amountPaise must be an integer of at least 100 paise");
    }

    return this.request("/v1/plans", {
      method: "POST",
      body: {
        period: "monthly",
        interval: 1,
        item: { name, amount: amountPaise, currency, description },
        notes,
      },
    });
  }

  async createSubscription({ planId, totalCount = 1200, startAt, notes = {} }) {
    if (!this.isConfigured()) {
      throw new Error(
        "Razorpay credentials (RAZORPAY_KEY_ID / RAZORPAY_KEY_SECRET) are not configured on backend"
      );
    }
    if (!planId || !Number.isInteger(totalCount) || totalCount < 1) {
      throw new TypeError("planId and a positive integer totalCount are required");
    }
    const body = {
      plan_id: planId,
      total_count: totalCount,
      quantity: 1,
      customer_notify: true,
      notes,
    };
    if (startAt) body.start_at = Math.floor(new Date(startAt).getTime() / 1000);
    return this.request("/v1/subscriptions", { method: "POST", body });
  }

  async cancelSubscription(subscriptionId, cancelAtCycleEnd = true) {
    if (!subscriptionId) throw new TypeError("subscriptionId is required");
    return this.request(
      `/v1/subscriptions/${encodeURIComponent(subscriptionId)}/cancel`,
      { method: "POST", body: { cancel_at_cycle_end: cancelAtCycleEnd } }
    );
  }

  async createRefund({ paymentId, amountPaise, notes = {} }) {
    if (!paymentId || !Number.isInteger(amountPaise) || amountPaise < 100) {
      throw new TypeError("A payment ID and positive integer refund amount are required");
    }
    return this.request(`/v1/payments/${encodeURIComponent(paymentId)}/refund`, {
      method: "POST",
      body: { amount: amountPaise, notes },
    });
  }

  async fetchPaymentRefunds(paymentId) {
    if (!this.isConfigured()) return null;
    const auth = Buffer.from(`${this.keyId}:${this.keySecret}`).toString("base64");
    const resp = await fetch(
      `https://api.razorpay.com/v1/payments/${encodeURIComponent(paymentId)}/refunds`,
      { headers: { Authorization: `Basic ${auth}` } }
    );
    if (!resp.ok) return null;
    return resp.json();
  }

  async request(endpoint, { method, body }) {
    const auth = Buffer.from(`${this.keyId}:${this.keySecret}`).toString("base64");
    const resp = await fetch(`https://api.razorpay.com${endpoint}`, {
      method,
      headers: {
        Authorization: `Basic ${auth}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(body),
    });

    if (!resp.ok) {
      const errText = await resp.text();
      throw new Error(`Razorpay request failed (${resp.status}): ${errText}`);
    }
    return resp.json();
  }

  async fetchOrderPayments(orderId) {
    if (!this.isConfigured()) return null;
    const auth = Buffer.from(`${this.keyId}:${this.keySecret}`).toString("base64");
    const resp = await fetch(`https://api.razorpay.com/v1/orders/${encodeURIComponent(orderId)}/payments`, {
      headers: { Authorization: `Basic ${auth}` },
    });
    if (!resp.ok) return null;
    return resp.json();
  }
}
