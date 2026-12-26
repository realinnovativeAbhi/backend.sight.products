import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import bcrypt from "bcryptjs";
import cookieParser from "cookie-parser";
import express from "express";
import multer from "multer";

import {
  DEFAULT_SERVICE_CATALOG,
  ONE_YEAR_MS,
  THIRTY_DAYS_MS,
  USE_CASE_PRESETS,
  loadBackendConfig,
} from "./config.js";
import { normalizeMac } from "./db.js";
import {
  RazorpayClient,
  calculatePlanPricing,
  normalizeClassList,
  verifyCheckoutSignature,
  verifySubscriptionSignature,
  verifyWebhookSignature,
} from "./services/razorpay.js";
import { CloudAllocationError } from "./services/cloudAllocation.js";
import { issueCloudAccessToken } from "./services/cloudAccessToken.js";
import { isAllowedPushEndpoint, validatePushSubscription, WebPushService } from "./services/webPush.js";
import { UserWebSocketHub } from "./ws/hub.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, "..", "public");
const PUBLIC_DIST_DIR = path.join(PUBLIC_DIR, "dist");
const DEFAULT_INTRUSION_RULES = {
  default_restricted_zone: [0.05, 0.05, 0.95, 0.95],
  schedule: {
    enabled: true,
    always_active: false,
    start_time: "22:00",
    end_time: "06:00",
    days: [0, 1, 2, 3, 4, 5, 6],
    timezone: "Asia/Kolkata",
  },
  cameras: {},
};

const DEFAULT_VEHICLE_ACCESS_RULES = {
  default_gate_line: {
    x1: 0.0,
    y1: 0.60,
    x2: 1.0,
    y2: 0.60,
    entry_direction: "down",
  },
  cameras: {},
};

function hashToken(rawToken) {
  return crypto.createHash("sha256").update(String(rawToken)).digest("hex");
}

function normalizeZone(value) {
  if (
    !Array.isArray(value) ||
    value.length !== 4 ||
    value.some((part) => !Number.isFinite(Number(part)) || Number(part) < 0 || Number(part) > 1)
  ) {
    throw new Error("Restricted zone must contain four normalized coordinates between 0 and 1");
  }
  const zone = value.map(Number);
  if (zone[0] >= zone[2] || zone[1] >= zone[3]) {
    throw new Error("Restricted zone must have positive width and height");
  }
  return zone;
}

function normalizeGateLine(line) {
  if (!line || typeof line !== "object") {
    throw new Error("Vehicle gate line must be an object");
  }
  const coords = [line.x1, line.y1, line.x2, line.y2].map(Number);
  if (coords.some((part) => !Number.isFinite(part) || part < 0 || part > 1)) {
    throw new Error("Vehicle gate line coordinates must be between 0 and 1");
  }
  const direction = String(line.entry_direction || "down").toLowerCase();
  if (!["up", "down", "left", "right"].includes(direction)) {
    throw new Error("Vehicle entry direction must be up, down, left, or right");
  }
  return { x1: coords[0], y1: coords[1], x2: coords[2], y2: coords[3], entry_direction: direction };
}

function normalizeIntrusionRules(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Intrusion settings must be an object");
  }
  const schedule = value.schedule && typeof value.schedule === "object"
    ? value.schedule
    : {};
  const startTime = String(schedule.start_time || "22:00");
  const endTime = String(schedule.end_time || "06:00");
  if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(startTime) || !/^([01]\d|2[0-3]):[0-5]\d$/.test(endTime)) {
    throw new Error("Detection start and end times must use 24-hour HH:MM format");
  }
  const days = schedule.days === undefined
    ? [0, 1, 2, 3, 4, 5, 6]
    : schedule.days;
  if (!Array.isArray(days) || days.some((day) => !Number.isInteger(day) || day < 0 || day > 6)) {
    throw new Error("Detection days must be weekday numbers from 0 (Monday) through 6 (Sunday)");
  }
  const timezone = String(schedule.timezone || "Asia/Kolkata");
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: timezone });
  } catch {
    throw new Error("Detection timezone must be a valid IANA timezone");
  }
  const cameras = value.cameras && typeof value.cameras === "object" && !Array.isArray(value.cameras)
    ? value.cameras
    : {};
  const normalizedCameras = {};
  for (const [cameraId, cameraRule] of Object.entries(cameras)) {
    if (!cameraId || cameraId.length > 64 || !cameraRule || typeof cameraRule !== "object") {
      throw new Error("Camera intrusion rules contain an invalid camera entry");
    }
    normalizedCameras[cameraId] = {
      restricted_zone: normalizeZone(cameraRule.restricted_zone),
    };
  }
  return {
    default_restricted_zone: normalizeZone(value.default_restricted_zone || DEFAULT_INTRUSION_RULES.default_restricted_zone),
    schedule: {
      enabled: schedule.enabled !== false,
      always_active: schedule.always_active === true,
      start_time: startTime,
      end_time: endTime,
      days: [...new Set(days)].sort(),
      timezone,
    },
    cameras: normalizedCameras,
  };
}

function normalizeVehicleAccessRules(value) {
  const vehicleAccess = value && typeof value === "object" && !Array.isArray(value)
    ? value
    : DEFAULT_VEHICLE_ACCESS_RULES;
  const vehicleCameras = {};
  for (const [cameraId, cameraRule] of Object.entries(
    vehicleAccess.cameras && typeof vehicleAccess.cameras === "object"
      ? vehicleAccess.cameras
      : {}
  )) {
    if (!cameraId || cameraId.length > 64 || !cameraRule?.gate_line) {
      throw new Error("Camera vehicle rules contain an invalid gate line");
    }
    vehicleCameras[cameraId] = { gate_line: normalizeGateLine(cameraRule.gate_line) };
  }
  return {
    default_gate_line: normalizeGateLine(vehicleAccess.default_gate_line || DEFAULT_VEHICLE_ACCESS_RULES.default_gate_line),
    cameras: vehicleCameras,
  };
}

function parseMonthlyPricePaise(value) {
  const text = String(value ?? "").trim();
  const match = /^(\d{1,6})(?:\.(\d{1,2}))?$/.exec(text);
  if (!match) {
    throw new TypeError("Monthly price must be a positive INR amount with at most two decimal places");
  }
  const paise = Number(match[1]) * 100 + Number((match[2] || "").padEnd(2, "0") || 0);
  if (!Number.isSafeInteger(paise) || paise < 100 || paise > 100_000_000) {
    throw new TypeError("Monthly price must be between INR 1.00 and INR 1,000,000.00");
  }
  return paise;
}

export function createBackendApp({
  store,
  config = loadBackendConfig(),
  razorpayClient = null,
  webPushClient = null,
}) {
  const app = express();
  const rzp = razorpayClient || new RazorpayClient(config.razorpay);
  const wsHub = new UserWebSocketHub();
  const pushService = new WebPushService({
    store,
    config: config.webPush || {},
    ...(webPushClient ? { client: webPushClient } : {}),
  });
  pushService.start();
  async function getServiceCatalogView() {
    const [catalog, containers] = await Promise.all([
      store.listServiceCatalog(),
      store.listCloudContainers(),
    ]);
    const deployedInferenceClasses = new Set(
      containers
        .filter((container) => container.enabled && container.health_status === "healthy")
        .flatMap((container) =>
          (container.supported_classes || []).filter((inferenceClass) =>
            (container.reported_classes || []).includes(inferenceClass)
          )
        )
    );
    const services = catalog
      .filter((service) => !["truck_entry", "truck_exit"].includes(service.service_id))
      .map((service) => {
      const inferenceAvailable = deployedInferenceClasses.has(service.inference_class);
      return {
        ...service,
        display_name: service.service_id === "vehicle_access"
          ? "Truck Entry & Exit"
          : service.display_name,
        monthly_price_inr: service.monthly_price_paise / 100,
        inference_available: inferenceAvailable,
        available_for_new: Boolean(service.enabled_for_new && inferenceAvailable),
      };
    });
    return {
      services,
      classPricingInr: Object.fromEntries(
        services.map((service) => [service.service_id, service.monthly_price_inr])
      ),
    };
  }

  async function canonicalizeClasses(classes) {
    const [aliases, catalog] = await Promise.all([
      store.listClassAliases(),
      store.listServiceCatalog(),
    ]);
    const catalogIds = new Set(catalog.map((service) => service.service_id));
    const aliasMap = new Map(
      aliases.filter((item) => item.enabled !== false).map((item) =>
        [item.alias, item.canonical_class]
      )
    );
    return normalizeClassList((classes || []).map((item) => {
      const raw = String(item).trim().toLowerCase();
      return catalogIds.has(raw)
        ? raw
        : (aliasMap.get(raw) || raw);
    }));
  }

  async function refreshContainerHealth(container) {
    try {
      const response = await fetch(`${container.base_url.replace(/\/$/, "")}/health`, {
        signal: AbortSignal.timeout(4000),
      });
      const health = response.ok ? await response.json() : {};
      const reportedClasses = await canonicalizeClasses(health.inference_classes);
      const healthy =
        response.ok &&
        health.status === "ok" &&
        health.auth_enabled === true &&
        health.container_id === container.id &&
        Array.isArray(health.inference_classes);
      await store.setCloudContainerHealth(
        container.id,
        healthy ? "healthy" : "unhealthy",
        healthy ? reportedClasses : []
      );
      return healthy;
    } catch {
      await store.setCloudContainerHealth(container.id, "unhealthy", []);
      return false;
    }
  }

  function validatePlanServices(selectedClasses, currentClasses, services) {
    const serviceById = new Map(services.map((service) => [service.service_id, service]));
    for (const serviceId of selectedClasses) {
      const service = serviceById.get(serviceId);
      if (!service) {
        throw new TypeError(`Unsupported detection class: ${serviceId}`);
      }
      if (
        !currentClasses.includes(serviceId) &&
        (!service.enabled_for_new || !service.inference_available)
      ) {
        const reason = !service.enabled_for_new
          ? "is not available for new subscriptions"
          : "is not deployed on an enabled inference container";
        throw new CloudAllocationError(`Detection service '${serviceId}' ${reason}`, [serviceId]);
      }
    }
    return serviceById;
  }
  async function createAccountNotification({
    userId,
    macAddress,
    kind,
    title,
    message,
    payload,
    eventType,
    dedupeKey = null,
  }) {
    const notification = await store.addNotification({
      userId,
      macAddress,
      kind,
      title,
      message,
      payload,
      enqueuePush: pushService.enabled,
      dedupeKey,
    });
    wsHub.publishToUser(userId, eventType, notification);
    return notification;
  }
  async function expireCapacityCheckout(changeId) {
    const expired = await store.expireSubscriptionChange(changeId);
    const change = expired || await store.getSubscriptionChange(changeId);
    if (change?.new_subscription_id && ["pending", "expired"].includes(change.status)) {
      try {
        await rzp.cancelSubscription(change.new_subscription_id, false);
      } catch (error) {
        console.error("Could not cancel expired Razorpay checkout:", error);
      }
    }
    return change;
  }

  async function refundUnfulfillablePayment(payment, paymentId, reason) {
    const claim = await store.claimPaymentRefund({
      orderId: payment.razorpay_order_id,
      paymentId,
    });
    if (!claim) throw new Error("Unable to claim the captured payment for refund");
    if (claim.already_submitted || claim.in_progress) return claim;
    try {
      let refund = null;
      if (
        claim.previous_refund_status === "requested" &&
        claim.previous_refund_started_at
      ) {
        const previousAttempt = new Date(claim.previous_refund_started_at).getTime();
        if (previousAttempt <= Date.now() - 60_000) {
          const existingRefunds = await rzp.fetchPaymentRefunds(paymentId);
          if (!existingRefunds) {
            throw new Error("Could not confirm an earlier Razorpay refund attempt");
          }
          refund = existingRefunds.items?.find(
            (item) =>
              item.notes?.vigorvision_order_id === payment.razorpay_order_id &&
              Number(item.amount) === Number(payment.amount_paise)
          ) || null;
        }
      }
      if (!refund) {
        refund = await rzp.createRefund({
          paymentId,
          amountPaise: Number(payment.amount_paise),
          notes: {
            vigorvision_order_id: payment.razorpay_order_id,
            reason,
          },
        });
      }
      if (!refund?.id) throw new Error("Razorpay did not return a refund reference");
      await store.markPaymentRefundSubmitted({
        orderId: payment.razorpay_order_id,
        paymentId,
        refundId: refund.id,
      });
      await createAccountNotification({
        userId: payment.user_id,
        macAddress: payment.mac_address,
        kind: "payment_refund",
        title: "Payment refund initiated",
        message: `A captured payment could not be applied because cloud capacity was unavailable. Razorpay refund ${refund.id} was initiated.`,
        payload: {
          mac_address: payment.mac_address,
          razorpay_refund_id: refund.id,
          amount_paise: payment.amount_paise,
        },
        eventType: "payment_refund",
        dedupeKey: `payment-refund:${payment.razorpay_order_id}`,
      });
      return { refund_id: refund.id };
    } catch (error) {
      await store.markPaymentRefundFailed({
        orderId: payment.razorpay_order_id,
        error: error.message,
      });
      throw error;
    }
  }
  const allowedDashboardOrigins = new Set(
    (config.dashboardOrigins || []).map((origin) => new URL(origin).origin)
  );
  allowedDashboardOrigins.add(new URL(config.publicBaseUrl).origin);

  fs.mkdirSync(config.mediaDir, { recursive: true });
  const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: 100 * 1024 * 1024 },
  });

  app.use(cookieParser(config.cookieSecret));
  app.use((req, res, next) => {
    const origin = req.get("Origin");
    if (!origin) {
      return req.method === "OPTIONS" ? res.sendStatus(204) : next();
    }

    if (!allowedDashboardOrigins.has(origin)) {
      return res.status(403).json({ error: "Origin is not allowed" });
    }

    res.set("Access-Control-Allow-Origin", origin);
    res.set("Access-Control-Allow-Credentials", "true");
    res.set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS");
    res.set(
      "Access-Control-Allow-Headers",
      "Authorization, Content-Type, X-Cloud-Token, X-Device-Mac, X-Internal-Secret"
    );
    res.vary("Origin");

    return req.method === "OPTIONS" ? res.sendStatus(204) : next();
  });

  // IMPORTANT: Razorpay webhook MUST read exact raw JSON body for HMAC verification
  app.post(
    "/api/payments/webhook",
    express.raw({ type: "application/json" }),
    async (req, res) => {
      try {
        const signature = req.get("x-razorpay-signature");
        const valid = verifyWebhookSignature({
          rawBody: req.body,
          signature,
          webhookSecret: config.razorpay.webhookSecret,
        });
        if (!valid) {
          return res.status(401).json({ error: "Invalid Razorpay webhook signature" });
        }

        const event = JSON.parse(req.body.toString("utf8"));
        const eventType = event.event;

        if (eventType === "payment.captured" || eventType === "order.paid") {
          const paymentEntity = event.payload?.payment?.entity;
          const orderEntity = event.payload?.order?.entity;
          const orderId = paymentEntity?.order_id || orderEntity?.id;
          const paymentId = paymentEntity?.id || null;

          if (orderId) {
            const expectedPayment = await store.getPaymentByOrderId(orderId);
            const actualAmount = paymentEntity?.amount ?? orderEntity?.amount;
            const actualCurrency = paymentEntity?.currency ?? orderEntity?.currency;
            if (
              expectedPayment &&
              (Number(actualAmount) !== Number(expectedPayment.amount_paise) ||
                actualCurrency !== expectedPayment.currency)
            ) {
              return res.status(400).json({ error: "Razorpay payment amount or currency does not match the stored order" });
            }
            const activated = expectedPayment?.kind === "class_addon"
              ? await store.markClassAddonCaptured({
                  orderId,
                  paymentId,
                  rawPayload: event,
                  verifiedVia: "webhook",
                })
              : await store.markPaymentCapturedAndActivate({
                  orderId,
                  paymentId,
                  verifiedVia: "webhook",
                  rawPayload: event,
                  paidAt: new Date(),
                  expiresAt: new Date(Date.now() + THIRTY_DAYS_MS),
                });
            if (expectedPayment?.kind === "class_addon" && !activated) {
              await expireCapacityCheckout(expectedPayment.subscription_change_id);
              await refundUnfulfillablePayment(
                expectedPayment,
                paymentId,
                "capacity_reservation_expired"
              );
              return res.json({ received: true, refunded: true });
            }
            if (activated) {
              await createAccountNotification({
                userId: activated.user_id,
                macAddress: activated.mac_address,
                kind: "subscription_active",
                title: "Subscription activated",
                message: `Payment verified for device ${activated.mac_address}. Detection is active.`,
                payload: {
                  mac_address: activated.mac_address,
                  selected_classes: activated.selected_classes,
                  expires_at: activated.expires_at,
                  verified_via: "webhook",
                },
                eventType: "subscription_active",
                dedupeKey: `subscription-active:${paymentId || orderId}`,
              });
            }
          }
        } else if (eventType === "payment.failed") {
          const paymentEntity = event.payload?.payment?.entity;
          if (paymentEntity?.order_id) {
            const failed = await store.markClassAddonFailed({
              orderId: paymentEntity.order_id,
              paymentId: paymentEntity.id,
              rawPayload: event,
            }) || await store.markPaymentFailed({
              orderId: paymentEntity.order_id,
              paymentId: paymentEntity.id,
              status: "failed",
              rawPayload: event,
            });
            if (failed) {
              await createAccountNotification({
                userId: failed.user_id,
                macAddress: failed.mac_address,
                kind: "subscription_unpaid",
                title: "Subscription payment failed",
                message: `Payment failed for device ${failed.mac_address}. Update payment to resume detection.`,
                payload: {
                  mac_address: failed.mac_address,
                  reason: "Payment failed",
                },
                eventType: "subscription_unpaid",
                dedupeKey: `subscription-unpaid:${paymentEntity.id || paymentEntity.order_id}`,
              });
            }
          }
        } else if (eventType === "subscription.authenticated") {
          const subscription = event.payload?.subscription?.entity;
          const payment = event.payload?.payment?.entity;
          if (subscription?.id) {
            const change = await store.getSubscriptionChangeBySubscriptionId(subscription.id);
            if (change && payment?.id && change.status === "pending") {
              if (change.proration_status === "created") {
                return res.status(409).json({ error: "Prorated class payment has not been captured" });
              }
              if (
                change.proration_status !== "captured" &&
                !(await store.hasActiveCloudCapacity(change.id))
              ) {
                await store.expireSubscriptionChange(change.id);
                await rzp.cancelSubscription(change.new_subscription_id, false);
                return res.json({ received: true, checkout_expired: true });
              }
              if (change.previous_subscription_id) {
                await rzp.cancelSubscription(change.previous_subscription_id, true);
              }
              await store.authorizeSubscriptionChange({
                changeId: change.id,
                paymentId: payment.id,
                signature: null,
                rawPayload: event,
              });
            }
          }
        } else if (eventType === "subscription.charged") {
          const subscription = event.payload?.subscription?.entity;
          const payment = event.payload?.payment?.entity;
          const invoice = event.payload?.invoice?.entity;
          if (!subscription?.id || !payment?.id || !subscription.current_end) {
            throw new Error("Subscription charge webhook is missing required identifiers or billing dates");
          }
          const activated = await store.activateRecurringCycle({
            subscriptionId: subscription.id,
            paymentId: payment.id,
            invoiceId: invoice?.id || null,
            amountPaise: Number(payment.amount || 0),
            currency: payment.currency || "INR",
            currentStart: subscription.current_start
              ? new Date(Number(subscription.current_start) * 1000)
              : new Date(),
            currentEnd: new Date(Number(subscription.current_end) * 1000),
            rawPayload: event,
          });
          if (!activated) {
            throw new Error("Subscription charge did not match a known device subscription");
          }
          await createAccountNotification({
            userId: activated.user_id,
            macAddress: activated.mac_address,
            kind: "subscription_active",
            title: "Subscription renewed",
            message: `Payment verified for device ${activated.mac_address}. Detection is active.`,
            payload: {
              mac_address: activated.mac_address,
              selected_classes: activated.selected_classes,
              expires_at: activated.expires_at,
              verified_via: "subscription_webhook",
            },
            eventType: "subscription_active",
            dedupeKey: `subscription-active:${payment.id}`,
          });
        } else if ([
          "subscription.pending",
          "subscription.halted",
          "subscription.cancelled",
          "subscription.completed",
          "subscription.expired",
        ].includes(eventType)) {
          const subscription = event.payload?.subscription?.entity;
          if (subscription?.id) {
            await store.updateRecurringSubscriptionStatus(
              subscription.id,
              eventType.slice("subscription.".length)
            );
          }
        }

        return res.json({ received: true });
      } catch (err) {
        return res.status(500).json({ error: err.message });
      }
    }
  );

  app.use(express.json({ limit: "4mb" }));
  app.use(express.urlencoded({ extended: false }));

  if (fs.existsSync(PUBLIC_DIST_DIR)) {
    app.use(express.static(PUBLIC_DIST_DIR));
  }

  function extractToken(req, urlObj = null) {
    const authHeader = req.headers?.authorization || "";
    if (authHeader.startsWith("Bearer ")) {
      return authHeader.slice(7).trim();
    }
    if (req.path?.startsWith("/api/admin/")) {
      if (req.cookies?.vv_admin_session) return req.cookies.vv_admin_session;
      if (req.headers?.cookie) {
        for (const part of req.headers.cookie.split(";")) {
          const [k, ...rest] = part.trim().split("=");
          if (k === "vv_admin_session") return decodeURIComponent(rest.join("="));
        }
      }
      if (urlObj && urlObj.searchParams.get("token")) {
        return urlObj.searchParams.get("token");
      }
      return req.query?.token ? String(req.query.token) : null;
    }
    if (req.cookies?.vv_session) {
      return req.cookies.vv_session;
    }
    if (req.headers?.cookie) {
      for (const part of req.headers.cookie.split(";")) {
        const [k, ...rest] = part.trim().split("=");
        if (k === "vv_admin_session" && req.path?.startsWith("/api/admin/")) {
          return decodeURIComponent(rest.join("="));
        }
        if (k === "vv_session") return decodeURIComponent(rest.join("="));
      }
    }
    if (urlObj && urlObj.searchParams.get("token")) {
      return urlObj.searchParams.get("token");
    }
    if (req.query?.token) {
      return String(req.query.token);
    }
    return null;
  }

  async function authenticateRequest(req, urlObj = null) {
    const rawToken = extractToken(req, urlObj);
    if (!rawToken) return null;
    const found = await store.getSessionWithUser(hashToken(rawToken));
    return found ? found.user : null;
  }

  async function requireAuth(req, res, next) {
    const rawToken = extractToken(req);
    if (!rawToken) {
      return res.status(401).json({ error: "Authentication required" });
    }
    const found = await store.getSessionWithUser(hashToken(rawToken));
    if (!found) {
      return res.status(401).json({ error: "Session expired or invalid" });
    }
    req.user = found.user;
    req.session = found.session;
    req.rawToken = rawToken;
    return next();
  }

  function requireAdmin(req, res, next) {
    if (req.user?.role !== "admin" || req.session?.device_type !== "admin_dashboard") {
      return res.status(403).json({ error: "Company administrator access required" });
    }
    return next();
  }

  function requireUserAccount(req, res, next) {
    if (req.user?.role === "admin") {
      return res.status(403).json({ error: "Company administrator accounts use the separate admin dashboard" });
    }
    return next();
  }

  async function resolveAccountUserId(req, res) {
    const accountUserId = String(req.query.account_user_id || req.user.id);
    if (!(await store.canAccessAccount({ viewerUserId: req.user.id, accountUserId }))) {
      res.status(403).json({ error: "You do not have access to this user account" });
      return null;
    }
    return accountUserId;
  }

  function requireInternalSecret(req, res, next) {
    const provided = req.get("x-internal-secret");
    if (!provided || provided !== config.internalSecret) {
      return res.status(401).json({ error: "Invalid X-Internal-Secret" });
    }
    return next();
  }

  function setOneYearSessionCookie(res, rawToken, deviceType = "web") {
    const adminSession = deviceType === "admin_dashboard";
    res.cookie(adminSession ? "vv_admin_session" : "vv_session", rawToken, {
      httpOnly: true,
      sameSite: "lax",
      secure: config.cookieSecure,
      maxAge: ONE_YEAR_MS,
      path: adminSession ? "/api/admin" : "/",
    });
  }

  app.get("/", (req, res) => {
    const indexPath = path.join(PUBLIC_DIST_DIR, "index.html");
    if (!fs.existsSync(indexPath)) {
      return res.status(404).send("Dashboard UI not built");
    }
    return res.sendFile(indexPath);
  });

  app.get("/health", (req, res) => {
    res.json({
      status: "ok",
      service: "vigorvision-express-backend",
      razorpay_configured: rzp.isConfigured(),
    });
  });

  // --- AUTHENTICATION (1-YEAR PERSISTENT DEVICE SESSIONS) ---
  app.post("/api/auth/signup", async (req, res) => {
    try {
      const {
        email,
        password,
        name = "Operator",
        mac_address = null,
        phone = null,
        company_name = null,
        organization = "",
        place = "",
        device_type = "web",
      } =
        req.body || {};
      if (mac_address && !/^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}$/.test(String(mac_address))) {
        return res.status(400).json({ error: "A valid device MAC address is required" });
      }
      if (!email || !password || String(password).length < 10) {
        return res.status(400).json({ error: "Valid email and password (min 10 chars) required" });
      }
      const normalizedEmail = String(email).trim().toLowerCase();
      const isBootstrapAdmin = config.adminBootstrapEmail &&
        normalizedEmail === config.adminBootstrapEmail;
      if (device_type === "admin_dashboard" && !isBootstrapAdmin) {
        return res.status(403).json({ error: "Only the configured bootstrap email can create a company administrator account" });
      }
      if (isBootstrapAdmin) {
        const providedKey = Buffer.from(String(req.body?.admin_setup_key || ""));
        const configuredKey = Buffer.from(config.adminBootstrapKey || "");
        if (configuredKey.length < 32) {
          return res.status(503).json({ error: "ADMIN_BOOTSTRAP_KEY must be configured with at least 32 characters before administrator setup" });
        }
        if (
          providedKey.length !== configuredKey.length ||
          !crypto.timingSafeEqual(providedKey, configuredKey)
        ) {
          return res.status(401).json({ error: "Invalid administrator setup key" });
        }
      }
      const existing = await store.getUserByEmail(email);
      if (existing) {
        return res.status(409).json({ error: "Email already registered" });
      }
      const passwordHash = await bcrypt.hash(String(password), 10);
      const user = await store.createUser({
        email: String(email).trim(),
        name: String(name || "Operator").trim(),
        passwordHash,
        phone: phone ? String(phone).trim() : null,
        companyName: company_name
          ? String(company_name).trim()
          : organization
            ? String(organization).trim()
            : null,
        organization: String(organization || "").trim(),
        place: String(place || "").trim(),
        role:
          config.adminBootstrapEmail &&
          normalizedEmail === config.adminBootstrapEmail
            ? "admin"
            : "customer",
      });

      if (mac_address) {
        await store.upsertDeviceConfig({
          userId: user.id,
          macAddress: mac_address,
        });
      }

      const rawToken = crypto.randomBytes(32).toString("hex");
      const expiresAt = new Date(Date.now() + ONE_YEAR_MS);
      await store.createSession({
        userId: user.id,
        tokenHash: hashToken(rawToken),
        deviceType: device_type,
        macAddress: mac_address,
        expiresAt,
      });

      setOneYearSessionCookie(res, rawToken, device_type);
      return res.status(201).json({
        user,
        token: rawToken,
        mac_address: mac_address ? normalizeMac(mac_address) : null,
        expires_at: expiresAt.toISOString(),
      });
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });

  app.post("/api/auth/login", async (req, res) => {
    try {
      const { email, password, mac_address = null, device_type = "web" } = req.body || {};
      if (!email || !password) {
        return res.status(400).json({ error: "Email and password required" });
      }
      const userRow = await store.getUserByEmail(String(email).trim());
      if (!userRow) {
        return res.status(401).json({ error: "Invalid email or password" });
      }
      const ok = await bcrypt.compare(String(password), userRow.password_hash);
      if (!ok) {
        return res.status(401).json({ error: "Invalid email or password" });
      }
      if (device_type === "admin_dashboard" && userRow.role !== "admin") {
        return res.status(403).json({ error: "Company administrator access required" });
      }
      if (mac_address) {
        if (!/^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}$/.test(String(mac_address))) {
          return res.status(400).json({ error: "A valid device MAC address is required" });
        }
        const existingDevices = await store.getDevicesForUser(userRow.id, mac_address);
        if (existingDevices.length === 0) {
          await store.upsertDeviceConfig({
            userId: userRow.id,
            macAddress: mac_address,
          });
        }
      }

      const rawToken = crypto.randomBytes(32).toString("hex");
      const expiresAt = new Date(Date.now() + ONE_YEAR_MS);
      await store.createSession({
        userId: userRow.id,
        tokenHash: hashToken(rawToken),
        deviceType: device_type,
        macAddress: mac_address,
        expiresAt,
      });

      setOneYearSessionCookie(res, rawToken, device_type);
      return res.json({
        user: {
          id: userRow.id,
          email: userRow.email,
          name: userRow.name,
          phone: userRow.phone,
          company_name: userRow.company_name,
          organization: userRow.organization || "",
          place: userRow.place || "",
          role: userRow.role,
        },
        token: rawToken,
        mac_address: mac_address ? normalizeMac(mac_address) : null,
        expires_at: expiresAt.toISOString(),
      });
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });

  app.get("/api/auth/me", requireAuth, async (req, res) => {
    const devices = await store.getDevicesForUser(req.user.id);
    const accounts = await store.listAccessibleAccounts(req.user.id);
    return res.json({
      user: req.user,
      devices,
      accounts,
      session_expires_at: req.session.expires_at,
    });
  });

  app.put("/api/auth/profile", requireAuth, requireUserAccount, async (req, res) => {
    const {
      name = "",
      phone = "",
      company_name = "",
      organization = "",
      place = "",
    } = req.body || {};
    const profile = {
      name: String(name).trim(),
      phone: String(phone).trim(),
      companyName: String(company_name).trim(),
      organization: String(organization).trim(),
      place: String(place).trim(),
    };
    if (!profile.name || profile.name.length > 255) {
      return res.status(400).json({ error: "Name is required and must be at most 255 characters" });
    }
    if (
      profile.phone.length > 64 ||
      profile.companyName.length > 255 ||
      profile.organization.length > 255 ||
      profile.place.length > 255
    ) {
      return res.status(400).json({ error: "Profile field length exceeds the allowed limit" });
    }
    const user = await store.updateUserProfile({ userId: req.user.id, ...profile });
    return user
      ? res.json({ user })
      : res.status(404).json({ error: "Account not found" });
  });

  app.post("/api/auth/logout", requireAuth, async (req, res) => {
    await store.deleteSession(hashToken(req.rawToken));
    res.clearCookie("vv_session", { path: "/" });
    return res.json({ logged_out: true });
  });

  app.get("/api/admin/session", requireAuth, requireAdmin, (req, res) => {
    return res.json({ user: req.user, session_expires_at: req.session.expires_at });
  });

  app.post("/api/admin/logout", requireAuth, requireAdmin, async (req, res) => {
    await store.deleteSession(hashToken(req.rawToken));
    res.clearCookie("vv_admin_session", { path: "/api/admin" });
    return res.json({ logged_out: true });
  });

  app.get("/api/accounts", requireAuth, requireUserAccount, async (req, res) => {
    return res.json({ accounts: await store.listAccessibleAccounts(req.user.id) });
  });

  app.get("/api/account/beneficiaries", requireAuth, requireUserAccount, async (req, res) => {
    return res.json({
      beneficiaries: await store.listAccountBeneficiaries(req.user.id),
    });
  });

  app.post("/api/account/beneficiaries", requireAuth, requireUserAccount, async (req, res) => {
    const email = String(req.body?.email || "").trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 255) {
      return res.status(400).json({ error: "Enter a valid beneficiary email address" });
    }
    const beneficiary = await store.getUserByEmail(email);
    if (!beneficiary) {
      return res.status(404).json({
        error: "The beneficiary must create their own VigorVision account before you can grant access.",
      });
    }
    if (beneficiary.role === "admin") {
      return res.status(400).json({ error: "Company administrator accounts cannot be added as beneficiaries" });
    }
    if (beneficiary.id === req.user.id) {
      return res.status(400).json({ error: "You already administer your own account" });
    }
    const membership = await store.addAccountBeneficiary({
      accountUserId: req.user.id,
      beneficiaryUserId: beneficiary.id,
    });
    return membership
      ? res.status(201).json({ beneficiary: { id: beneficiary.id, email: beneficiary.email, name: beneficiary.name } })
      : res.status(409).json({ error: "This user already has access to your account" });
  });

  app.delete("/api/account/beneficiaries/:beneficiaryId", requireAuth, requireUserAccount, async (req, res) => {
    const removed = await store.removeAccountBeneficiary({
      accountUserId: req.user.id,
      beneficiaryUserId: String(req.params.beneficiaryId || ""),
    });
    return removed
      ? res.json({ removed: true })
      : res.status(404).json({ error: "Beneficiary does not have access to your account" });
  });

  // --- DEVICE & NVR CONFIGURATION ---
  app.post("/api/devices/config", requireAuth, requireUserAccount, async (req, res) => {
    try {
      const {
        mac_address,
        device_name = "Edge NVR",
        use_case = "vehicle_intrusion_gate",
        requested_classes = [],
        max_cameras = 9,
        nvr_ip = "",
        nvr_port = 80,
        nvr_username = "",
        nvr_password = "",
        nvr_type = "",
        subnet = "",
      } = req.body || {};

      if (!/^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}$/.test(String(mac_address || ""))) {
        return res.status(400).json({ error: "A valid device MAC address is required" });
      }
      const normalizedClasses = await canonicalizeClasses(requested_classes);
      const catalog = await store.listServiceCatalog();
      if (normalizedClasses.some((cls) => !catalog.some((service) => service.service_id === cls))) {
        return res.status(400).json({ error: "One or more requested classes are unsupported" });
      }
      const cameraCount = Number(max_cameras);
      if (!Number.isInteger(cameraCount) || cameraCount < 1 || cameraCount > 60) {
        return res.status(400).json({ error: "max_cameras must be an integer between 1 and 60" });
      }
      const device = await store.upsertDeviceConfig({
        userId: req.user.id,
        macAddress: mac_address,
        deviceName: device_name,
        useCase: use_case,
        requestedClasses: normalizedClasses,
        maxCameras: max_cameras,
        nvrIp: nvr_ip,
        nvrPort: nvr_port,
        nvrUsername: nvr_username,
        nvrPassword: nvr_password,
        nvrType: nvr_type,
        subnet,
      });
      const quote = calculatePlanPricing(normalizedClasses, cameraCount, catalog);
      return res.json({ device, quote });
    } catch (err) {
      if (err instanceof TypeError) {
        return res.status(400).json({ error: err.message });
      }
      return res.status(500).json({ error: err.message });
    }
  });

  app.get("/api/devices", requireAuth, requireUserAccount, async (req, res) => {
    const accountUserId = await resolveAccountUserId(req, res);
    if (!accountUserId) return;
    const devices = await store.getDevicesForUser(
      accountUserId,
      req.query.mac_address ? String(req.query.mac_address) : null
    );
    return res.json({ devices });
  });

  app.post("/api/devices/plan", requireAuth, requireUserAccount, async (req, res) => {
    try {
      const { mac_address, requested_classes = [], camera_count } = req.body || {};
      if (!/^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}$/.test(String(mac_address || ""))) {
        return res.status(400).json({ error: "A valid device MAC address is required" });
      }
      const canonicalRequestedClasses = await canonicalizeClasses(requested_classes);
      const plan = calculatePlanPricing(
        canonicalRequestedClasses,
        camera_count,
        await store.listServiceCatalog()
      );
      if (plan.selected_classes.length === 0) {
        return res.status(400).json({ error: "Select at least one detection class" });
      }
      const device = await store.updateDevicePlan({
        userId: req.user.id,
        macAddress: mac_address,
        requestedClasses: plan.selected_classes,
        cameraCount: plan.camera_count,
      });
      if (!device) return res.status(404).json({ error: "Device is not registered to this account" });
      return res.json({ device, quote: plan });
    } catch (error) {
      if (error instanceof TypeError) {
        return res.status(400).json({ error: error.message });
      }
      return res.status(500).json({ error: error.message });
    }
  });

  app.post("/api/devices/heartbeat", requireAuth, requireUserAccount, async (req, res) => {
    const mac = normalizeMac(req.body?.mac_address);
    if (!/^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/.test(mac)) {
      return res.status(400).json({ error: "A valid device MAC address is required" });
    }
    const updated = await store.updateDeviceHeartbeat(req.user.id, mac);
    return updated
      ? res.json({ status: "online" })
      : res.status(404).json({ error: "Device is not registered to this account" });
  });

  // --- PRICING & RAZORPAY PAYMENTS ---
  app.get("/api/payments/pricing", async (_req, res) => {
    try {
      const { services, classPricingInr } = await getServiceCatalogView();
      return res.json({
        currency: "INR",
        class_pricing_inr: classPricingInr,
        services,
        pricing_basis: "per_camera_per_month",
        use_cases: USE_CASE_PRESETS,
      });
    } catch (error) {
      console.error("Failed to read service catalog:", error);
      return res.status(500).json({ error: "Unable to load current service pricing" });
    }
  });

  app.post("/api/payments/create-subscription-checkout", requireAuth, requireUserAccount, async (req, res) => {
    let remoteSubscriptionId = null;
    let reservedChangeId = null;
    try {
      if (!rzp.isConfigured() || !config.razorpay.webhookSecret) {
        return res.status(503).json({
          error: "Razorpay API credentials and webhook secret must be configured for recurring billing",
        });
      }
      const { mac_address, selected_classes = [], camera_count = 1 } = req.body || {};
      if (!mac_address) {
        return res.status(400).json({ error: "mac_address is required" });
      }
      const macAddress = normalizeMac(mac_address);
      const devices = await store.getDevicesForUser(req.user.id, macAddress);
      const device = devices[0];
      if (!device) {
        return res.status(404).json({ error: "Device must be registered before checkout" });
      }

      const [catalogView, currentStatus] = await Promise.all([
        getServiceCatalogView(),
        store.getSubscriptionStatus({
          userId: req.user.id,
          macAddress,
        }),
      ]);
      let current = currentStatus;
      const requestedClasses = await canonicalizeClasses(selected_classes);
      const snapshotForCurrent = Array.isArray(current.price_snapshot) && current.price_snapshot.length
        ? current.price_snapshot
        : DEFAULT_SERVICE_CATALOG.filter((service) =>
            (current.selected_classes || []).includes(service.service_id)
          ).map((service) => ({
            class_name: service.service_id,
            monthly_price_paise: service.monthly_price_paise,
            catalog_version: service.catalog_version,
          }));
      const snapshotPerCameraPaise = snapshotForCurrent.reduce(
        (total, item) => total + Number(item.monthly_price_paise || 0),
        0
      );
      const inferredCameraCount = snapshotPerCameraPaise > 0 &&
        Number(current.amount_paise) % snapshotPerCameraPaise === 0
        ? Number(current.amount_paise) / snapshotPerCameraPaise
        : null;
      const currentCameraCount = Number(current.camera_count || inferredCameraCount || device.max_cameras);
      validatePlanServices(
        requestedClasses,
        current.selected_classes || [],
        catalogView.services
      );
      const planChanged = JSON.stringify(
        [...requestedClasses].sort()
      ) !== JSON.stringify([...(current.selected_classes || [])].sort()) ||
        currentCameraCount !== Number(camera_count);
      let quoteCatalog = catalogView.services;
      if (!planChanged && snapshotForCurrent.length) {
        const grandfatheredPrices = new Map(
          snapshotForCurrent.map((item) => [item.class_name, item])
        );
        quoteCatalog = catalogView.services.map((service) => {
          const snapshot = grandfatheredPrices.get(service.service_id);
          return snapshot
            ? {
                ...service,
                monthly_price_paise: snapshot.monthly_price_paise,
                catalog_version: snapshot.catalog_version || service.catalog_version,
              }
            : service;
        });
      }
      const pricing = calculatePlanPricing(requestedClasses, camera_count, quoteCatalog);
      if (!pricing.selected_classes.length) {
        return res.status(400).json({ error: "Select at least one detection class" });
      }
      validatePlanServices(
        pricing.selected_classes,
        planChanged ? [] : current.selected_classes || [],
        planChanged ? catalogView.services : quoteCatalog
      );
      if (
        Number(device.max_cameras) !== pricing.camera_count ||
        JSON.stringify([...device.requested_classes].sort()) !==
          JSON.stringify([...pricing.selected_classes].sort())
      ) {
        return res.status(400).json({
          error: "Save the selected classes and camera count before enabling automatic renewal",
        });
      }

      const unverifiedChange = await store.getPendingSubscriptionChange(
        req.user.id,
        macAddress
      );
      if (unverifiedChange) {
        if (
          JSON.stringify([...unverifiedChange.desired_classes].sort()) ===
            JSON.stringify([...pricing.selected_classes].sort())
        ) {
          const reservationActive = await store.hasActiveCloudCapacity(unverifiedChange.id);
          if (!reservationActive) {
            await store.expireSubscriptionChange(unverifiedChange.id);
            try {
              await rzp.cancelSubscription(unverifiedChange.new_subscription_id, false);
            } catch (cancelError) {
              console.error("Could not cancel expired Razorpay checkout:", cancelError);
            }
            current = await store.getSubscriptionStatus({
              userId: req.user.id,
              macAddress,
            });
          } else {
          return res.json({
            change_id: unverifiedChange.id,
            checkout_url: `${config.publicBaseUrl}/pay/recurring?change_id=${encodeURIComponent(unverifiedChange.id)}`,
            amount_paise: unverifiedChange.proration_amount_paise,
            currency: pricing.currency,
            current_paid_classes: current.allowed_to_start ? current.selected_classes : [],
            selected_classes: unverifiedChange.desired_classes,
            classes_due_now: unverifiedChange.added_classes,
            next_cycle_classes: unverifiedChange.desired_classes,
            removed_classes: unverifiedChange.removed_classes,
            proration_required: unverifiedChange.proration_status === "created",
            effective_at: unverifiedChange.effective_at,
            resumed: true,
          });
          }
        } else {
          return res.status(409).json({
            error: "A subscription change is already awaiting authorization. Complete it before requesting another plan change.",
          });
        }
      }

      const currentlyPaid = current.allowed_to_start;
      const currentClasses = currentlyPaid ? current.selected_classes : [];
      const classSetEqual =
        JSON.stringify([...currentClasses].sort()) ===
        JSON.stringify([...pricing.selected_classes].sort());
      if (currentlyPaid && classSetEqual &&
          current.mandate_status === "active" && current.razorpay_subscription_id) {
        return res.json({
          already_configured: true,
          selected_classes: currentClasses,
          expires_at: current.expires_at,
          mandate_status: current.mandate_status,
        });
      }

      const now = new Date();
      const currentExpiry = currentlyPaid ? new Date(current.expires_at) : null;
      const isOngoingPaidEdit = currentlyPaid && !classSetEqual;
      const effectiveAt = isOngoingPaidEdit && currentExpiry && currentExpiry > now
        ? currentExpiry
        : (currentExpiry && currentExpiry > now
          ? currentExpiry
          : new Date(now.getTime() + THIRTY_DAYS_MS));
      const additions = pricing.selected_classes.filter((cls) => !currentClasses.includes(cls));
      const removals = currentClasses.filter((cls) => !pricing.selected_classes.includes(cls));
      // An edit to an ongoing paid month is cycle-neutral: keep the current entitlement
      // unchanged until expiry and require a fresh mandate for the next cycle.
      const prorationAmountPaise = isOngoingPaidEdit ? 0 : (currentlyPaid ? 0 : pricing.amount_paise);
      const chargeClasses = isOngoingPaidEdit
        ? []
        : (currentlyPaid ? [] : [...pricing.selected_classes]);

      const changeId = crypto.randomUUID();
      reservedChangeId = changeId;
      const reservationExpiresAt = new Date(Date.now() + 60 * 60 * 1000);

      let planId = await store.getRecurringPlan({
        amountPaise: pricing.amount_paise,
        keyId: config.razorpay.keyId,
      });
      if (!planId) {
        const plan = await rzp.createPlan({
          amountPaise: pricing.amount_paise,
          currency: pricing.currency,
          name: `VigorVision ${pricing.amount_inr} INR monthly`,
          description: "Monthly camera threat-detection subscription",
        });
        planId = await store.saveRecurringPlan({
          amountPaise: pricing.amount_paise,
          planId: plan.id,
          currency: pricing.currency,
          keyId: config.razorpay.keyId,
        });
      }

      const subscription = await rzp.createSubscription({
        planId,
        totalCount: 1200,
        startAt: effectiveAt,
        notes: {
          user_id: req.user.id,
          mac_address: macAddress,
          change_id: changeId,
          classes: pricing.selected_classes.join(","),
        },
      });
      remoteSubscriptionId = subscription.id;

      let order = null;
      if (prorationAmountPaise >= 100) {
        order = await rzp.createOrder({
          amountPaise: prorationAmountPaise,
          currency: pricing.currency,
          receipt: `vv_add_${changeId.replace(/-/g, "").slice(0, 20)}`,
          notes: {
            user_id: req.user.id,
            mac_address: macAddress,
            change_id: changeId,
            classes: chargeClasses.join(","),
            purpose: currentlyPaid ? "prorated_class_addition" : "initial_subscription_period",
          },
        });
      }

      await store.saveSubscriptionChange({
        id: changeId,
        userId: req.user.id,
        macAddress,
        previousSubscriptionId: null,
        newSubscriptionId: subscription.id,
        newPlanId: planId,
        desiredClasses: pricing.selected_classes,
        pricingSnapshot: pricing.items,
        cameraCount: pricing.camera_count,
        addedClasses: chargeClasses,
        removedClasses: removals,
        prorationAmountPaise,
        prorationOrderId: order?.id || null,
        monthlyAmountPaise: pricing.amount_paise,
        initialPurchase: !currentlyPaid,
        effectiveAt,
        preservePendingSubscription: false,
        classAddonPayment: order
          ? {
              orderId: order.id,
              amountPaise: prorationAmountPaise,
              currency: pricing.currency,
              selectedClasses: chargeClasses,
            }
          : null,
      });
      await store.reserveCloudCapacity({
        changeId,
        userId: req.user.id,
        macAddress,
        cameraCount: pricing.camera_count,
        selectedClasses: [...new Set([
          ...currentClasses,
          ...pricing.selected_classes,
        ])],
        expiresAt: reservationExpiresAt,
      });

      if (isOngoingPaidEdit) {
        const mandatesToCancel = [
          current.pending_subscription_id,
          current.razorpay_subscription_id,
        ].filter((id, index, ids) => id && ids.indexOf(id) === index);
        for (const mandateId of mandatesToCancel) {
          if (mandateId === subscription.id) continue;
          await rzp.cancelSubscription(mandateId, false);
          await store.updateRecurringSubscriptionStatus(mandateId, "cancelled");
        }
      }

      return res.status(201).json({
        change_id: changeId,
        checkout_url: `${config.publicBaseUrl}/pay/recurring?change_id=${encodeURIComponent(changeId)}`,
        amount_paise: prorationAmountPaise,
        amount_inr: prorationAmountPaise / 100,
        currency: pricing.currency,
        current_paid_classes: currentClasses,
        currently_paid_until: currentlyPaid ? current.expires_at : null,
        selected_classes: pricing.selected_classes,
        classes_due_now: chargeClasses,
        next_cycle_classes: pricing.selected_classes,
        added_classes: additions,
        removed_classes: removals,
        proration_required: Boolean(order),
        effective_at: effectiveAt.toISOString(),
        reservation_expires_at: reservationExpiresAt.toISOString(),
        existing_mandate_cancelled: isOngoingPaidEdit,
        next_charge_at: isOngoingPaidEdit ? effectiveAt.toISOString() : null,
      });
    } catch (error) {
      if (reservedChangeId) {
        try {
          await store.expireSubscriptionChange(reservedChangeId);
          await store.releaseCloudCapacity(reservedChangeId);
        } catch (releaseError) {
          console.error("Could not release failed checkout capacity reservation:", releaseError);
        }
      }
      if (remoteSubscriptionId) {
        try {
          await rzp.cancelSubscription(remoteSubscriptionId, false);
        } catch (cancelError) {
          console.error("Could not cancel incomplete Razorpay subscription:", cancelError);
        }
      }
      if (error instanceof TypeError) {
        return res.status(400).json({ error: error.message });
      }
      if (error instanceof CloudAllocationError) {
        return res.status(409).json({
          error: error.message,
          missing_classes: error.missingClasses,
        });
      }
      return res.status(502).json({ error: error.message });
    }
  });

  app.post("/api/payments/create-order", requireAuth, requireUserAccount, (req, res) =>
    res.status(410).json({
      error: "One-time subscription checkout is disabled. Use recurring subscription checkout.",
    })
  );
  app.get("/pay", (req, res) =>
    res.status(410).send("One-time subscription checkout is disabled. Use recurring subscription checkout.")
  );
  app.get("/pay/recurring", async (req, res) => {
    const changeId = String(req.query.change_id || "");
    if (!/^[0-9a-f-]{36}$/i.test(changeId)) {
      return res.status(400).send("Invalid subscription change reference.");
    }
    const change = await store.getSubscriptionChange(changeId);
    if (!change || !["pending", "authorized"].includes(change.status)) {
      return res.status(404).send("This subscription change is no longer available.");
    }
    if (
      change.status === "pending" &&
      change.proration_status !== "captured" &&
      !(await store.hasActiveCloudCapacity(change.id))
    ) {
      await expireCapacityCheckout(change.id);
      return res.status(410).send("This checkout expired because its cloud-capacity reservation ended. Start checkout again.");
    }
    if (!["created", "captured", "not_required"].includes(change.proration_status)) {
      return res.status(409).send("The initial payment is not ready for checkout.");
    }
    const currentPayment = change.proration_status === "created"
      ? await store.getPaymentByOrderId(change.proration_order_id)
      : null;
    const currentSubscription = await store.getSubscriptionStatus({
      userId: change.user_id,
      macAddress: change.mac_address,
    });
    const currentPaidClasses = currentSubscription.allowed_to_start
      ? currentSubscription.selected_classes || []
      : [];
    const htmlConfig = {
      keyId: config.razorpay.keyId,
      changeId: change.id,
      subscriptionId: change.new_subscription_id,
      orderId: currentPayment?.razorpay_order_id || null,
      amountPaise: currentPayment?.amount_paise || 0,
      currency: currentPayment?.currency || "INR",
      classes: change.desired_classes,
      currentClasses: currentPaidClasses,
      addedClasses: change.desired_classes.filter(
        (className) => !currentPaidClasses.includes(className)
      ),
      removedClasses: change.removed_classes,
      monthlyAmountPaise: change.monthly_amount_paise,
      currentExpiresAt: currentSubscription.allowed_to_start
        ? currentSubscription.expires_at
        : null,
      effectiveAt: change.effective_at,
      prorationCaptured: change.proration_status === "captured",
      mandateAuthorized: change.status === "authorized",
    };
    const safeConfig = JSON.stringify(htmlConfig).replace(/</g, "\\u003c");
    res.type("html").send(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>VigorVision recurring payment setup</title>
<script src="https://checkout.razorpay.com/v1/checkout.js"></script>
<style>
body{font-family:system-ui,sans-serif;background:#f3f7fc;color:#12233e;display:grid;place-items:center;min-height:100vh;margin:0}
main{background:white;border:1px solid #d5e0ef;border-radius:14px;padding:28px;max-width:520px;width:calc(100% - 40px);box-sizing:border-box}
button{width:100%;margin-top:12px;padding:12px;border:0;border-radius:8px;background:#2563eb;color:#fff;font-size:1rem;font-weight:700;cursor:pointer}
button:disabled{opacity:.55;cursor:wait}.muted{color:#5d6e85}#status{min-height:2em}
</style></head>
<body><main>
<h1>Confirm your VigorVision plan</h1>
<p>Selected classes: <strong id="classes"></strong></p>
<p id="current-classes" class="muted"></p>
<p id="change-summary"></p>
<p>Monthly renewal after <strong id="effective"></strong>: <strong id="monthly"></strong></p>
<p id="one-time" class="muted"></p>
<button id="pay-current" hidden>Pay current-period amount</button>
<button id="authorize">Authorize automatic monthly renewal</button>
<p id="status" role="status" class="muted"></p>
</main><script>
const cfg=${safeConfig};
const statusEl=document.getElementById("status");
const payButton=document.getElementById("pay-current");
const authorizeButton=document.getElementById("authorize");
document.getElementById("classes").textContent=cfg.classes.join(", ");
document.getElementById("current-classes").textContent=
  "Paid classes active now"+(cfg.currentExpiresAt?" through "+new Date(cfg.currentExpiresAt).toLocaleString():"")+": "+
  (cfg.currentClasses.length?cfg.currentClasses.join(", "):"none");
document.getElementById("change-summary").textContent=
  (cfg.addedClasses.length
    ? (cfg.orderId
      ? "New classes charged for the remaining period after payment: "
      : "New classes begin with the next cycle: ")+cfg.addedClasses.join(", ")+". "
    : "")+
  (cfg.removedClasses.length?"Removed at renewal: "+cfg.removedClasses.join(", ")+". ":"");
document.getElementById("effective").textContent=new Date(cfg.effectiveAt).toLocaleString();
document.getElementById("monthly").textContent="INR "+(cfg.monthlyAmountPaise/100).toFixed(2);
document.getElementById("one-time").textContent=cfg.orderId
  ? "One-time charge for this period: INR "+(cfg.amountPaise/100).toFixed(2)
  : "No additional charge is due for the current period.";
if(cfg.orderId&&!cfg.prorationCaptured) payButton.hidden=false;
if(cfg.prorationCaptured) statusEl.textContent="Current-period payment verified. Continue to authorize renewal.";
if(cfg.prorationCaptured||!cfg.orderId) authorizeButton.disabled=false;
else authorizeButton.disabled=true;
if(cfg.mandateAuthorized){authorizeButton.disabled=true;authorizeButton.textContent="Automatic renewal authorized";statusEl.textContent="Automatic renewal is scheduled from "+new Date(cfg.effectiveAt).toLocaleString()+".";}
payButton.addEventListener("click",()=>{
  if(!window.Razorpay){statusEl.textContent="Razorpay Checkout could not be loaded.";return;}
  payButton.disabled=true;statusEl.textContent="Opening secure checkout...";
  const checkout=new Razorpay({
    key:cfg.keyId,order_id:cfg.orderId,amount:cfg.amountPaise,currency:cfg.currency,
    name:"VigorVision AI Security",description:"Current-period subscription payment",
    handler:async response=>{
      try{
        const result=await fetch("/api/payments/verify-addon",{method:"POST",headers:{"Content-Type":"application/json"},
          body:JSON.stringify({change_id:cfg.changeId,razorpay_order_id:response.razorpay_order_id,
            razorpay_payment_id:response.razorpay_payment_id,razorpay_signature:response.razorpay_signature})});
        const data=await result.json();
        if(!result.ok||!data.verified)throw new Error(data.error||"Payment verification failed");
        cfg.prorationCaptured=true;payButton.hidden=true;authorizeButton.disabled=false;
        statusEl.textContent="Current-period payment verified. Continue to authorize renewal.";
      }catch(error){payButton.disabled=false;statusEl.textContent=error.message||"Unable to verify payment.";}
    },
    modal:{ondismiss:()=>{payButton.disabled=false;statusEl.textContent="Payment checkout closed. No activation was recorded.";}},
  });
  checkout.on("payment.failed",response=>{payButton.disabled=false;statusEl.textContent=response.error?.description||"Payment failed.";});
  checkout.open();
});
authorizeButton.addEventListener("click",()=>{
  if(!window.Razorpay){statusEl.textContent="Razorpay Checkout could not be loaded.";return;}
  authorizeButton.disabled=true;statusEl.textContent="Opening mandate authorization...";
  const checkout=new Razorpay({
    key:cfg.keyId,subscription_id:cfg.subscriptionId,
    name:"VigorVision AI Security",description:"Authorize monthly automatic renewal",
    handler:async response=>{
      try{
        const result=await fetch("/api/payments/verify-recurring-checkout",{method:"POST",
          headers:{"Content-Type":"application/json"},
          body:JSON.stringify({change_id:cfg.changeId,razorpay_subscription_id:response.razorpay_subscription_id,
            razorpay_payment_id:response.razorpay_payment_id,razorpay_signature:response.razorpay_signature})});
        const data=await result.json();
        if(!result.ok||!data.verified)throw new Error(data.error||"Mandate verification failed");
        statusEl.textContent="Mandate verified. Automatic renewal is scheduled from "+new Date(cfg.effectiveAt).toLocaleString()+".";
      }catch(error){authorizeButton.disabled=false;statusEl.textContent=error.message||"Unable to verify mandate.";}
    },
    modal:{ondismiss:()=>{authorizeButton.disabled=false;statusEl.textContent="Mandate authorization was not completed.";}},
  });
  checkout.on("payment.failed",response=>{authorizeButton.disabled=false;statusEl.textContent=response.error?.description||"Mandate authorization failed.";});
  checkout.open();
});
</script></body></html>`);
  });

  // Server-side Razorpay signature verification (never trusts desktop app booleans)
  app.post("/api/payments/verify-addon", async (req, res) => {
    try {
      const { change_id, razorpay_order_id, razorpay_payment_id, razorpay_signature } = req.body || {};
      if (!change_id || !razorpay_order_id || !razorpay_payment_id || !razorpay_signature) {
        return res.status(400).json({ verified: false, error: "All payment verification fields are required" });
      }
      const change = await store.getSubscriptionChange(change_id);
      if (!change || change.proration_order_id !== razorpay_order_id) {
        return res.status(404).json({ verified: false, error: "Class-change payment order not found" });
      }
      const valid = verifyCheckoutSignature({
        orderId: razorpay_order_id,
        paymentId: razorpay_payment_id,
        signature: razorpay_signature,
        keySecret: config.razorpay.keySecret,
      });
      if (!valid) {
        return res.status(400).json({ verified: false, error: "Invalid Razorpay payment signature" });
      }
      const localPayment = await store.getPaymentByOrderId(razorpay_order_id);
      if (!localPayment || localPayment.kind !== "class_addon") {
        return res.status(404).json({ verified: false, error: "Payment record not found" });
      }
      const orderPayments = await rzp.fetchOrderPayments(razorpay_order_id);
      const confirmedPayment = orderPayments?.items?.find(
        (payment) => payment.id === razorpay_payment_id
      );
      if (!confirmedPayment) {
        return res.status(502).json({ verified: false, error: "Razorpay could not confirm this payment yet" });
      }
      if (
        confirmedPayment.order_id !== razorpay_order_id ||
        confirmedPayment.amount !== localPayment.amount_paise ||
        confirmedPayment.currency !== localPayment.currency
      ) {
        return res.status(400).json({ verified: false, error: "Payment details do not match the stored order" });
      }
      if (confirmedPayment.status !== "captured") {
        return res.status(409).json({ verified: false, error: "Payment is not captured yet; waiting for Razorpay confirmation" });
      }
      const captured = await store.markClassAddonCaptured({
        orderId: razorpay_order_id,
        paymentId: razorpay_payment_id,
        signature: razorpay_signature,
        rawPayload: req.body,
      });
      if (!captured) {
        await expireCapacityCheckout(change.id);
        await refundUnfulfillablePayment(
          localPayment,
          razorpay_payment_id,
          "capacity_reservation_expired"
        );
        return res.status(409).json({
          verified: false,
          error: "The cloud-capacity reservation expired. A Razorpay refund has been initiated.",
        });
      }
      return res.json({ verified: true, added_classes: captured.added_classes });
    } catch (error) {
      return res.status(500).json({ verified: false, error: error.message });
    }
  });

  app.post("/api/payments/verify-recurring-checkout", async (req, res) => {
    try {
      const {
        change_id,
        razorpay_subscription_id,
        razorpay_payment_id,
        razorpay_signature,
      } = req.body || {};
      if (!change_id || !razorpay_subscription_id || !razorpay_payment_id || !razorpay_signature) {
        return res.status(400).json({ verified: false, error: "All mandate verification fields are required" });
      }
      const change = await store.getSubscriptionChange(change_id);
      if (!change || change.new_subscription_id !== razorpay_subscription_id) {
        return res.status(404).json({ verified: false, error: "Pending subscription authorization not found" });
      }
      const valid = verifySubscriptionSignature({
        paymentId: razorpay_payment_id,
        subscriptionId: change.new_subscription_id,
        signature: razorpay_signature,
        keySecret: config.razorpay.keySecret,
      });
      if (!valid) {
        return res.status(400).json({ verified: false, error: "Invalid Razorpay subscription signature" });
      }
      if (change.status === "authorized") {
        return res.json({
          verified: true,
          effective_at: change.effective_at,
          selected_classes: change.desired_classes,
          mandate_status: "authorized",
        });
      }
      if (change.proration_status === "created") {
        return res.status(409).json({ verified: false, error: "Complete the current-period payment before authorizing renewal" });
      }
      if (
        change.proration_status !== "captured" &&
        !(await store.hasActiveCloudCapacity(change.id))
      ) {
        await expireCapacityCheckout(change.id);
        return res.status(410).json({
          verified: false,
          error: "Cloud capacity reservation expired. Start checkout again.",
        });
      }
      if (change.previous_subscription_id) {
        try {
          await rzp.cancelSubscription(change.previous_subscription_id, true);
        } catch (error) {
          try {
            await rzp.cancelSubscription(change.new_subscription_id, false);
          } catch (cancelError) {
            console.error("Could not cancel unpaired replacement subscription:", cancelError);
          }
          return res.status(502).json({
            verified: false,
            error: `Could not safely schedule the previous mandate for cancellation: ${error.message}`,
          });
        }
      }
      const authorized = await store.authorizeSubscriptionChange({
        changeId: change_id,
        paymentId: razorpay_payment_id,
        signature: razorpay_signature,
        rawPayload: req.body,
      });
      if (!authorized) {
        return res.status(409).json({ verified: false, error: "Subscription change is no longer pending" });
      }
      return res.json({
        verified: true,
        effective_at: change.effective_at,
        selected_classes: change.desired_classes,
        mandate_status: "authorized",
      });
    } catch (error) {
      return res.status(500).json({ verified: false, error: error.message });
    }
  });

  app.post("/api/payments/verify-checkout", (req, res) =>
    res.status(410).json({
      verified: false,
      error: "One-time subscription verification is disabled. Use recurring subscription checkout.",
    })
  );

  app.get("/api/subscription/status", requireAuth, requireUserAccount, async (req, res) => {
    const accountUserId = await resolveAccountUserId(req, res);
    if (!accountUserId) return;
    const mac = req.query.mac_address ? String(req.query.mac_address) : null;
    const status = await store.getSubscriptionStatus({
      userId: accountUserId,
      macAddress: mac,
    });
    return res.json({
      user_id: accountUserId,
      ...status,
    });
  });

  app.post("/api/devices/cloud-assignment", requireAuth, requireUserAccount, async (req, res) => {
    try {
      const macAddress = normalizeMac(req.body?.mac_address);
      if (!/^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/.test(macAddress)) {
        return res.status(400).json({ error: "A valid device MAC address is required" });
      }
      const devices = await store.getDevicesForUser(req.user.id, macAddress);
      const device = devices[0];
      if (!device) return res.status(404).json({ error: "Device is not registered" });

      const subscription = await store.getSubscriptionStatus({
        userId: req.user.id,
        macAddress,
      });
      if (!subscription.allowed_to_start) {
        return res.status(402).json({
          error: "An active subscription is required",
          status: subscription.status,
          expires_at: subscription.expires_at || null,
        });
      }
      const containers = await store.listCloudContainers();
      await Promise.all(containers.filter((item) => item.enabled).map(refreshContainerHealth));

      const assignments = await store.allocateCloudAssignments({
        userId: req.user.id,
        macAddress,
        cameraCount: Number(device.max_cameras),
      });
      if (!assignments?.length) {
        return res.status(503).json({ error: "No healthy cloud container can serve the subscribed services" });
      }

      const rules = await store.getDeviceRules(req.user.id, macAddress);
      const accessAssignments = assignments.map((container) => {
        const access = issueCloudAccessToken({
          userId: req.user.id,
          macAddress,
          requestedClasses: container.classes,
          cameraCount: Number(device.max_cameras),
          containerId: container.id,
          intrusionRules: rules,
          secret: config.cloudTokenSecret,
          ttlSeconds: config.cloudTokenTtlSeconds,
        });
        return {
          container_id: container.id,
          cloud_url: container.base_url,
          classes: container.classes,
          access_token: access.token,
          token_expires_at: access.expires_at,
        };
      });
      return res.json({
        user_id: req.user.id,
        mac_address: macAddress,
        requested_classes: subscription.selected_classes,
        assignments: accessAssignments,
        ...(accessAssignments.length === 1
          ? {
              cloud_url: accessAssignments[0].cloud_url,
              container_id: accessAssignments[0].container_id,
              access_token: accessAssignments[0].access_token,
              token_expires_at: accessAssignments[0].token_expires_at,
            }
          : {}),
        subscription_expires_at: subscription.expires_at,
      });
    } catch (error) {
      if (error instanceof CloudAllocationError) {
        return res.status(503).json({
          error: error.message,
          missing_classes: error.missingClasses,
        });
      }
      return res.status(500).json({ error: error.message });
    }
  });

  // --- USER-SPECIFIC DASHBOARD DATA (30-DAY HISTORY, NOTIFICATIONS, RULES, MEDIA) ---
  app.get("/api/events", requireAuth, requireUserAccount, async (req, res) => {
    const accountUserId = await resolveAccountUserId(req, res);
    if (!accountUserId) return;
    const days = Math.min(365, Math.max(1, Number(req.query.days || 30)));
    const mac = req.query.mac_address ? String(req.query.mac_address) : null;
    const threatClass = req.query.threat_class ? String(req.query.threat_class) : null;
    const events = await store.getEventsForUser(accountUserId, {
      days,
      macAddress: mac,
      threatClass,
    });
    return res.json({ days, total: events.length, events });
  });

  app.get("/api/notifications", requireAuth, requireUserAccount, async (req, res) => {
    const accountUserId = await resolveAccountUserId(req, res);
    if (!accountUserId) return;
    const notifications = await store.getNotificationsForUser(accountUserId, 100);
    return res.json({ notifications });
  });

  app.post("/api/notifications/read", requireAuth, requireUserAccount, async (req, res) => {
    const accountUserId = await resolveAccountUserId(req, res);
    if (!accountUserId) return;
    await store.markNotificationsRead(accountUserId);
    return res.json({ ok: true });
  });

  app.post("/api/push/subscriptions", requireAuth, requireUserAccount, async (req, res) => {
    if (!pushService.enabled) {
      return res.status(503).json({ error: "Web Push is not configured on this server" });
    }
    let subscription;
    try {
      subscription = validatePushSubscription(req.body);
    } catch (error) {
      return res.status(400).json({ error: error.message });
    }
    try {
      await store.savePushSubscription({
        userId: req.user.id,
        ...subscription,
      });
    } catch (error) {
      console.error("Failed to save Web Push subscription:", error);
      return res.status(500).json({ error: "Unable to save push subscription" });
    }
    return res.status(201).json({ ok: true });
  });

  app.delete("/api/push/subscriptions", requireAuth, requireUserAccount, async (req, res) => {
    const endpoint = typeof req.body?.endpoint === "string" ? req.body.endpoint.trim() : "";
    if (endpoint.length > 2048 || !isAllowedPushEndpoint(endpoint)) {
      return res.status(400).json({ error: "A valid browser push endpoint is required" });
    }
    try {
      await store.deletePushSubscription(req.user.id, endpoint);
    } catch (error) {
      console.error("Failed to remove Web Push subscription:", error);
      return res.status(500).json({ error: "Unable to remove push subscription" });
    }
    return res.json({ ok: true });
  });

  app.get("/api/cameras", requireAuth, requireUserAccount, async (req, res) => {
    const accountUserId = await resolveAccountUserId(req, res);
    if (!accountUserId) return;
    const macAddress = req.query.mac_address ? String(req.query.mac_address) : null;
    const cameras = await store.getCamerasForUser(accountUserId, macAddress);
    return res.json({ cameras });
  });

  app.put("/api/cameras/:cameraId", requireAuth, requireUserAccount, async (req, res) => {
    const macAddress = String(req.body?.mac_address || "");
    const cameraId = String(req.params.cameraId || "").trim();
    const name = String(req.body?.name || "").trim();
    if (!/^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}$/.test(macAddress)) {
      return res.status(400).json({ error: "A valid device MAC address is required" });
    }
    if (!cameraId || cameraId.length > 64 || !name || name.length > 120) {
      return res.status(400).json({ error: "A camera ID and a name from 1 to 120 characters are required" });
    }
    const camera = await store.updateCameraName({
      userId: req.user.id,
      macAddress,
      cameraId,
      name,
    });
    return camera
      ? res.json({ camera })
      : res.status(404).json({ error: "Camera is not registered to this account and device" });
  });

  app.get("/api/admin/services", requireAuth, requireAdmin, async (_req, res) => {
    const { services } = await getServiceCatalogView();
    return res.json({ services });
  });

  app.get("/api/admin/class-aliases", requireAuth, requireAdmin, async (_req, res) => {
    return res.json({ aliases: await store.listClassAliases() });
  });

  app.put("/api/admin/class-aliases/:alias", requireAuth, requireAdmin, async (req, res) => {
    const alias = String(req.params.alias || "").trim().toLowerCase();
    const canonicalClass = String(req.body?.canonical_class || "").trim().toLowerCase();
    if (!/^[a-z][a-z0-9_]{0,99}$/.test(alias) ||
        !/^[a-z][a-z0-9_]{0,99}$/.test(canonicalClass) ||
        typeof req.body?.enabled !== "boolean") {
      return res.status(400).json({ error: "Provide a valid alias, canonical class, and enabled flag" });
    }
    return res.json({
      alias: await store.upsertClassAlias({
        alias,
        canonicalClass,
        enabled: req.body.enabled,
      }),
    });
  });

  app.post("/api/admin/services", requireAuth, requireAdmin, async (req, res) => {
    const serviceId = String(req.body?.service_id || "").trim().toLowerCase();
    const displayName = String(req.body?.display_name || "").trim();
    const inferenceClass = String(req.body?.inference_class || "").trim().toLowerCase();
    if (
      !/^[a-z][a-z0-9_]{0,99}$/.test(serviceId) ||
      !/^[a-z][a-z0-9_]{0,99}$/.test(inferenceClass) ||
      !displayName ||
      displayName.length > 150 ||
      typeof req.body?.enabled_for_new !== "boolean"
    ) {
      return res.status(400).json({
        error: "Provide a lowercase service ID, display name, inference class, and availability flag",
      });
    }
    try {
      const services = await store.listServiceCatalog();
      if (services.some((service) => service.service_id === serviceId)) {
        return res.status(409).json({ error: "That service ID already exists" });
      }
      const service = await store.upsertServiceCatalog({
        service_id: serviceId,
        display_name: displayName,
        inference_class: inferenceClass,
        monthly_price_paise: parseMonthlyPricePaise(req.body?.monthly_price_inr),
        enabled_for_new: req.body.enabled_for_new,
      });
      return res.status(201).json({ service });
    } catch (error) {
      return res.status(400).json({ error: error.message });
    }
  });

  app.put("/api/admin/services/:serviceId", requireAuth, requireAdmin, async (req, res) => {
    const serviceId = String(req.params.serviceId || "").trim().toLowerCase();
    const existing = (await store.listServiceCatalog()).find(
      (service) => service.service_id === serviceId
    );
    if (!existing) return res.status(404).json({ error: "Service not found" });
    const displayName = String(req.body?.display_name || "").trim();
    if (
      (req.body?.inference_class !== undefined &&
        String(req.body.inference_class).trim().toLowerCase() !== existing.inference_class) ||
      !displayName ||
      displayName.length > 150 ||
      typeof req.body?.enabled_for_new !== "boolean"
    ) {
      return res.status(400).json({
        error: "Inference class is immutable; provide a display name and availability flag",
      });
    }
    try {
      const service = await store.upsertServiceCatalog({
        service_id: serviceId,
        display_name: displayName,
        inference_class: existing.inference_class,
        monthly_price_paise: parseMonthlyPricePaise(req.body?.monthly_price_inr),
        enabled_for_new: req.body.enabled_for_new,
      });
      return res.json({ service });
    } catch (error) {
      return res.status(400).json({ error: error.message });
    }
  });

  app.get("/api/admin/cloud-containers", requireAuth, requireAdmin, async (_req, res) => {
    const current = await store.listCloudContainers();
    await Promise.all(current.filter((item) => item.enabled).map(refreshContainerHealth));
    return res.json({ containers: await store.listCloudContainers() });
  });

  app.post("/api/admin/cloud-containers", requireAuth, requireAdmin, async (req, res) => {
    const { container_id, name, base_url, camera_capacity } = req.body || {};
    const supportedClasses = await canonicalizeClasses(req.body?.supported_classes);
    const knownInferenceClasses = new Set(
      (await store.listServiceCatalog()).map((service) => service.inference_class)
    );
    let target;
    try {
      target = new URL(String(base_url || ""));
    } catch {
      return res.status(400).json({ error: "base_url must be a valid HTTP(S) URL" });
    }
    const capacity = Number(camera_capacity);
    if (
      !name ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(String(container_id || "")) ||
      supportedClasses.length < 1 ||
      supportedClasses.some((inferenceClass) => !knownInferenceClasses.has(inferenceClass)) ||
      !["http:", "https:"].includes(target.protocol) ||
      target.username ||
      target.password ||
      !Number.isInteger(capacity) ||
      capacity < 1 ||
      capacity > 10000
    ) {
      return res.status(400).json({ error: "Provide a valid container UUID, name, safe HTTP(S) URL, and capacity from 1 to 10000" });
    }
    try {
      const container = await store.createCloudContainer({
        id: String(container_id),
        name: String(name).trim(),
        baseUrl: target.origin + target.pathname.replace(/\/$/, ""),
        cameraCapacity: capacity,
        supportedClasses,
      });
      await refreshContainerHealth(container);
      const registered = (await store.listCloudContainers()).find((item) => item.id === container.id);
      return res.status(201).json({ container: registered || container });
    } catch (error) {
      return res.status(409).json({ error: error.message });
    }
  });

  app.put("/api/admin/cloud-containers/:containerId", requireAuth, requireAdmin, async (req, res) => {
    const id = String(req.params.containerId || "");
    const existing = (await store.listCloudContainers()).find((item) => item.id === id);
    if (!existing) return res.status(404).json({ error: "Cloud container not found" });
    let target;
    try {
      target = new URL(String(req.body?.base_url || ""));
    } catch {
      return res.status(400).json({ error: "base_url must be a valid HTTP(S) URL" });
    }
    const capacity = Number(req.body?.camera_capacity);
    const supportedClasses = await canonicalizeClasses(req.body?.supported_classes);
    if (
      !String(req.body?.name || "").trim() ||
      !["http:", "https:"].includes(target.protocol) ||
      target.username ||
      target.password ||
      !Number.isInteger(capacity) ||
      capacity < Math.max(1, Number(existing.assigned_cameras || 0)) ||
      capacity > 10000 ||
      typeof req.body?.enabled !== "boolean" ||
      !supportedClasses.every((inferenceClass) =>
        (existing.reported_classes || []).includes(inferenceClass)
      )
    ) {
      return res.status(400).json({
        error: "Container settings are invalid; capabilities must be reported by the running container and capacity cannot fall below current usage",
      });
    }
    try {
      const updated = await store.updateCloudContainer({
        id,
        name: String(req.body.name).trim(),
        baseUrl: target.origin + target.pathname.replace(/\/$/, ""),
        cameraCapacity: capacity,
        supportedClasses,
        enabled: req.body.enabled,
      });
      if (!updated) return res.status(404).json({ error: "Cloud container not found" });
      await refreshContainerHealth(updated);
      const container = (await store.listCloudContainers()).find((item) => item.id === id);
      return res.json({ container: container || updated });
    } catch (error) {
      return res.status(400).json({ error: error.message });
    }
  });

  app.get("/api/admin/customers", requireAuth, requireAdmin, async (_req, res) => {
    return res.json({ customers: await store.listAdminCustomers() });
  });

  app.post("/api/admin/customers/:userId/notify", requireAuth, requireAdmin, async (req, res) => {
    const customer = (await store.listAdminCustomers()).find((item) => item.id === req.params.userId);
    if (!customer) return res.status(404).json({ error: "Customer not found" });
    const message = String(req.body?.message || "").trim();
    if (!message || message.length > 2000) {
      return res.status(400).json({ error: "A message of 1 to 2000 characters is required" });
    }
    const notification = await store.addNotification({
      userId: customer.id,
      macAddress: customer.mac_address,
      kind: "admin_message",
      title: "Message from VigorVision support",
      message,
      payload: { sent_by: req.user.email },
      enqueuePush: pushService.enabled,
    });
    wsHub.publishToUser(customer.id, "admin_message", notification);
    return res.status(201).json({ notification });
  });

  app.get("/api/rules", requireAuth, requireUserAccount, async (req, res) => {
    const mac = String(req.query.mac_address || "DEFAULT");
    const accountUserId = await resolveAccountUserId(req, res);
    if (!accountUserId) return;
    const rules = await store.getDeviceRules(accountUserId, mac);
    return res.json({ rules });
  });

  app.put("/api/rules", requireAuth, requireUserAccount, async (req, res) => {
    const mac = String(req.query.mac_address || req.body?.mac_address || "DEFAULT");
    const accountUserId = await resolveAccountUserId(req, res);
    if (!accountUserId) return;
    if (mac !== "DEFAULT" && !(await store.getDevicesForUser(accountUserId, mac)).length) {
      return res.status(404).json({ error: "Device is not registered to this account" });
    }
    const supplied = req.body?.rules || req.body || {};
    let rules;
    try {
      const existing = await store.getDeviceRules(accountUserId, mac);
      rules = {
        intrusion: normalizeIntrusionRules(supplied.intrusion || DEFAULT_INTRUSION_RULES),
        vehicle_access: normalizeVehicleAccessRules(
          supplied.vehicle_access ||
          existing.vehicle_access ||
          DEFAULT_VEHICLE_ACCESS_RULES
        ),
      };
    } catch (error) {
      return res.status(400).json({ error: error.message });
    }
    const saved = await store.upsertDeviceRules(accountUserId, mac, rules);
    return res.json({ rules: saved });
  });

  app.get("/api/media/:userId/:alertId/:filename", requireAuth, requireUserAccount, async (req, res) => {
    const canAccessMedia = await store.canAccessAccount({
      viewerUserId: req.user.id,
      accountUserId: req.params.userId,
    });
    if (!canAccessMedia) {
      return res.status(403).json({ error: "You do not have access to this account's media" });
    }
    const safeAlert = path.basename(req.params.alertId);
    const safeFile = path.basename(req.params.filename);
    const target = path.join(config.mediaDir, req.params.userId, safeAlert, safeFile);
    if (!fs.existsSync(target)) {
      return res.status(404).json({ error: "Media file not found" });
    }
    return res.sendFile(target);
  });

  // --- INTERNAL CLOUD AI -> EXPRESS DB SERVER ENDPOINTS ---
  app.get("/api/internal/subscription/verify", requireInternalSecret, async (req, res) => {
    const userId = String(req.query.user_id || "");
    const macAddress = String(req.query.mac_address || "");
    if (!userId || !macAddress) {
      return res.status(400).json({ error: "user_id and mac_address required" });
    }
    const sub = await store.getSubscriptionStatus({ userId, macAddress });
    const devices = await store.getDevicesForUser(userId, macAddress);
    const device = devices[0] || null;
    return res.json({
      user_id: userId,
      mac_address: normalizeMac(macAddress),
      paid: sub.paid,
      status: sub.status,
      allowed_classes: sub.selected_classes,
      expires_at: sub.expires_at,
      device_configured: Boolean(device),
    });
  });

  app.post("/api/internal/notify-unpaid", requireInternalSecret, async (req, res) => {
    const { user_id, mac_address, reason = "Subscription unpaid or expired" } = req.body || {};
    if (!user_id) return res.status(400).json({ error: "user_id required" });
    const notif = await store.addNotification({
      userId: user_id,
      macAddress: mac_address,
      kind: "subscription_unpaid",
      title: "Subscription Payment Required",
      message: `${reason} (Device ${normalizeMac(mac_address)}). Detection paused until payment is completed.`,
      payload: { mac_address: normalizeMac(mac_address), reason },
      enqueuePush: pushService.enabled,
    });
    wsHub.publishToUser(user_id, "subscription_unpaid", notif);
    return res.status(201).json({ notification: notif });
  });

  app.post("/api/internal/cameras/sync", requireInternalSecret, async (req, res) => {
    const { user_id, mac_address, cameras = [] } = req.body || {};
    if (!user_id || !mac_address) {
      return res.status(400).json({ error: "user_id and mac_address required" });
    }
    const synced = await store.syncCameras({ userId: user_id, macAddress: mac_address, cameras });
    return res.json({ synced });
  });

  app.get("/api/internal/class-mappings", requireInternalSecret, async (_req, res) => {
    return res.json({ aliases: await store.listClassAliases() });
  });

  app.post("/api/internal/events", requireInternalSecret, async (req, res) => {
    try {
      const payload = req.body || {};
      if (!payload.user_id || !payload.alert_id) {
        return res.status(400).json({ error: "user_id and alert_id required" });
      }
      const saved = await store.saveThreatEvent(payload);
      const notif = await store.addNotification({
        userId: payload.user_id,
        macAddress: payload.mac_address,
        kind: "threat",
        title: `${String(payload.threat_class || "THREAT").toUpperCase()} on ${payload.camera_id}`,
        message: payload.overview || "Verified threat detected",
        payload: saved,
        enqueuePush: pushService.enabled,
        dedupeKey: `threat:${payload.alert_id}`,
      });
      wsHub.publishToUser(payload.user_id, "threat_alert", { ...saved, notification_id: notif.id });
      return res.status(201).json({ event: saved });
    } catch (err) {
      return res.status(500).json({ error: err.message });
    }
  });

  app.post(
    "/api/internal/events/:alertId/media",
    requireInternalSecret,
    upload.fields([
      { name: "snapshot", maxCount: 1 },
      { name: "crop", maxCount: 1 },
      { name: "video", maxCount: 1 },
    ]),
    async (req, res) => {
      try {
        const userId = String(req.body?.user_id || "");
        const alertId = path.basename(req.params.alertId);
        if (!userId) return res.status(400).json({ error: "user_id required" });

        const targetDir = path.join(config.mediaDir, userId, alertId);
        fs.mkdirSync(targetDir, { recursive: true });

        let snapshotUrl = null;
        let cropUrl = null;
        let videoUrl = null;

        const files = req.files || {};
        if (files.snapshot?.[0]) {
          const name = "snapshot.jpg";
          fs.writeFileSync(path.join(targetDir, name), files.snapshot[0].buffer);
          snapshotUrl = `/api/media/${encodeURIComponent(userId)}/${encodeURIComponent(alertId)}/${name}`;
        }
        if (files.crop?.[0]) {
          const name = "crop.jpg";
          fs.writeFileSync(path.join(targetDir, name), files.crop[0].buffer);
          cropUrl = `/api/media/${encodeURIComponent(userId)}/${encodeURIComponent(alertId)}/${name}`;
        }
        if (files.video?.[0]) {
          const name = "clip.mp4";
          fs.writeFileSync(path.join(targetDir, name), files.video[0].buffer);
          videoUrl = `/api/media/${encodeURIComponent(userId)}/${encodeURIComponent(alertId)}/${name}`;
        }

        const updated = await store.updateEventMedia({
          alertId,
          snapshotUrl,
          cropUrl,
          videoUrl,
        });
        wsHub.publishToUser(userId, "media_ready", {
          alert_id: alertId,
          snapshot_url: snapshotUrl,
          crop_url: cropUrl,
          video_url: videoUrl,
        });
        return res.json({ alert_id: alertId, snapshot_url: snapshotUrl, crop_url: cropUrl, video_url: videoUrl, updated });
      } catch (err) {
        return res.status(500).json({ error: err.message });
      }
    }
  );

  app.locals.attachWebSocket = (httpServer) => {
    wsHub.attachToHttpServer(httpServer, authenticateRequest);
  };
  app.locals.wsHub = wsHub;
  app.locals.processPendingPushes = () => pushService.processPending();
  app.locals.stopPushService = () => pushService.stop();

  return app;
}
