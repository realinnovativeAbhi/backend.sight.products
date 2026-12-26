import path from "node:path";
import { fileURLToPath } from "node:url";

const backendDir = path.dirname(fileURLToPath(import.meta.url));

export const ONE_YEAR_MS = 365 * 24 * 60 * 60 * 1000;
export const THIRTY_DAYS_MS = 30 * 24 * 60 * 60 * 1000;

const INITIAL_CLASS_PRICING_INR = {
  vehicle_access: 499,
  intrusion: 499,
  person: 199,
  face_recognition: 399,
  knife: 299,
  pistol: 349,
  rifle: 349,
  gun: 349,
  weapon: 349,
  granade: 349,
  scissors: 199,
  violence: 399,
  fire: 299,
  smoke: 249,
  accident: 299,
  crowd: 249,
};

const SERVICE_INFERENCE_CLASSES = {
  person: "crowd",
};

const SERVICE_DISPLAY_NAMES = {
  vehicle_access: "Truck Entry & Exit",
};

function formatServiceName(serviceId) {
  return serviceId
    .split("_")
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(" ");
}

export const DEFAULT_SERVICE_CATALOG = Object.entries(INITIAL_CLASS_PRICING_INR).map(
  ([serviceId, monthlyInr]) => ({
    service_id: serviceId,
    display_name: SERVICE_DISPLAY_NAMES[serviceId] || formatServiceName(serviceId),
    inference_class: SERVICE_INFERENCE_CLASSES[serviceId] || serviceId,
    monthly_price_paise: monthlyInr * 100,
    currency: "INR",
    enabled_for_new: true,
    catalog_version: 1,
  })
);

export const CLASS_PRICING_INR = Object.fromEntries(
  DEFAULT_SERVICE_CATALOG.map((service) => [
    service.service_id,
    service.monthly_price_paise / 100,
  ])
);

export const USE_CASE_PRESETS = {
  vehicle_intrusion_gate: {
    label: "Vehicle Entry/Exit (Truck) & Perimeter Intrusion",
    classes: ["vehicle_access", "intrusion", "face_recognition"],
  },
  perimeter_security: {
    label: "Full Perimeter & Weapon Security",
    classes: ["vehicle_access", "intrusion", "knife", "pistol", "gun", "violence"],
  },
  industrial_safety: {
    label: "Industrial Fire, Smoke & Accident Monitoring",
    classes: ["fire", "smoke", "accident", "crowd", "intrusion"],
  },
  custom: {
    label: "Custom Class Selection",
    classes: [],
  },
};

export function loadBackendConfig() {
  return {
    port: Number(process.env.BACKEND_PORT || 3000),
    host: process.env.BACKEND_HOST || "0.0.0.0",
    publicBaseUrl: (process.env.BACKEND_PUBLIC_URL || "http://127.0.0.1:3000").replace(/\/$/, ""),
    dashboardOrigins: (process.env.DASHBOARD_ORIGINS || "")
      .split(",")
      .map((origin) => origin.trim())
      .filter(Boolean),
    cloudAiUrl: (process.env.CLOUD_AI_URL || "http://127.0.0.1:8000").replace(/\/$/, ""),
    internalSecret: process.env.INTERNAL_API_SECRET || "",
    cookieSecret: process.env.COOKIE_SECRET || "",
    cookieSecure: process.env.COOKIE_SECURE === "true",
    webPush: {
      publicKey: process.env.WEB_PUSH_VAPID_PUBLIC_KEY || "",
      privateKey: process.env.WEB_PUSH_VAPID_PRIVATE_KEY || "",
      subject: process.env.WEB_PUSH_VAPID_SUBJECT || "",
    },
    cloudTokenSecret: process.env.CLOUD_TOKEN_SECRET || "",
    cloudTokenTtlSeconds: Number(process.env.CLOUD_TOKEN_TTL_SECONDS || 300),
    adminBootstrapEmail: (process.env.ADMIN_BOOTSTRAP_EMAIL || "").trim().toLowerCase(),
    adminBootstrapKey: process.env.ADMIN_BOOTSTRAP_KEY || "",
    mediaDir: path.resolve(
      process.env.BACKEND_MEDIA_DIR || path.join(backendDir, "..", "media")
    ),
    postgres: {
      connectionString: process.env.DATABASE_URL || "",
      host: process.env.POSTGRES_HOST || "",
      port: Number(process.env.POSTGRES_PORT || 5432),
      user: process.env.POSTGRES_USER || "",
      password: process.env.POSTGRES_PASSWORD || "",
      database: process.env.POSTGRES_DATABASE || "defaultdb",
      sslCaBase64: process.env.POSTGRES_SSL_CA_BASE64 || "",
      sslEnabled: process.env.POSTGRES_SSL !== "false",
    },
    razorpay: {
      keyId: process.env.RAZORPAY_KEY_ID || "",
      keySecret: process.env.RAZORPAY_KEY_SECRET || "",
      webhookSecret: process.env.RAZORPAY_WEBHOOK_SECRET || "",
      currency: process.env.RAZORPAY_CURRENCY || "INR",
    },
  };
}
