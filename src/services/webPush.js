import * as webPush from "web-push";

const MAX_DELIVERY_ATTEMPTS = 8;
const DELIVERY_BATCH_SIZE = 20;
const DELIVERY_INTERVAL_MS = 5000;
const LOCK_DURATION_MS = 60000;

const PUSH_ENDPOINT_HOSTS = new Set([
  "fcm.googleapis.com",
  "updates.push.services.mozilla.com",
  "push.services.mozilla.com",
  "web.push.apple.com",
]);

export function isAllowedPushEndpoint(endpoint) {
  let url;
  try {
    url = new URL(endpoint);
  } catch {
    return false;
  }
  const host = url.hostname.toLowerCase();
  return (
    url.protocol === "https:" &&
    !url.username &&
    !url.password &&
    !url.hash &&
    (!url.port || url.port === "443") &&
    (PUSH_ENDPOINT_HOSTS.has(host) || host.endsWith(".notify.windows.com"))
  );
}

export function validatePushSubscription(value) {
  const endpoint = typeof value?.endpoint === "string" ? value.endpoint.trim() : "";
  const p256dh = value?.keys?.p256dh;
  const auth = value?.keys?.auth;
  if (
    endpoint.length > 2048 ||
    !isAllowedPushEndpoint(endpoint) ||
    typeof p256dh !== "string" ||
    !/^[A-Za-z0-9_-]{20,256}$/.test(p256dh) ||
    typeof auth !== "string" ||
    !/^[A-Za-z0-9_-]{16,128}$/.test(auth)
  ) {
    throw new Error("A valid browser push subscription is required");
  }
  return { endpoint, p256dh, auth };
}

export class WebPushService {
  constructor({ store, config = {}, client = webPush, logger = console }) {
    this.store = store;
    this.client = client;
    this.logger = logger;
    this.timer = null;
    this.processing = false;
    this.enabled = Boolean(config.publicKey && config.privateKey && config.subject);
    const hasAnyKey = Boolean(config.publicKey || config.privateKey);
    if (hasAnyKey && !this.enabled) {
      throw new Error("WEB_PUSH_VAPID_PUBLIC_KEY, WEB_PUSH_VAPID_PRIVATE_KEY, and WEB_PUSH_VAPID_SUBJECT must all be configured");
    }
    if (this.enabled) {
      this.client.setVapidDetails(config.subject, config.publicKey, config.privateKey);
    }
  }

  start() {
    if (!this.enabled || this.timer) return;
    this.timer = setInterval(() => {
      this.processPending().catch((error) => {
        this.logger.error("Web Push queue processing failed:", error);
      });
    }, DELIVERY_INTERVAL_MS);
    this.timer.unref?.();
    this.processPending().catch((error) => {
      this.logger.error("Web Push queue processing failed:", error);
    });
  }

  stop() {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  async processPending() {
    if (!this.enabled || this.processing) return;
    this.processing = true;
    try {
      const jobs = await this.store.claimPushDeliveries({
        limit: DELIVERY_BATCH_SIZE,
        lockDurationMs: LOCK_DURATION_MS,
      });
      const results = await Promise.allSettled(jobs.map((job) => this.deliverJob(job)));
      results.forEach((result, index) => {
        if (result.status === "rejected") {
          this.logger.error(
            `Web Push queue job ${jobs[index].id} could not be updated:`,
            result.reason
          );
        }
      });
    } finally {
      this.processing = false;
    }
  }

  async deliverJob(job) {
    try {
      const canAccessAccount = await this.store.canAccessAccount({
        viewerUserId: job.user_id,
        accountUserId: job.account_user_id,
      });
      if (!canAccessAccount) {
        await this.store.markPushDeliveryDelivered(job.id);
        return;
      }
      const subscriptions = await this.store.getPushSubscriptionsForUser(job.user_id);
      const payload = JSON.stringify({
        notificationId: String(job.notification_id),
        kind: job.kind,
      });
      for (const subscription of subscriptions) {
        try {
          await this.client.sendNotification(
            {
              endpoint: subscription.endpoint,
              keys: { p256dh: subscription.p256dh, auth: subscription.auth },
            },
            payload,
            { TTL: 86400, urgency: "high" }
          );
        } catch (error) {
          const statusCode = Number(error.statusCode || error.status);
          if (statusCode === 404 || statusCode === 410) {
            await this.store.deletePushSubscription(job.user_id, subscription.endpoint);
            continue;
          }
          throw error;
        }
      }
      await this.store.markPushDeliveryDelivered(job.id);
    } catch (error) {
      const attempt = Number(job.attempts || 0) + 1;
      const delayMs = Math.min(30000 * (2 ** Math.max(0, attempt - 1)), 3600000);
      const statusCode = Number(error.statusCode || error.status) || "network";
      await this.store.retryPushDelivery({
        id: job.id,
        error: `Push delivery failed (${statusCode})`,
        delayMs,
        maxAttempts: MAX_DELIVERY_ATTEMPTS,
      });
      this.logger.error(
        `Web Push delivery ${job.id} failed on attempt ${attempt}/${MAX_DELIVERY_ATTEMPTS} (status ${statusCode}).`
      );
    }
  }
}
