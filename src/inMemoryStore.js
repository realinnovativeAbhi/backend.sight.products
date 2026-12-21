import crypto from "node:crypto";
import { THIRTY_DAYS_MS } from "./config.js";

export function normalizeMac(mac) {
  const hex = String(mac || "")
    .replace(/[^a-fA-F0-9]/g, "")
    .toUpperCase();
  if (hex.length === 12) {
    return hex.match(/.{2}/g).join(":");
  }
  return String(mac || "").trim().toUpperCase();
}

export function parseJsonSafe(val, fallback) {
  if (val == null) return fallback;
  if (typeof val === "object") return val;
  try {
    return JSON.parse(val);
  } catch {
    return fallback;
  }
}

export class InMemoryStore {
  constructor() {
    this.users = new Map();
    this.accountBeneficiaries = new Map();
    this.sessions = new Map();
    this.devices = new Map();
    this.subscriptions = new Map();
    this.payments = new Map();
    this.recurringPlans = new Map();
    this.subscriptionChanges = new Map();
    this.recurringTransactions = new Map();
    this.cameras = new Map();
    this.events = [];
    this.notifications = [];
    this.pushSubscriptions = new Map();
    this.pushDeliveryJobs = [];
    this.rules = new Map();
    this._notifSeq = 1;
    this._pushJobSeq = 1;
  }

  async init() {}
  async close() {}

  async createUser({
    email,
    name,
    passwordHash,
    phone = null,
    companyName = null,
    organization = "",
    place = "",
    role = "customer",
  }) {
    const lower = email.toLowerCase();
    for (const u of this.users.values()) {
      if (u.email === lower) throw new Error("Email already registered");
    }
    const id = crypto.randomUUID();
    const user = {
      id,
      email: lower,
      name,
      phone,
      company_name: companyName,
      organization,
      place,
      role,
      password_hash: passwordHash,
      created_at: new Date().toISOString(),
    };
    this.users.set(id, user);
    return {
      id,
      email: lower,
      name,
      phone,
      company_name: companyName,
      organization,
      place,
      role,
      created_at: user.created_at,
    };
  }

  async getUserByEmail(email) {
    const lower = email.toLowerCase();
    for (const u of this.users.values()) {
      if (u.email === lower) return u;
    }
    return null;
  }

  async getUserById(id) {
    const u = this.users.get(id);
    if (!u) return null;
    return {
      id: u.id,
      email: u.email,
      name: u.name,
      phone: u.phone,
      company_name: u.company_name,
      organization: u.organization || "",
      place: u.place || "",
      role: u.role,
      created_at: u.created_at,
    };
  }

  async updateUserProfile({ userId, name, phone, companyName, organization, place }) {
    const user = this.users.get(userId);
    if (!user) return null;
    Object.assign(user, { name, phone, company_name: companyName, organization, place });
    return {
      id: user.id,
      email: user.email,
      name: user.name,
      phone: user.phone,
      company_name: user.company_name,
      organization: user.organization,
      place: user.place,
      role: user.role,
      created_at: user.created_at,
    };
  }

  async listAccessibleAccounts(userId) {
    const user = this.users.get(userId);
    if (!user || user.role === "admin") return [];
    const accounts = [{
      id: user.id,
      email: user.email,
      name: user.name,
      is_owner: true,
    }];
    for (const [key] of this.accountBeneficiaries) {
      const [accountUserId, beneficiaryUserId] = key.split("::");
      if (beneficiaryUserId !== userId) continue;
      const owner = this.users.get(accountUserId);
      if (owner && owner.role !== "admin") {
        accounts.push({
          id: owner.id,
          email: owner.email,
          name: owner.name,
          is_owner: false,
        });
      }
    }
    return accounts.sort((a, b) => Number(b.is_owner) - Number(a.is_owner) || a.email.localeCompare(b.email));
  }

  async canAccessAccount({ viewerUserId, accountUserId }) {
    if (viewerUserId === accountUserId) {
      const viewer = this.users.get(viewerUserId);
      return Boolean(viewer && viewer.role !== "admin");
    }
    const viewer = this.users.get(viewerUserId);
    const owner = this.users.get(accountUserId);
    return Boolean(
      viewer &&
      viewer.role !== "admin" &&
      owner &&
      owner.role !== "admin" &&
      this.accountBeneficiaries.has(`${accountUserId}::${viewerUserId}`)
    );
  }

  async listAccountBeneficiaries(accountUserId) {
    const members = [];
    for (const [key, membership] of this.accountBeneficiaries) {
      if (key.split("::")[0] !== accountUserId) continue;
      const beneficiary = this.users.get(membership.beneficiary_user_id);
      if (beneficiary) {
        members.push({
          id: beneficiary.id,
          email: beneficiary.email,
          name: beneficiary.name,
          created_at: membership.created_at,
        });
      }
    }
    return members.sort((a, b) => a.email.localeCompare(b.email));
  }

  async addAccountBeneficiary({ accountUserId, beneficiaryUserId }) {
    const key = `${accountUserId}::${beneficiaryUserId}`;
    const account = this.users.get(accountUserId);
    const beneficiary = this.users.get(beneficiaryUserId);
    if (
      !account || account.role === "admin" ||
      !beneficiary || beneficiary.role === "admin" ||
      accountUserId === beneficiaryUserId ||
      this.accountBeneficiaries.has(key)
    ) {
      return null;
    }
    const membership = {
      account_user_id: accountUserId,
      beneficiary_user_id: beneficiaryUserId,
      created_at: new Date().toISOString(),
    };
    this.accountBeneficiaries.set(key, membership);
    return membership;
  }

  async removeAccountBeneficiary({ accountUserId, beneficiaryUserId }) {
    return this.accountBeneficiaries.delete(`${accountUserId}::${beneficiaryUserId}`);
  }

  async createSession({ userId, tokenHash, deviceType = "web", macAddress = null, expiresAt }) {
    const id = crypto.randomUUID();
    const s = {
      id,
      user_id: userId,
      token_hash: tokenHash,
      device_type: deviceType,
      mac_address: macAddress ? normalizeMac(macAddress) : null,
      expires_at: new Date(expiresAt),
    };
    this.sessions.set(tokenHash, s);
    return s;
  }

  async getSessionWithUser(tokenHash) {
    const s = this.sessions.get(tokenHash);
    if (!s || s.expires_at.getTime() <= Date.now()) return null;
    const u = await this.getUserById(s.user_id);
    if (!u) return null;
    return { session: s, user: u };
  }

  async deleteSession(tokenHash) {
    this.sessions.delete(tokenHash);
  }

  async upsertDeviceConfig(payload) {
    const normMac = normalizeMac(payload.macAddress);
    const key = `${payload.userId}::${normMac}`;
    const existing = this.devices.get(key);
    const record = {
      user_id: payload.userId,
      mac_address: normMac,
      device_name: payload.deviceName || "Edge NVR",
      use_case: payload.useCase || "vehicle_intrusion_gate",
      requested_classes: payload.requestedClasses || [],
      max_cameras: Number(payload.maxCameras) || 9,
      nvr_ip: payload.nvrIp || "",
      nvr_port: Number(payload.nvrPort) || 80,
      nvr_username: payload.nvrUsername || "",
      nvr_password: payload.nvrPassword || existing?.nvr_password || "",
      nvr_type: payload.nvrType || "",
      subnet: payload.subnet || "",
      updated_at: new Date().toISOString(),
    };
    this.devices.set(key, record);
    return { ...record, nvr_password: undefined };
  }

  async getDevicesForUser(userId, macAddress = null) {
    const norm = macAddress ? normalizeMac(macAddress) : null;
    const out = [];
    for (const d of this.devices.values()) {
      if (d.user_id === userId && (!norm || d.mac_address === norm)) {
        out.push({ ...d, nvr_password: undefined });
      }
    }
    return out;
  }

  async updateDevicePlan({ userId, macAddress, requestedClasses, cameraCount }) {
    const device = this.devices.get(`${userId}::${normalizeMac(macAddress)}`);
    if (!device) return null;
    device.requested_classes = requestedClasses;
    device.max_cameras = cameraCount;
    device.updated_at = new Date().toISOString();
    return { ...device, nvr_password: undefined };
  }

  async updateDeviceHeartbeat(userId, macAddress) {
    const device = this.devices.get(`${userId}::${normalizeMac(macAddress)}`);
    if (!device) return false;
    device.status = "online";
    device.last_seen_at = new Date().toISOString();
    return true;
  }

  async createCloudContainer({ id, name, baseUrl, cameraCapacity }) {
    const container = {
      id,
      name,
      base_url: baseUrl.replace(/\/$/, ""),
      camera_capacity: cameraCapacity,
      assigned_cameras: 0,
      enabled: true,
      health_status: "healthy",
    };
    if (!this.cloudContainers) this.cloudContainers = new Map();
    this.cloudContainers.set(container.id, container);
    return container;
  }

  async listCloudContainers() {
    return this.cloudContainers ? [...this.cloudContainers.values()] : [];
  }

  async setCloudContainerHealth(containerId, healthStatus) {
    const container = this.cloudContainers?.get(containerId);
    if (container) container.health_status = healthStatus;
  }

  async allocateCloudContainer({ userId, macAddress, cameraCount }) {
    const normMac = normalizeMac(macAddress);
    const containers = await this.listCloudContainers();
    if (!this.cloudAssignments) this.cloudAssignments = new Map();
    for (const container of containers) {
      container.assigned_cameras = 0;
    }
    for (const [key, assignment] of this.cloudAssignments) {
      const [assignedUser, assignedMac] = key.split("::");
      const subscription = this.subscriptions.get(`${assignedUser}::${assignedMac}`);
      const active = subscription?.status === "active" &&
        subscription.expires_at && new Date(subscription.expires_at) > new Date();
      const assignedContainer = this.cloudContainers.get(assignment.container_id);
      if (active && assignedContainer) {
        assignedContainer.assigned_cameras += assignment.camera_count;
      }
    }
    const existing = this.cloudAssignments?.get(`${userId}::${normMac}`);
    const candidates = containers.filter((container) => {
      const current = container.assigned_cameras || 0;
      const released = existing?.container_id === container.id ? existing.camera_count : 0;
      return container.enabled && container.health_status === "healthy" &&
        container.camera_capacity - current + released >= cameraCount;
    });
    candidates.sort((a, b) =>
      a.camera_capacity - a.assigned_cameras - cameraCount -
      (b.camera_capacity - b.assigned_cameras - cameraCount)
    );
    const selected = candidates[0];
    if (!selected) return null;
    if (existing) {
      const previous = this.cloudContainers.get(existing.container_id);
      if (previous) previous.assigned_cameras -= existing.camera_count;
    }
    this.cloudAssignments.set(`${userId}::${normMac}`, {
      container_id: selected.id,
      camera_count: cameraCount,
    });
    selected.assigned_cameras += cameraCount;
    return selected;
  }

  async listAdminCustomers() {
    return [...this.users.values()]
      .filter((user) => user.role === "customer")
      .flatMap((user) => {
        const devices = [...this.devices.values()].filter((device) => device.user_id === user.id);
        return (devices.length ? devices : [null]).map((device) => {
          const subscription = device
            ? this.subscriptions.get(`${user.id}::${device.mac_address}`)
            : null;
          const active = subscription?.status === "active" &&
            subscription.expires_at && new Date(subscription.expires_at) > new Date();
          return {
            id: user.id,
            email: user.email,
            name: user.name,
            phone: user.phone,
            company_name: user.company_name,
            organization: user.organization || "",
            place: user.place || "",
            mac_address: device?.mac_address || null,
            device_name: device?.device_name || null,
            max_cameras: device?.max_cameras || 0,
            device_status:
              device?.last_seen_at &&
              Date.now() - new Date(device.last_seen_at).getTime() < 3 * 60 * 1000
                ? "online"
                : "offline",
            last_seen_at: device?.last_seen_at || null,
            subscription_status: active ? "active" : subscription?.status || "unpaid",
            expires_at: subscription?.expires_at || null,
            selected_classes: subscription?.selected_classes || [],
          };
        });
      });
  }

  async setUserRole(userId, role) {
    const user = this.users.get(userId);
    if (user) user.role = role;
  }

  async setUserRoleByEmail(email, role) {
    const user = [...this.users.values()].find((item) => item.email === email.toLowerCase());
    if (user) user.role = role;
  }

  async createPaymentOrder({ userId, macAddress, orderId, amountPaise, currency, selectedClasses }) {
    const normMac = normalizeMac(macAddress);
    this.payments.set(orderId, {
      user_id: userId,
      mac_address: normMac,
      razorpay_order_id: orderId,
      amount_paise: amountPaise,
      currency,
      selected_classes: selectedClasses,
      status: "created",
    });
    const subKey = `${userId}::${normMac}`;
    const existing = this.subscriptions.get(subKey);
    if (!existing || existing.status !== "active" || new Date(existing.expires_at).getTime() <= Date.now()) {
      this.subscriptions.set(subKey, {
        user_id: userId,
        mac_address: normMac,
        selected_classes: selectedClasses,
        amount_paise: amountPaise,
        currency,
        status: "pending",
        razorpay_order_id: orderId,
        expires_at: null,
      });
    }
  }

  async getRecurringPlan({ amountPaise, keyId }) {
    return this.recurringPlans.get(`${keyId}::${amountPaise}`) || null;
  }

  async saveRecurringPlan({ amountPaise, planId, keyId }) {
    const key = `${keyId}::${amountPaise}`;
    if (!this.recurringPlans.has(key)) this.recurringPlans.set(key, planId);
    return this.recurringPlans.get(key);
  }

  async saveSubscriptionChange(change) {
    const normMac = normalizeMac(change.macAddress);
    const subKey = `${change.userId}::${normMac}`;
    const existing = this.subscriptions.get(subKey);
    const record = {
      ...change,
      user_id: change.userId,
      mac_address: normMac,
      previous_subscription_id: change.previousSubscriptionId,
      new_subscription_id: change.newSubscriptionId,
      new_plan_id: change.newPlanId,
      desired_classes: [...change.desiredClasses],
      added_classes: [...change.addedClasses],
      removed_classes: [...change.removedClasses],
      proration_order_id: change.prorationOrderId,
      proration_amount_paise: change.prorationAmountPaise,
      monthly_amount_paise: change.monthlyAmountPaise,
      initial_purchase: change.initialPurchase,
      effective_at: change.effectiveAt,
      proration_status: change.prorationOrderId ? "created" : "not_required",
      mandate_status: "created",
      status: "pending",
      created_at: new Date().toISOString(),
    };
    this.subscriptionChanges.set(change.id, record);
    const subscription = {
      ...(existing || {
        user_id: change.userId,
        mac_address: normMac,
        selected_classes: [],
        status: "pending",
        amount_paise: change.monthlyAmountPaise,
        currency: "INR",
        expires_at: null,
      }),
      desired_classes: [...change.desiredClasses],
      updated_at: new Date().toISOString(),
    };
    if (!change.preservePendingSubscription) {
      Object.assign(subscription, {
        pending_subscription_id: change.newSubscriptionId,
        pending_plan_id: change.newPlanId,
        pending_classes: [...change.desiredClasses],
        mandate_status: "authorization_pending",
      });
    }
    this.subscriptions.set(subKey, subscription);
    if (change.classAddonPayment) {
      this.payments.set(change.classAddonPayment.orderId, {
        user_id: change.userId,
        mac_address: normMac,
        razorpay_order_id: change.classAddonPayment.orderId,
        amount_paise: change.classAddonPayment.amountPaise,
        currency: change.classAddonPayment.currency,
        selected_classes: [...change.classAddonPayment.selectedClasses],
        subscription_change_id: change.id,
        kind: "class_addon",
        status: "created",
      });
    }
  }

  async createClassAddonPayment({
    userId, macAddress, orderId, amountPaise, currency, selectedClasses, changeId,
  }) {
    this.payments.set(orderId, {
      user_id: userId,
      mac_address: normalizeMac(macAddress),
      razorpay_order_id: orderId,
      amount_paise: amountPaise,
      currency,
      selected_classes: [...selectedClasses],
      subscription_change_id: changeId,
      kind: "class_addon",
      status: "created",
    });
  }

  async getSubscriptionChange(changeId) {
    return this.subscriptionChanges.get(changeId) || null;
  }

  async getSubscriptionChangeBySubscriptionId(subscriptionId) {
    return [...this.subscriptionChanges.values()]
      .find((item) => item.new_subscription_id === subscriptionId) || null;
  }

  async getPendingSubscriptionChange(userId, macAddress) {
    const normMac = normalizeMac(macAddress);
    return [...this.subscriptionChanges.values()]
      .filter((change) =>
        change.user_id === userId &&
        change.mac_address === normMac &&
        change.status === "pending"
      )
      .sort((a, b) => new Date(b.created_at) - new Date(a.created_at))[0] || null;
  }

  async getPaymentByOrderId(orderId) {
    return this.payments.get(orderId) || null;
  }

  async markClassAddonCaptured({ orderId, paymentId, signature, rawPayload }) {
    const payment = this.payments.get(orderId);
    if (!payment || payment.kind !== "class_addon") return null;
    const change = this.subscriptionChanges.get(payment.subscription_change_id);
    if (!change) return null;
    if (payment.status === "captured") {
      return payment.razorpay_payment_id === paymentId
        ? {
            user_id: payment.user_id,
            mac_address: payment.mac_address,
            added_classes: payment.selected_classes,
          }
        : null;
    }
    payment.status = "captured";
    payment.razorpay_payment_id = paymentId;
    payment.razorpay_signature = signature;
    payment.verified_via = "server_hmac";
    payment.raw_payload = rawPayload;
    change.proration_status = "captured";
    const subKey = `${payment.user_id}::${payment.mac_address}`;
    const subscription = this.subscriptions.get(subKey);
    if (change.initial_purchase) {
      Object.assign(subscription, {
        selected_classes: [...payment.selected_classes],
        desired_classes: [...payment.selected_classes],
        status: "active",
        amount_paise: change.monthly_amount_paise,
        paid_at: new Date().toISOString(),
        period_started_at: new Date().toISOString(),
        expires_at: new Date(change.effective_at).toISOString(),
      });
    } else if (subscription && subscription.expires_at && new Date(subscription.expires_at) > new Date()) {
      subscription.selected_classes = [...new Set([
        ...(subscription.selected_classes || []),
        ...payment.selected_classes,
      ])];
      subscription.status = "active";
    }
    return {
      user_id: payment.user_id,
      mac_address: payment.mac_address,
      added_classes: payment.selected_classes,
    };
  }

  async markClassAddonFailed({ orderId, paymentId = null, rawPayload = null }) {
    const payment = this.payments.get(orderId);
    if (!payment || payment.kind !== "class_addon") return null;
    payment.status = "failed";
    payment.razorpay_payment_id = paymentId;
    payment.raw_payload = rawPayload;
    return {
      order_id: orderId,
      user_id: payment.user_id,
      mac_address: payment.mac_address,
    };
  }

  async updateRecurringSubscriptionStatus(subscriptionId, status) {
    const subscription = [...this.subscriptions.values()].find((item) =>
      item.razorpay_subscription_id === subscriptionId ||
      item.pending_subscription_id === subscriptionId);
    if (subscription) subscription.mandate_status = status;
  }

  async authorizeSubscriptionChange({ changeId, paymentId, signature, rawPayload }) {
    const change = this.subscriptionChanges.get(changeId);
    if (!change || !["pending", "authorized"].includes(change.status)) return null;
    if (change.status === "authorized") {
      return {
        user_id: change.user_id,
        mac_address: change.mac_address,
        previous_subscription_id: change.previous_subscription_id,
        new_subscription_id: change.new_subscription_id,
      };
    }
    if (change.proration_status === "created") {
      throw new Error("Complete the class-addition payment before authorizing recurring billing");
    }
    change.mandate_status = "authorized";
    change.status = "authorized";
    const sub = this.subscriptions.get(`${change.user_id}::${change.mac_address}`);
    Object.assign(sub, {
      pending_subscription_id: change.new_subscription_id,
      pending_plan_id: change.new_plan_id,
      pending_classes: [...change.desired_classes],
      desired_classes: [...change.desired_classes],
      mandate_status: "replacement_authorized",
    });
    this.recurringTransactions.set(paymentId, {
      payment_id: paymentId,
      subscription_id: change.new_subscription_id,
      kind: "mandate_authorization",
      status: "authorized",
      signature,
      raw_payload: rawPayload,
    });
    return {
      user_id: change.user_id,
      mac_address: change.mac_address,
      previous_subscription_id: change.previous_subscription_id,
      new_subscription_id: change.new_subscription_id,
    };
  }

  async activateRecurringCycle({
    subscriptionId, paymentId, invoiceId = null, amountPaise,
    currency = "INR", currentStart, currentEnd, rawPayload,
  }) {
    const entry = [...this.subscriptions.entries()].find(([, sub]) =>
      sub.razorpay_subscription_id === subscriptionId ||
      sub.pending_subscription_id === subscriptionId);
    if (!entry) return null;
    const [subKey, sub] = entry;
    const isPendingSubscription = sub.pending_subscription_id === subscriptionId;
    const change = isPendingSubscription
      ? [...this.subscriptionChanges.values()].find((item) => item.new_subscription_id === subscriptionId)
      : null;
    const activeClasses = isPendingSubscription
      ? [...(change?.desired_classes || sub.pending_classes || [])]
      : [...(sub.selected_classes || [])];
    Object.assign(sub, {
      selected_classes: activeClasses,
      desired_classes: activeClasses,
      status: "active",
      mandate_status: "active",
      amount_paise: amountPaise,
      currency,
      razorpay_subscription_id: subscriptionId,
      razorpay_plan_id: isPendingSubscription ? sub.pending_plan_id : sub.razorpay_plan_id,
      pending_subscription_id: null,
      pending_plan_id: null,
      pending_classes: null,
      paid_at: new Date().toISOString(),
      period_started_at: currentStart,
      expires_at: currentEnd,
    });
    if (change) change.status = "active";
    this.recurringTransactions.set(paymentId, {
      payment_id: paymentId,
      subscription_id: subscriptionId,
      invoice_id: invoiceId,
      amount_paise: amountPaise,
      currency,
      kind: "recurring_charge",
      status: "captured",
      raw_payload: rawPayload,
    });
    return {
      user_id: sub.user_id,
      mac_address: sub.mac_address,
      selected_classes: activeClasses,
      expires_at: currentEnd,
      is_pending_subscription: isPendingSubscription,
    };
  }

  async markPaymentCapturedAndActivate({
    orderId,
    paymentId,
    signature = null,
    verifiedVia = "webhook",
    paidAt = new Date(),
    expiresAt = new Date(Date.now() + THIRTY_DAYS_MS),
  }) {
    const p = this.payments.get(orderId);
    if (!p) return null;
    p.status = "captured";
    p.razorpay_payment_id = paymentId;
    p.razorpay_signature = signature;
    p.verified_via = verifiedVia;

    const subKey = `${p.user_id}::${p.mac_address}`;
    const existing = this.subscriptions.get(subKey) || {};
    Object.assign(existing, {
      user_id: p.user_id,
      mac_address: p.mac_address,
      selected_classes: p.selected_classes,
      desired_classes: p.selected_classes,
      amount_paise: p.amount_paise,
      currency: p.currency,
      status: "active",
      razorpay_order_id: orderId,
      razorpay_payment_id: paymentId,
      paid_at: new Date(paidAt).toISOString(),
      period_started_at: new Date(paidAt).toISOString(),
      expires_at: new Date(expiresAt).toISOString(),
    });
    this.subscriptions.set(subKey, existing);
    return {
      user_id: p.user_id,
      mac_address: p.mac_address,
      order_id: orderId,
      payment_id: paymentId,
      selected_classes: p.selected_classes,
      expires_at: expiresAt,
    };
  }

  async markPaymentFailed({ orderId, paymentId = null, status = "failed" }) {
    const p = this.payments.get(orderId);
    if (!p) return null;
    p.status = status;
    p.razorpay_payment_id = paymentId;
    const subKey = `${p.user_id}::${p.mac_address}`;
    const sub = this.subscriptions.get(subKey);
    if (sub && sub.razorpay_order_id === orderId) {
      sub.status = "unpaid";
    }
    return { user_id: p.user_id, mac_address: p.mac_address };
  }

  async getSubscriptionStatus({ userId, macAddress = null }) {
    const normMac = macAddress ? normalizeMac(macAddress) : null;
    let sub = null;
    if (normMac) {
      sub = this.subscriptions.get(`${userId}::${normMac}`) || null;
    } else {
      for (const s of this.subscriptions.values()) {
        if (s.user_id === userId) {
          sub = s;
          break;
        }
      }
    }
    if (!sub) {
      return {
        paid: false,
        allowed_to_start: false,
        status: "unpaid",
        selected_classes: [],
        desired_classes: [],
        pending_classes: [],
        mandate_status: "inactive",
        expires_at: null,
      };
    }
    const isActive = sub.status === "active" && sub.expires_at && new Date(sub.expires_at).getTime() > Date.now();
    return {
      ...sub,
      selected_classes: sub.selected_classes || [],
      desired_classes: sub.desired_classes || [],
      pending_classes: sub.pending_classes || [],
      paid: isActive,
      allowed_to_start: isActive,
      status: isActive ? "active" : sub.status === "active" ? "expired" : sub.status,
    };
  }

  async syncCameras({ userId, macAddress, cameras }) {
    const normMac = normalizeMac(macAddress);
    for (const c of cameras) {
      const key = `${userId}::${normMac}::${c.camera_id}`;
      const existing = this.cameras.get(key);
      this.cameras.set(key, {
        user_id: userId,
        mac_address: normMac,
        camera_id: c.camera_id,
        name: existing && existing.name !== existing.camera_id
          ? existing.name
          : c.name || c.camera_id,
        stream_url: c.stream_url || "",
      });
    }
    return cameras.length;
  }

  async getCamerasForUser(userId, macAddress = null) {
    const normalizedMac = macAddress ? normalizeMac(macAddress) : null;
    return [...this.cameras.values()].filter((camera) =>
      camera.user_id === userId &&
      (!normalizedMac || camera.mac_address === normalizedMac)
    );
  }

  async updateCameraName({ userId, macAddress, cameraId, name }) {
    const camera = this.cameras.get(
      `${userId}::${normalizeMac(macAddress)}::${cameraId}`
    );
    if (!camera) return null;
    camera.name = name;
    camera.updated_at = new Date().toISOString();
    return camera;
  }

  async saveThreatEvent(ev) {
    const createdAt = ev.timestamp ? new Date(Number(ev.timestamp) * 1000) : new Date();
    const record = {
      ...ev,
      mac_address: normalizeMac(ev.mac_address),
      faces: ev.faces || [],
      created_at: createdAt.toISOString(),
    };
    const idx = this.events.findIndex((e) => e.alert_id === ev.alert_id);
    if (idx >= 0) this.events[idx] = { ...this.events[idx], ...record };
    else this.events.unshift(record);
    return record;
  }

  async updateEventMedia({ alertId, snapshotUrl = null, cropUrl = null, videoUrl = null }) {
    const ev = this.events.find((e) => e.alert_id === alertId);
    if (!ev) return null;
    if (snapshotUrl) ev.snapshot_url = snapshotUrl;
    if (cropUrl) ev.crop_url = cropUrl;
    if (videoUrl) ev.video_url = videoUrl;
    return ev;
  }

  async getEventsForUser(userId, { days = 30, macAddress = null, threatClass = null, limit = 500 } = {}) {
    const cutoff = Date.now() - (Number(days) || 30) * 86400 * 1000;
    const normMac = macAddress ? normalizeMac(macAddress) : null;
    return this.events
      .filter(
        (e) =>
          e.user_id === userId &&
          new Date(e.created_at).getTime() >= cutoff &&
          (!normMac || e.mac_address === normMac) &&
          (!threatClass || e.threat_class === threatClass)
      )
      .slice(0, Number(limit) || 500);
  }

  async addNotification({
    userId,
    macAddress = null,
    kind,
    title,
    message,
    payload = {},
    enqueuePush = false,
    dedupeKey = null,
  }) {
    const pushRecipients = [
      ...new Set([
        userId,
        ...[...this.accountBeneficiaries.values()]
          .filter((membership) => membership.account_user_id === userId)
          .map((membership) => membership.beneficiary_user_id),
      ]),
    ];
    if (dedupeKey) {
      const existing = this.notifications.find(
        (item) => item.user_id === userId && item.dedupe_key === dedupeKey
      );
      if (existing) {
        if (enqueuePush) {
          for (const recipientId of pushRecipients) {
            if (this.pushDeliveryJobs.some(
              (job) => job.notification_id === existing.id && job.user_id === recipientId
            )) continue;
            this.pushDeliveryJobs.push({
              id: this._pushJobSeq++,
              notification_id: existing.id,
              user_id: recipientId,
              account_user_id: userId,
              kind,
              attempts: 0,
              next_attempt_at: Date.now(),
              locked_until: null,
              delivered_at: null,
              failed_at: null,
            });
          }
        }
        const { dedupe_key, ...notification } = existing;
        return notification;
      }
    }
    const item = {
      id: this._notifSeq++,
      user_id: userId,
      mac_address: macAddress ? normalizeMac(macAddress) : null,
      kind,
      title,
      message,
      payload,
      dedupe_key: dedupeKey,
      is_read: false,
      created_at: new Date().toISOString(),
    };
    this.notifications.unshift(item);
    if (enqueuePush) {
      for (const recipientId of pushRecipients) {
        this.pushDeliveryJobs.push({
          id: this._pushJobSeq++,
          notification_id: item.id,
          user_id: recipientId,
          account_user_id: userId,
          kind,
          attempts: 0,
          next_attempt_at: Date.now(),
          locked_until: null,
          delivered_at: null,
          failed_at: null,
        });
      }
    }
    const { dedupe_key, ...notification } = item;
    return notification;
  }

  async getNotificationsForUser(userId, limit = 100) {
    return this.notifications
      .filter((n) => n.user_id === userId)
      .slice(0, Number(limit) || 100)
      .map(({ dedupe_key, ...notification }) => notification);
  }

  async markNotificationsRead(userId) {
    for (const n of this.notifications) {
      if (n.user_id === userId) n.is_read = true;
    }
  }

  async savePushSubscription({ userId, endpoint, p256dh, auth }) {
    this.pushSubscriptions.set(endpoint, { user_id: userId, endpoint, p256dh, auth });
  }

  async deletePushSubscription(userId, endpoint) {
    const subscription = this.pushSubscriptions.get(endpoint);
    if (!subscription || subscription.user_id !== userId) return false;
    return this.pushSubscriptions.delete(endpoint);
  }

  async getPushSubscriptionsForUser(userId) {
    return [...this.pushSubscriptions.values()].filter(
      (subscription) => subscription.user_id === userId
    );
  }

  async claimPushDeliveries({ limit = 20, lockDurationMs = 60000 } = {}) {
    const now = Date.now();
    const jobs = this.pushDeliveryJobs
      .filter(
        (job) =>
          !job.delivered_at &&
          !job.failed_at &&
          job.next_attempt_at <= now &&
          (!job.locked_until || job.locked_until <= now)
      )
      .sort((left, right) => left.next_attempt_at - right.next_attempt_at)
      .slice(0, Math.max(1, Math.min(100, Number(limit) || 20)));
    for (const job of jobs) job.locked_until = now + lockDurationMs;
    return jobs.map(({ id, notification_id, user_id, account_user_id, kind, attempts }) => ({
      id,
      notification_id,
      user_id,
      account_user_id,
      kind,
      attempts,
    }));
  }

  async markPushDeliveryDelivered(id) {
    const job = this.pushDeliveryJobs.find((item) => item.id === id);
    if (!job) return;
    job.delivered_at = Date.now();
    job.locked_until = null;
  }

  async retryPushDelivery({ id, error, delayMs, maxAttempts }) {
    const job = this.pushDeliveryJobs.find((item) => item.id === id);
    if (!job) return;
    job.attempts += 1;
    job.locked_until = null;
    job.last_error = error;
    if (job.attempts >= maxAttempts) {
      job.failed_at = Date.now();
    } else {
      job.next_attempt_at = Date.now() + delayMs;
    }
  }

  async getDeviceRules(userId, macAddress = "DEFAULT") {
    return this.rules.get(`${userId}::${normalizeMac(macAddress)}`) || {};
  }

  async upsertDeviceRules(userId, macAddress = "DEFAULT", rules = {}) {
    this.rules.set(`${userId}::${normalizeMac(macAddress)}`, rules);
    return rules;
  }
}
