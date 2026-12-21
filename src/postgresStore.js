import crypto from "node:crypto";
import pg from "pg";
import { THIRTY_DAYS_MS } from "./config.js";
import { normalizeMac, parseJsonSafe } from "./inMemoryStore.js";

const { Pool } = pg;

function encryptDeviceSecret(value) {
  if (!value) return "";
  const keyText = process.env.DEVICE_CREDENTIAL_KEY || "";
  const key = /^[\da-f]{64}$/i.test(keyText)
    ? Buffer.from(keyText, "hex")
    : Buffer.from(keyText, "base64");
  if (key.length !== 32) {
    throw new Error("DEVICE_CREDENTIAL_KEY must be a 32-byte base64 or 64-character hex key");
  }
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(value, "utf8"), cipher.final()]);
  return `v1:${iv.toString("base64")}:${cipher.getAuthTag().toString("base64")}:${encrypted.toString("base64")}`;
}

export function buildPoolOptions(config) {
  const options = { max: 10, idleTimeoutMillis: 30_000 };
  if (config.connectionString) {
    const url = new URL(config.connectionString);
    if (!["postgres:", "postgresql:"].includes(url.protocol)) {
      throw new Error("DATABASE_URL must use postgres:// or postgresql://");
    }
    for (const key of ["sslmode", "sslcert", "sslkey", "sslrootcert"]) {
      url.searchParams.delete(key);
    }
    options.connectionString = url.toString();
  } else {
    options.host = config.host;
    options.port = config.port;
    options.user = config.user;
    options.password = config.password;
    options.database = config.database;
  }

  if (config.sslCaBase64) {
    options.ssl = {
      ca: Buffer.from(config.sslCaBase64, "base64").toString("utf8"),
      rejectUnauthorized: true,
    };
  } else if (config.sslEnabled) {
    options.ssl = { rejectUnauthorized: true };
  } else {
    options.ssl = false;
  }
  return options;
}

export class PostgresStore {
  constructor(postgresConfig) {
    this.postgresConfig = postgresConfig;
    this.pool = null;
  }

  async init() {
    this.pool = new Pool(buildPoolOptions(this.postgresConfig));
    await this.pool.query("SELECT 1");

    const schema = [
      `CREATE TABLE IF NOT EXISTS users (
        id VARCHAR(36) PRIMARY KEY,
        email VARCHAR(255) NOT NULL UNIQUE,
        name VARCHAR(255) NOT NULL,
        phone VARCHAR(64),
        company_name VARCHAR(255),
        organization VARCHAR(255) NOT NULL DEFAULT '',
        place VARCHAR(255) NOT NULL DEFAULT '',
        role VARCHAR(32) NOT NULL DEFAULT 'customer',
        password_hash VARCHAR(255) NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`,
      `CREATE TABLE IF NOT EXISTS account_beneficiaries (
        account_user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        beneficiary_user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (account_user_id, beneficiary_user_id),
        CONSTRAINT ck_account_beneficiary_not_owner CHECK (account_user_id <> beneficiary_user_id)
      )`,
      `CREATE TABLE IF NOT EXISTS sessions (
        id VARCHAR(36) PRIMARY KEY,
        user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash VARCHAR(128) NOT NULL UNIQUE,
        device_type VARCHAR(32) NOT NULL DEFAULT 'web',
        mac_address VARCHAR(32),
        expires_at TIMESTAMPTZ NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`,
      `CREATE TABLE IF NOT EXISTS devices (
        id BIGSERIAL PRIMARY KEY,
        user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        mac_address VARCHAR(32) NOT NULL,
        device_name VARCHAR(255) DEFAULT 'Edge NVR',
        use_case VARCHAR(64) DEFAULT 'vehicle_intrusion_gate',
        requested_classes JSONB NOT NULL DEFAULT '[]'::jsonb,
        max_cameras INT NOT NULL DEFAULT 9,
        nvr_ip VARCHAR(64) DEFAULT '',
        nvr_port INT NOT NULL DEFAULT 80,
        nvr_username VARCHAR(128) DEFAULT '',
        nvr_password VARCHAR(255) DEFAULT '',
        nvr_type VARCHAR(64) DEFAULT '',
        subnet VARCHAR(64) DEFAULT '',
        status VARCHAR(32) NOT NULL DEFAULT 'offline',
        last_seen_at TIMESTAMPTZ,
        created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
        CONSTRAINT uq_user_mac UNIQUE (user_id, mac_address)
      )`,
      `CREATE TABLE IF NOT EXISTS subscriptions (
        id BIGSERIAL PRIMARY KEY,
        user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        mac_address VARCHAR(32) NOT NULL,
        selected_classes JSONB NOT NULL,
        desired_classes JSONB NOT NULL DEFAULT '[]'::jsonb,
        amount_paise INT NOT NULL DEFAULT 0,
        currency VARCHAR(16) NOT NULL DEFAULT 'INR',
        status VARCHAR(32) NOT NULL DEFAULT 'pending',
        razorpay_order_id VARCHAR(128),
        razorpay_payment_id VARCHAR(128),
        razorpay_subscription_id VARCHAR(128),
        razorpay_plan_id VARCHAR(128),
        pending_subscription_id VARCHAR(128),
        pending_plan_id VARCHAR(128),
        pending_classes JSONB,
        mandate_status VARCHAR(32) NOT NULL DEFAULT 'inactive',
        period_started_at TIMESTAMPTZ,
        paid_at TIMESTAMPTZ,
        expires_at TIMESTAMPTZ,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
        CONSTRAINT uq_sub_user_mac UNIQUE (user_id, mac_address)
      )`,
      `CREATE TABLE IF NOT EXISTS payments (
        id BIGSERIAL PRIMARY KEY,
        user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        mac_address VARCHAR(32) NOT NULL,
        razorpay_order_id VARCHAR(128) NOT NULL UNIQUE,
        razorpay_payment_id VARCHAR(128),
        razorpay_signature VARCHAR(255),
        amount_paise INT NOT NULL,
        currency VARCHAR(16) NOT NULL DEFAULT 'INR',
        selected_classes JSONB NOT NULL,
        status VARCHAR(32) NOT NULL DEFAULT 'created',
        verified_via VARCHAR(32),
        raw_payload JSONB,
        kind VARCHAR(32) NOT NULL DEFAULT 'subscription_payment',
        subscription_change_id VARCHAR(36),
        created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`,
      `CREATE TABLE IF NOT EXISTS recurring_plans (
        key_id VARCHAR(128) NOT NULL,
        amount_paise INT NOT NULL,
        razorpay_plan_id VARCHAR(128) NOT NULL UNIQUE,
        currency VARCHAR(16) NOT NULL DEFAULT 'INR',
        created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (key_id, amount_paise)
      )`,
      `CREATE TABLE IF NOT EXISTS subscription_changes (
        id VARCHAR(36) PRIMARY KEY,
        user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        mac_address VARCHAR(32) NOT NULL,
        previous_subscription_id VARCHAR(128),
        new_subscription_id VARCHAR(128) NOT NULL UNIQUE,
        new_plan_id VARCHAR(128) NOT NULL,
        desired_classes JSONB NOT NULL,
        added_classes JSONB NOT NULL DEFAULT '[]'::jsonb,
        removed_classes JSONB NOT NULL DEFAULT '[]'::jsonb,
        proration_amount_paise INT NOT NULL DEFAULT 0,
        monthly_amount_paise INT NOT NULL DEFAULT 0,
        proration_order_id VARCHAR(128) UNIQUE,
        initial_purchase BOOLEAN NOT NULL DEFAULT FALSE,
        proration_status VARCHAR(32) NOT NULL DEFAULT 'not_required',
        mandate_status VARCHAR(32) NOT NULL DEFAULT 'created',
        effective_at TIMESTAMPTZ,
        status VARCHAR(32) NOT NULL DEFAULT 'pending',
        created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`,
      `CREATE TABLE IF NOT EXISTS recurring_transactions (
        id BIGSERIAL PRIMARY KEY,
        user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        mac_address VARCHAR(32) NOT NULL,
        razorpay_subscription_id VARCHAR(128) NOT NULL,
        razorpay_payment_id VARCHAR(128) NOT NULL UNIQUE,
        razorpay_invoice_id VARCHAR(128),
        amount_paise INT NOT NULL DEFAULT 0,
        currency VARCHAR(16) NOT NULL DEFAULT 'INR',
        kind VARCHAR(32) NOT NULL,
        status VARCHAR(32) NOT NULL,
        raw_payload JSONB,
        created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`,
      `CREATE TABLE IF NOT EXISTS device_cameras (
        id BIGSERIAL PRIMARY KEY,
        user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        mac_address VARCHAR(32) NOT NULL,
        camera_id VARCHAR(64) NOT NULL,
        name VARCHAR(255) DEFAULT '',
        stream_url VARCHAR(500) DEFAULT '',
        ip_address VARCHAR(64) DEFAULT '',
        onvif_port INT NOT NULL DEFAULT 80,
        status VARCHAR(32) NOT NULL DEFAULT 'active',
        updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
        CONSTRAINT uq_cam UNIQUE (user_id, mac_address, camera_id)
      )`,
      `CREATE TABLE IF NOT EXISTS threat_events (
        id BIGSERIAL PRIMARY KEY,
        alert_id VARCHAR(64) NOT NULL UNIQUE,
        user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        mac_address VARCHAR(32) NOT NULL,
        camera_id VARCHAR(64) NOT NULL,
        threat_class VARCHAR(100) NOT NULL,
        confidence REAL NOT NULL,
        score REAL NOT NULL DEFAULT 0,
        direction VARCHAR(32),
        vehicle_class VARCHAR(64),
        faces_json JSONB DEFAULT '[]'::jsonb,
        snapshot_url VARCHAR(500),
        crop_url VARCHAR(500),
        video_url VARCHAR(500),
        overview TEXT,
        duration_seconds REAL NOT NULL DEFAULT 0,
        created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`,
      `CREATE TABLE IF NOT EXISTS user_notifications (
        id BIGSERIAL PRIMARY KEY,
        user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        mac_address VARCHAR(32),
        kind VARCHAR(32) NOT NULL,
        title VARCHAR(255) NOT NULL,
        message TEXT,
        payload_json JSONB DEFAULT '{}'::jsonb,
        dedupe_key VARCHAR(255),
        is_read BOOLEAN NOT NULL DEFAULT FALSE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`,
      `CREATE TABLE IF NOT EXISTS web_push_subscriptions (
        id BIGSERIAL PRIMARY KEY,
        user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        endpoint TEXT NOT NULL UNIQUE,
        p256dh TEXT NOT NULL,
        auth TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`,
      `CREATE TABLE IF NOT EXISTS push_delivery_outbox (
        id BIGSERIAL PRIMARY KEY,
        notification_id BIGINT NOT NULL REFERENCES user_notifications(id) ON DELETE CASCADE,
        user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        account_user_id VARCHAR(36) NOT NULL,
        kind VARCHAR(32) NOT NULL,
        attempts INT NOT NULL DEFAULT 0,
        next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
        locked_until TIMESTAMPTZ,
        delivered_at TIMESTAMPTZ,
        failed_at TIMESTAMPTZ,
        last_error TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
        CONSTRAINT fk_push_outbox_account_user
          FOREIGN KEY (account_user_id) REFERENCES users(id) ON DELETE CASCADE
      )`,
      `CREATE TABLE IF NOT EXISTS device_rules (
        id BIGSERIAL PRIMARY KEY,
        user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        mac_address VARCHAR(32) NOT NULL,
        rules_json JSONB NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
        CONSTRAINT uq_rules_user_mac UNIQUE (user_id, mac_address)
      )`,
      `CREATE TABLE IF NOT EXISTS cloud_containers (
        id VARCHAR(36) PRIMARY KEY,
        name VARCHAR(255) NOT NULL,
        base_url VARCHAR(500) NOT NULL UNIQUE,
        camera_capacity INT NOT NULL,
        enabled BOOLEAN NOT NULL DEFAULT TRUE,
        health_status VARCHAR(32) NOT NULL DEFAULT 'unknown',
        last_health_check TIMESTAMPTZ,
        created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
      )`,
      `CREATE TABLE IF NOT EXISTS cloud_container_assignments (
        user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        mac_address VARCHAR(32) NOT NULL,
        container_id VARCHAR(36) NOT NULL REFERENCES cloud_containers(id) ON DELETE RESTRICT,
        camera_count INT NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (user_id, mac_address)
      )`,
    ];
    for (const statement of schema) {
      await this.pool.query(statement);
    }

    await this.pool.query(`
      DO $$
      DECLARE primary_columns TEXT[];
      BEGIN
        SELECT array_agg(attribute.attname::TEXT ORDER BY key_column.ordinality)
        INTO primary_columns
        FROM pg_constraint constraint_row
        JOIN unnest(constraint_row.conkey) WITH ORDINALITY AS key_column(attnum, ordinality)
          ON TRUE
        JOIN pg_attribute attribute
          ON attribute.attrelid = constraint_row.conrelid
         AND attribute.attnum = key_column.attnum
        WHERE constraint_row.conrelid = 'recurring_plans'::regclass
          AND constraint_row.contype = 'p';

        IF primary_columns = ARRAY['amount_paise']::TEXT[] THEN
          ALTER TABLE recurring_plans DROP CONSTRAINT recurring_plans_pkey;
        END IF;
      END $$;
    `);

    const indexes = [
      "CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)",
      "CREATE INDEX IF NOT EXISTS idx_payments_user ON payments(user_id)",
      "CREATE INDEX IF NOT EXISTS idx_events_user_time ON threat_events(user_id, created_at)",
      "CREATE INDEX IF NOT EXISTS idx_notif_user_time ON user_notifications(user_id, created_at)",
      "CREATE INDEX IF NOT EXISTS idx_web_push_user ON web_push_subscriptions(user_id)",
      "CREATE INDEX IF NOT EXISTS idx_push_outbox_pending ON push_delivery_outbox(next_attempt_at, id) WHERE delivered_at IS NULL AND failed_at IS NULL",
      "CREATE INDEX IF NOT EXISTS idx_assignments_container ON cloud_container_assignments(container_id)",
    ];
    for (const statement of indexes) {
      await this.pool.query(statement);
    }
    await this.pool.query(
      `CREATE INDEX IF NOT EXISTS idx_account_beneficiaries_user
       ON account_beneficiaries (beneficiary_user_id, account_user_id)`
    );

    const migrations = [
      ["users", "phone", "VARCHAR(64)"],
      ["users", "company_name", "VARCHAR(255)"],
      ["users", "organization", "VARCHAR(255) NOT NULL DEFAULT ''"],
      ["users", "place", "VARCHAR(255) NOT NULL DEFAULT ''"],
      ["users", "role", "VARCHAR(32) NOT NULL DEFAULT 'customer'"],
      ["devices", "nvr_type", "VARCHAR(64) DEFAULT ''"],
      ["devices", "status", "VARCHAR(32) NOT NULL DEFAULT 'offline'"],
      ["devices", "last_seen_at", "TIMESTAMPTZ"],
      ["subscriptions", "desired_classes", "JSONB NOT NULL DEFAULT '[]'::jsonb"],
      ["subscriptions", "razorpay_subscription_id", "VARCHAR(128)"],
      ["subscriptions", "razorpay_plan_id", "VARCHAR(128)"],
      ["subscriptions", "pending_subscription_id", "VARCHAR(128)"],
      ["subscriptions", "pending_plan_id", "VARCHAR(128)"],
      ["subscriptions", "pending_classes", "JSONB"],
      ["subscriptions", "mandate_status", "VARCHAR(32) NOT NULL DEFAULT 'inactive'"],
      ["subscriptions", "period_started_at", "TIMESTAMPTZ"],
      ["payments", "kind", "VARCHAR(32) NOT NULL DEFAULT 'subscription_payment'"],
      ["user_notifications", "dedupe_key", "VARCHAR(255)"],
      ["push_delivery_outbox", "account_user_id", "VARCHAR(36)"],
      ["payments", "subscription_change_id", "VARCHAR(36)"],
      ["recurring_plans", "key_id", "VARCHAR(128) NOT NULL DEFAULT ''"],
      ["subscription_changes", "monthly_amount_paise", "INT NOT NULL DEFAULT 0"],
      ["subscription_changes", "initial_purchase", "BOOLEAN NOT NULL DEFAULT FALSE"],
    ];
    for (const [table, column, definition] of migrations) {
      await this.pool.query(
        `ALTER TABLE "${table}" ADD COLUMN IF NOT EXISTS "${column}" ${definition}`
      );
    }
    await this.pool.query(
      "CREATE UNIQUE INDEX IF NOT EXISTS uq_user_notifications_dedupe ON user_notifications(user_id, dedupe_key) WHERE dedupe_key IS NOT NULL"
    );
    await this.pool.query(
      "UPDATE push_delivery_outbox SET account_user_id = user_id WHERE account_user_id IS NULL"
    );
    await this.pool.query(
      "ALTER TABLE push_delivery_outbox ALTER COLUMN account_user_id SET NOT NULL"
    );
    await this.pool.query(`
      DO $$
      BEGIN
        IF NOT EXISTS (
          SELECT 1 FROM pg_constraint
          WHERE conname = 'fk_push_outbox_account_user'
            AND conrelid = 'push_delivery_outbox'::regclass
        ) THEN
          ALTER TABLE push_delivery_outbox
            ADD CONSTRAINT fk_push_outbox_account_user
            FOREIGN KEY (account_user_id) REFERENCES users(id) ON DELETE CASCADE;
        END IF;
      END $$;
    `);
    await this.pool.query(
      "ALTER TABLE push_delivery_outbox DROP CONSTRAINT IF EXISTS push_delivery_outbox_notification_id_key"
    );
    await this.pool.query(
      "CREATE UNIQUE INDEX IF NOT EXISTS uq_push_outbox_notification_recipient ON push_delivery_outbox(notification_id, user_id)"
    );
    await this.pool.query(
      `CREATE UNIQUE INDEX IF NOT EXISTS uq_recurring_plan_key_amount
       ON recurring_plans (key_id, amount_paise)`
    );

    const expectedTables = [
      "users",
      "account_beneficiaries",
      "sessions",
      "devices",
      "subscriptions",
      "payments",
      "recurring_plans",
      "subscription_changes",
      "recurring_transactions",
      "device_cameras",
      "threat_events",
      "user_notifications",
      "web_push_subscriptions",
      "push_delivery_outbox",
      "device_rules",
      "cloud_containers",
      "cloud_container_assignments",
    ];
    const { rows } = await this.pool.query(
      `SELECT table_name FROM information_schema.tables
       WHERE table_schema = current_schema() AND table_name = ANY($1::text[])`,
      [expectedTables]
    );
    const presentTables = new Set(rows.map((row) => row.table_name));
    const missingTables = expectedTables.filter((table) => !presentTables.has(table));
    if (missingTables.length > 0) {
      throw new Error(`PostgreSQL schema initialization is missing tables: ${missingTables.join(", ")}`);
    }
  }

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
    const id = crypto.randomUUID();
    const { rows } = await this.pool.query(
      `INSERT INTO users
        (id, email, name, phone, company_name, organization, place, role, password_hash)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
       RETURNING id, email, name, phone, company_name, organization, place, role, created_at`,
      [
        id,
        email.toLowerCase(),
        name,
        phone,
        companyName,
        organization,
        place,
        role,
        passwordHash,
      ]
    );
    return rows[0];
  }

  async getUserByEmail(email) {
    const { rows } = await this.pool.query(
      "SELECT * FROM users WHERE email = $1",
      [email.toLowerCase()]
    );
    return rows[0] || null;
  }

  async getUserById(id) {
    const { rows } = await this.pool.query(
      `SELECT id, email, name, phone, company_name, organization, place, role, created_at
       FROM users WHERE id = $1`,
      [id]
    );
    return rows[0] || null;
  }

  async updateUserProfile({ userId, name, phone, companyName, organization, place }) {
    const { rows } = await this.pool.query(
      `UPDATE users SET name = $1, phone = $2, company_name = $3,
        organization = $4, place = $5
       WHERE id = $6
       RETURNING id, email, name, phone, company_name, organization, place, role, created_at`,
      [name, phone, companyName, organization, place, userId]
    );
    return rows[0] || null;
  }

  async listAccessibleAccounts(userId) {
    const { rows } = await this.pool.query(
      `SELECT id, email, name, true AS is_owner
       FROM users WHERE id = $1 AND role <> 'admin'
       UNION ALL
       SELECT owner.id, owner.email, owner.name, false AS is_owner
       FROM account_beneficiaries memberships
       JOIN users owner ON owner.id = memberships.account_user_id
       WHERE memberships.beneficiary_user_id = $1 AND owner.role <> 'admin'
       ORDER BY is_owner DESC, email`,
      [userId]
    );
    return rows;
  }

  async canAccessAccount({ viewerUserId, accountUserId }) {
    if (viewerUserId === accountUserId) return true;
    const { rows } = await this.pool.query(
      `SELECT 1
       FROM account_beneficiaries memberships
       JOIN users account_owner ON account_owner.id = memberships.account_user_id
       JOIN users beneficiary ON beneficiary.id = memberships.beneficiary_user_id
       WHERE memberships.account_user_id = $1
         AND memberships.beneficiary_user_id = $2
         AND account_owner.role <> 'admin'
         AND beneficiary.role <> 'admin'`,
      [accountUserId, viewerUserId]
    );
    return rows.length > 0;
  }

  async listAccountBeneficiaries(accountUserId) {
    const { rows } = await this.pool.query(
      `SELECT beneficiary.id, beneficiary.email, beneficiary.name, memberships.created_at
       FROM account_beneficiaries memberships
       JOIN users beneficiary ON beneficiary.id = memberships.beneficiary_user_id
       WHERE memberships.account_user_id = $1
       ORDER BY lower(beneficiary.email)`,
      [accountUserId]
    );
    return rows;
  }

  async addAccountBeneficiary({ accountUserId, beneficiaryUserId }) {
    const { rows } = await this.pool.query(
      `INSERT INTO account_beneficiaries (account_user_id, beneficiary_user_id)
       SELECT $1, beneficiary.id
       FROM users beneficiary
       WHERE beneficiary.id = $2 AND beneficiary.role <> 'admin'
         AND $1 <> beneficiary.id
       ON CONFLICT (account_user_id, beneficiary_user_id) DO NOTHING
       RETURNING account_user_id, beneficiary_user_id, created_at`,
      [accountUserId, beneficiaryUserId]
    );
    return rows[0] || null;
  }

  async removeAccountBeneficiary({ accountUserId, beneficiaryUserId }) {
    const { rowCount } = await this.pool.query(
      `DELETE FROM account_beneficiaries
       WHERE account_user_id = $1 AND beneficiary_user_id = $2`,
      [accountUserId, beneficiaryUserId]
    );
    return rowCount > 0;
  }

  async createSession({ userId, tokenHash, deviceType = "web", macAddress = null, expiresAt }) {
    const id = crypto.randomUUID();
    const normMac = macAddress ? normalizeMac(macAddress) : null;
    await this.pool.query(
      `INSERT INTO sessions (id, user_id, token_hash, device_type, mac_address, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [id, userId, tokenHash, deviceType, normMac, new Date(expiresAt)]
    );
    return {
      id,
      user_id: userId,
      device_type: deviceType,
      mac_address: normMac,
      expires_at: expiresAt,
    };
  }

  async getSessionWithUser(tokenHash) {
    const { rows } = await this.pool.query(
      `SELECT s.*, u.email, u.name, u.phone, u.company_name, u.organization, u.place, u.role
       FROM sessions s JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = $1 AND s.expires_at > CURRENT_TIMESTAMP`,
      [tokenHash]
    );
    const row = rows[0];
    if (!row) return null;
    return {
      session: {
        id: row.id,
        user_id: row.user_id,
        device_type: row.device_type,
        mac_address: row.mac_address,
        expires_at: row.expires_at,
      },
      user: {
        id: row.user_id,
        email: row.email,
        name: row.name,
        phone: row.phone,
        company_name: row.company_name,
        organization: row.organization || "",
        place: row.place || "",
        role: row.role,
      },
    };
  }

  async deleteSession(tokenHash) {
    await this.pool.query("DELETE FROM sessions WHERE token_hash = $1", [tokenHash]);
  }

  async upsertDeviceConfig({
    userId,
    macAddress,
    deviceName = "Edge NVR",
    useCase = "vehicle_intrusion_gate",
    requestedClasses = [],
    maxCameras = 9,
    nvrIp = "",
    nvrPort = 80,
    nvrUsername = "",
    nvrPassword = "",
    nvrType = "",
    subnet = "",
  }) {
    const normMac = normalizeMac(macAddress);
    await this.pool.query(
      `INSERT INTO devices (
        user_id, mac_address, device_name, use_case, requested_classes,
        max_cameras, nvr_ip, nvr_port, nvr_username, nvr_password, nvr_type, subnet
       ) VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, $10, $11, $12)
       ON CONFLICT (user_id, mac_address) DO UPDATE SET
        device_name = EXCLUDED.device_name,
        use_case = EXCLUDED.use_case,
        requested_classes = EXCLUDED.requested_classes,
        max_cameras = EXCLUDED.max_cameras,
        nvr_ip = EXCLUDED.nvr_ip,
        nvr_port = EXCLUDED.nvr_port,
        nvr_username = EXCLUDED.nvr_username,
        nvr_password = CASE WHEN EXCLUDED.nvr_password = '' THEN devices.nvr_password ELSE EXCLUDED.nvr_password END,
        nvr_type = EXCLUDED.nvr_type,
        subnet = EXCLUDED.subnet,
        updated_at = CURRENT_TIMESTAMP`,
      [
        userId,
        normMac,
        deviceName,
        useCase,
        JSON.stringify(requestedClasses),
        Number(maxCameras) || 9,
        nvrIp,
        Number(nvrPort) || 80,
        nvrUsername,
        encryptDeviceSecret(nvrPassword),
        nvrType,
        subnet,
      ]
    );
    const devices = await this.getDevicesForUser(userId, normMac);
    return devices[0] || null;
  }

  async getDevicesForUser(userId, macAddress = null) {
    const values = [userId];
    let sql = "SELECT * FROM devices WHERE user_id = $1 ORDER BY updated_at DESC";
    if (macAddress) {
      values.push(normalizeMac(macAddress));
      sql = "SELECT * FROM devices WHERE user_id = $1 AND mac_address = $2";
    }
    const { rows } = await this.pool.query(sql, values);
    return rows.map((row) => {
      const { nvr_password: _nvrPassword, ...safeDevice } = row;
      return {
        ...safeDevice,
        requested_classes: parseJsonSafe(row.requested_classes, []),
      };
    });
  }

  async updateDevicePlan({ userId, macAddress, requestedClasses, cameraCount }) {
    const result = await this.pool.query(
      `UPDATE devices SET requested_classes = $1::jsonb, max_cameras = $2,
       updated_at = CURRENT_TIMESTAMP WHERE user_id = $3 AND mac_address = $4`,
      [
        JSON.stringify(requestedClasses),
        cameraCount,
        userId,
        normalizeMac(macAddress),
      ]
    );
    if (result.rowCount === 0) return null;
    const devices = await this.getDevicesForUser(userId, macAddress);
    return devices[0] || null;
  }

  async createPaymentOrder({
    userId,
    macAddress,
    orderId,
    amountPaise,
    currency,
    selectedClasses,
  }) {
    const normMac = normalizeMac(macAddress);
    const classesJson = JSON.stringify(selectedClasses);
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query(
        `INSERT INTO payments
          (user_id, mac_address, razorpay_order_id, amount_paise, currency, selected_classes, status)
         VALUES ($1, $2, $3, $4, $5, $6::jsonb, 'created')`,
        [userId, normMac, orderId, amountPaise, currency, classesJson]
      );
      await client.query(
        `INSERT INTO subscriptions
          (user_id, mac_address, selected_classes, amount_paise, currency, status, razorpay_order_id)
         VALUES ($1, $2, $3::jsonb, $4, $5, 'pending', $6)
         ON CONFLICT (user_id, mac_address) DO UPDATE SET
          selected_classes = CASE
            WHEN subscriptions.status = 'active' AND subscriptions.expires_at > CURRENT_TIMESTAMP
            THEN subscriptions.selected_classes ELSE EXCLUDED.selected_classes END,
          amount_paise = CASE
            WHEN subscriptions.status = 'active' AND subscriptions.expires_at > CURRENT_TIMESTAMP
            THEN subscriptions.amount_paise ELSE EXCLUDED.amount_paise END,
          razorpay_order_id = CASE
            WHEN subscriptions.status = 'active' AND subscriptions.expires_at > CURRENT_TIMESTAMP
            THEN subscriptions.razorpay_order_id ELSE EXCLUDED.razorpay_order_id END,
          status = CASE
            WHEN subscriptions.status = 'active' AND subscriptions.expires_at > CURRENT_TIMESTAMP
            THEN subscriptions.status ELSE 'pending' END,
          updated_at = CURRENT_TIMESTAMP`,
        [userId, normMac, classesJson, amountPaise, currency, orderId]
      );
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  }

  async getRecurringPlan({ amountPaise, keyId }) {
    const { rows } = await this.pool.query(
      "SELECT razorpay_plan_id FROM recurring_plans WHERE amount_paise = $1 AND key_id = $2",
      [amountPaise, keyId]
    );
    return rows[0]?.razorpay_plan_id || null;
  }

  async saveRecurringPlan({ amountPaise, planId, currency, keyId }) {
    const { rows } = await this.pool.query(
      `INSERT INTO recurring_plans (key_id, amount_paise, razorpay_plan_id, currency)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT (key_id, amount_paise) DO UPDATE SET amount_paise = EXCLUDED.amount_paise
       RETURNING razorpay_plan_id`,
      [keyId, amountPaise, planId, currency]
    );
    return rows[0].razorpay_plan_id;
  }

  async saveSubscriptionChange({
    id,
    userId,
    macAddress,
    previousSubscriptionId,
    newSubscriptionId,
    newPlanId,
    desiredClasses,
    addedClasses,
    removedClasses,
    prorationAmountPaise,
    prorationOrderId,
    monthlyAmountPaise,
    initialPurchase,
    effectiveAt,
    preservePendingSubscription = false,
    classAddonPayment = null,
  }) {
    const normMac = normalizeMac(macAddress);
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query(
        `INSERT INTO subscription_changes (
          id, user_id, mac_address, previous_subscription_id, new_subscription_id,
          new_plan_id, desired_classes, added_classes, removed_classes,
          proration_amount_paise, monthly_amount_paise, proration_order_id,
          initial_purchase, effective_at, proration_status
         ) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8::jsonb, $9::jsonb,
          $10, $11, $12, $13, $14, $15)`,
        [
          id, userId, normMac, previousSubscriptionId, newSubscriptionId, newPlanId,
          JSON.stringify(desiredClasses), JSON.stringify(addedClasses),
          JSON.stringify(removedClasses), prorationAmountPaise, monthlyAmountPaise,
          prorationOrderId, initialPurchase, effectiveAt,
          prorationOrderId ? "created" : "not_required",
        ]
      );
      await client.query(
        `INSERT INTO subscriptions (
          user_id, mac_address, selected_classes, desired_classes, amount_paise,
          currency, status, pending_subscription_id, pending_plan_id, pending_classes,
          mandate_status, period_started_at, expires_at
         ) VALUES ($1, $2, '[]'::jsonb, $3::jsonb, $4, 'INR', 'pending', $5, $6, $3::jsonb,
          'authorization_pending', CURRENT_TIMESTAMP, $7)
         ON CONFLICT (user_id, mac_address) DO UPDATE SET
          desired_classes = EXCLUDED.desired_classes,
          pending_subscription_id = CASE WHEN $8 THEN subscriptions.pending_subscription_id
            ELSE EXCLUDED.pending_subscription_id END,
          pending_plan_id = CASE WHEN $8 THEN subscriptions.pending_plan_id
            ELSE EXCLUDED.pending_plan_id END,
          pending_classes = CASE WHEN $8 THEN subscriptions.pending_classes
            ELSE EXCLUDED.pending_classes END,
          mandate_status = CASE WHEN $8 THEN subscriptions.mandate_status
            ELSE 'authorization_pending' END,
          updated_at = CURRENT_TIMESTAMP`,
        [
          userId, normMac, JSON.stringify(desiredClasses), monthlyAmountPaise,
          newSubscriptionId, newPlanId, effectiveAt, preservePendingSubscription,
        ]
      );
      if (classAddonPayment) {
        await client.query(
          `INSERT INTO payments (
            user_id, mac_address, razorpay_order_id, amount_paise, currency,
            selected_classes, kind, subscription_change_id, status
           ) VALUES ($1, $2, $3, $4, $5, $6::jsonb, 'class_addon', $7, 'created')`,
          [
            userId, normMac, classAddonPayment.orderId, classAddonPayment.amountPaise,
            classAddonPayment.currency, JSON.stringify(classAddonPayment.selectedClasses), id,
          ]
        );
      }
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  }

  async createClassAddonPayment({
    userId,
    macAddress,
    orderId,
    amountPaise,
    currency,
    selectedClasses,
    changeId,
  }) {
    await this.pool.query(
      `INSERT INTO payments (
        user_id, mac_address, razorpay_order_id, amount_paise, currency,
        selected_classes, kind, subscription_change_id, status
       ) VALUES ($1, $2, $3, $4, $5, $6::jsonb, 'class_addon', $7, 'created')`,
      [
        userId, normalizeMac(macAddress), orderId, amountPaise, currency,
        JSON.stringify(selectedClasses), changeId,
      ]
    );
  }

  async getSubscriptionChange(changeId) {
    const { rows } = await this.pool.query(
      "SELECT * FROM subscription_changes WHERE id = $1",
      [changeId]
    );
    const row = rows[0];
    if (!row) return null;
    return {
      ...row,
      desired_classes: parseJsonSafe(row.desired_classes, []),
      added_classes: parseJsonSafe(row.added_classes, []),
      removed_classes: parseJsonSafe(row.removed_classes, []),
    };
  }

  async getSubscriptionChangeBySubscriptionId(subscriptionId) {
    const { rows } = await this.pool.query(
      "SELECT id FROM subscription_changes WHERE new_subscription_id = $1",
      [subscriptionId]
    );
    return rows[0] ? this.getSubscriptionChange(rows[0].id) : null;
  }

  async getPendingSubscriptionChange(userId, macAddress) {
    const { rows } = await this.pool.query(
      `SELECT id FROM subscription_changes
       WHERE user_id = $1 AND mac_address = $2 AND status = 'pending'
       ORDER BY created_at DESC LIMIT 1`,
      [userId, normalizeMac(macAddress)]
    );
    return rows[0] ? this.getSubscriptionChange(rows[0].id) : null;
  }

  async getPaymentByOrderId(orderId) {
    const { rows } = await this.pool.query(
      "SELECT * FROM payments WHERE razorpay_order_id = $1",
      [orderId]
    );
    const row = rows[0];
    return row
      ? { ...row, selected_classes: parseJsonSafe(row.selected_classes, []) }
      : null;
  }

  async markClassAddonCaptured({
    orderId, paymentId, signature, rawPayload, verifiedVia = "server_hmac",
  }) {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      const { rows } = await client.query(
        "SELECT * FROM payments WHERE razorpay_order_id = $1 FOR UPDATE",
        [orderId]
      );
      const payment = rows[0];
      if (!payment || payment.kind !== "class_addon") {
        await client.query("ROLLBACK");
        return null;
      }
      if (payment.status === "captured") {
        await client.query("COMMIT");
        return payment.razorpay_payment_id === paymentId
          ? {
              user_id: payment.user_id,
              mac_address: payment.mac_address,
              added_classes: parseJsonSafe(payment.selected_classes, []),
            }
          : null;
      }
      const changeResult = await client.query(
        "SELECT * FROM subscription_changes WHERE id = $1 FOR UPDATE",
        [payment.subscription_change_id]
      );
      const change = changeResult.rows[0];
      if (!change) {
        await client.query("ROLLBACK");
        return null;
      }
      await client.query(
        `UPDATE payments SET razorpay_payment_id = $1, razorpay_signature = $2,
          status = 'captured', verified_via = $4, raw_payload = $3::jsonb
         WHERE razorpay_order_id = $5`,
        [paymentId, signature, JSON.stringify(rawPayload || {}), verifiedVia, orderId]
      );
      if (change.initial_purchase) {
        await client.query(
          `UPDATE subscriptions SET selected_classes = $1::jsonb, desired_classes = $1::jsonb,
            status = 'active', amount_paise = $2, currency = $3, paid_at = CURRENT_TIMESTAMP,
            period_started_at = CURRENT_TIMESTAMP, expires_at = $4, updated_at = CURRENT_TIMESTAMP
           WHERE user_id = $5 AND mac_address = $6`,
          [
            JSON.stringify(parseJsonSafe(payment.selected_classes, [])),
            change.monthly_amount_paise,
            payment.currency,
            change.effective_at,
            payment.user_id,
            payment.mac_address,
          ]
        );
      } else {
        await client.query(
          `UPDATE subscriptions SET
            selected_classes = (
              SELECT COALESCE(jsonb_agg(DISTINCT value), '[]'::jsonb)
              FROM jsonb_array_elements_text(
                subscriptions.selected_classes || $1::jsonb
              ) AS value
            ),
            status = CASE WHEN expires_at > CURRENT_TIMESTAMP THEN 'active' ELSE status END,
            updated_at = CURRENT_TIMESTAMP
           WHERE user_id = $2 AND mac_address = $3`,
          [JSON.stringify(parseJsonSafe(payment.selected_classes, [])), payment.user_id, payment.mac_address]
        );
      }
      await client.query(
        `UPDATE subscription_changes SET proration_status = 'captured',
          updated_at = CURRENT_TIMESTAMP WHERE id = $1`,
        [payment.subscription_change_id]
      );
      await client.query("COMMIT");
      return {
        user_id: payment.user_id,
        mac_address: payment.mac_address,
        added_classes: parseJsonSafe(payment.selected_classes, []),
      };
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  }

  async markClassAddonFailed({ orderId, paymentId = null, rawPayload = null }) {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      const { rows } = await client.query(
        "SELECT user_id, mac_address FROM payments WHERE razorpay_order_id = $1 AND kind = 'class_addon' FOR UPDATE",
        [orderId]
      );
      if (!rows[0]) {
        await client.query("ROLLBACK");
        return null;
      }
      await client.query(
        `UPDATE payments SET status = 'failed', razorpay_payment_id = COALESCE($1, razorpay_payment_id),
          raw_payload = $2::jsonb WHERE razorpay_order_id = $3`,
        [paymentId, rawPayload ? JSON.stringify(rawPayload) : null, orderId]
      );
      await client.query("COMMIT");
      return {
        order_id: orderId,
        user_id: rows[0].user_id,
        mac_address: rows[0].mac_address,
      };
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  }

  async updateRecurringSubscriptionStatus(subscriptionId, status) {
    await this.pool.query(
      `UPDATE subscriptions SET mandate_status = $1, updated_at = CURRENT_TIMESTAMP
       WHERE razorpay_subscription_id = $2 OR pending_subscription_id = $2`,
      [status, subscriptionId]
    );
  }

  async authorizeSubscriptionChange({ changeId, paymentId, signature, rawPayload }) {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      const { rows } = await client.query(
        "SELECT * FROM subscription_changes WHERE id = $1 FOR UPDATE",
        [changeId]
      );
      const change = rows[0];
      if (!change || !["pending", "authorized"].includes(change.status)) {
        await client.query("ROLLBACK");
        return null;
      }
      if (change.status === "authorized") {
        await client.query("COMMIT");
        return {
          user_id: change.user_id,
          mac_address: change.mac_address,
          previous_subscription_id: change.previous_subscription_id,
          new_subscription_id: change.new_subscription_id,
        };
      }
      if (change.proration_status === "created") {
        await client.query("ROLLBACK");
        throw new Error("Complete the class-addition payment before authorizing recurring billing");
      }
      await client.query(
        `UPDATE subscription_changes SET mandate_status = 'authorized',
          status = 'authorized', updated_at = CURRENT_TIMESTAMP WHERE id = $1`,
        [changeId]
      );
      await client.query(
        `UPDATE subscriptions SET
          pending_subscription_id = $1, pending_plan_id = $2,
          pending_classes = $3::jsonb, desired_classes = $3::jsonb,
          mandate_status = 'replacement_authorized', updated_at = CURRENT_TIMESTAMP
         WHERE user_id = $4 AND mac_address = $5`,
        [
          change.new_subscription_id, change.new_plan_id, JSON.stringify(change.desired_classes),
          change.user_id, change.mac_address,
        ]
      );
      await client.query(
        `INSERT INTO recurring_transactions (
          user_id, mac_address, razorpay_subscription_id, razorpay_payment_id,
          amount_paise, currency, kind, status, raw_payload
         ) VALUES ($1, $2, $3, $4, 0, 'INR', 'mandate_authorization', 'authorized', $5::jsonb)
         ON CONFLICT (razorpay_payment_id) DO NOTHING`,
        [
          change.user_id, change.mac_address, change.new_subscription_id, paymentId,
          JSON.stringify({ ...rawPayload, signature }),
        ]
      );
      await client.query("COMMIT");
      return {
        user_id: change.user_id,
        mac_address: change.mac_address,
        previous_subscription_id: change.previous_subscription_id,
        new_subscription_id: change.new_subscription_id,
      };
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  }

  async activateRecurringCycle({
    subscriptionId,
    paymentId,
    invoiceId = null,
    amountPaise,
    currency = "INR",
    currentStart,
    currentEnd,
    rawPayload,
  }) {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      const { rows } = await client.query(
        `SELECT * FROM subscriptions
         WHERE razorpay_subscription_id = $1 OR pending_subscription_id = $1
         FOR UPDATE`,
        [subscriptionId]
      );
      const current = rows[0];
      if (!current) {
        await client.query("ROLLBACK");
        return null;
      }
      const isPendingSubscription = current.pending_subscription_id === subscriptionId;
      const activeClasses = isPendingSubscription
        ? parseJsonSafe(current.pending_classes, [])
        : parseJsonSafe(current.selected_classes, []);
      if (isPendingSubscription) {
        await client.query(
          `UPDATE subscriptions SET
            selected_classes = $1::jsonb, desired_classes = $1::jsonb,
            amount_paise = $2, currency = $3, status = 'active',
            razorpay_subscription_id = $4, razorpay_plan_id = pending_plan_id,
            pending_subscription_id = NULL, pending_plan_id = NULL, pending_classes = NULL,
            mandate_status = 'active', paid_at = CURRENT_TIMESTAMP,
            period_started_at = $5, expires_at = $6, updated_at = CURRENT_TIMESTAMP
           WHERE user_id = $7 AND mac_address = $8`,
          [
            JSON.stringify(activeClasses), amountPaise, currency, subscriptionId,
            currentStart, currentEnd, current.user_id, current.mac_address,
          ]
        );
        await client.query(
          `UPDATE subscription_changes SET status = 'active', updated_at = CURRENT_TIMESTAMP
           WHERE new_subscription_id = $1`,
          [subscriptionId]
        );
      } else {
        await client.query(
          `UPDATE subscriptions SET status = 'active', mandate_status = 'active',
            paid_at = CURRENT_TIMESTAMP, period_started_at = $1, expires_at = $2,
            updated_at = CURRENT_TIMESTAMP
           WHERE user_id = $3 AND mac_address = $4`,
          [currentStart, currentEnd, current.user_id, current.mac_address]
        );
      }
      await client.query(
        `INSERT INTO recurring_transactions (
          user_id, mac_address, razorpay_subscription_id, razorpay_payment_id,
          razorpay_invoice_id, amount_paise, currency, kind, status, raw_payload
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'recurring_charge', 'captured', $8::jsonb)
         ON CONFLICT (razorpay_payment_id) DO NOTHING`,
        [
          current.user_id, current.mac_address, subscriptionId, paymentId,
          invoiceId, amountPaise, currency, JSON.stringify(rawPayload || {}),
        ]
      );
      await client.query("COMMIT");
      return {
        user_id: current.user_id,
        mac_address: current.mac_address,
        selected_classes: activeClasses,
        expires_at: currentEnd,
        is_pending_subscription: isPendingSubscription,
      };
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  }

  async markPaymentCapturedAndActivate({
    orderId,
    paymentId,
    signature = null,
    verifiedVia = "webhook",
    rawPayload = null,
    paidAt = new Date(),
    expiresAt = new Date(Date.now() + THIRTY_DAYS_MS),
  }) {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      const { rows } = await client.query(
        "SELECT * FROM payments WHERE razorpay_order_id = $1 FOR UPDATE",
        [orderId]
      );
      const payment = rows[0];
      if (!payment) {
        await client.query("COMMIT");
        return null;
      }

      await client.query(
        `UPDATE payments SET
          razorpay_payment_id = COALESCE($1, razorpay_payment_id),
          razorpay_signature = COALESCE($2, razorpay_signature),
          status = 'captured',
          verified_via = $3,
          raw_payload = $4::jsonb
         WHERE razorpay_order_id = $5`,
        [paymentId, signature, verifiedVia, rawPayload ? JSON.stringify(rawPayload) : null, orderId]
      );
      await client.query(
        `INSERT INTO subscriptions (
          user_id, mac_address, selected_classes, desired_classes, amount_paise, currency,
          status, razorpay_order_id, razorpay_payment_id, paid_at, expires_at
         ) VALUES ($1, $2, $3::jsonb, $3::jsonb, $4, $5, 'active', $6, $7, $8, $9)
         ON CONFLICT (user_id, mac_address) DO UPDATE SET
          selected_classes = EXCLUDED.selected_classes,
          desired_classes = CASE
            WHEN subscriptions.pending_subscription_id IS NOT NULL
            THEN subscriptions.desired_classes ELSE EXCLUDED.desired_classes END,
          amount_paise = EXCLUDED.amount_paise,
          status = 'active',
          razorpay_order_id = EXCLUDED.razorpay_order_id,
          razorpay_payment_id = EXCLUDED.razorpay_payment_id,
          paid_at = EXCLUDED.paid_at,
          expires_at = EXCLUDED.expires_at,
          updated_at = CURRENT_TIMESTAMP`,
        [
          payment.user_id,
          payment.mac_address,
          JSON.stringify(parseJsonSafe(payment.selected_classes, [])),
          payment.amount_paise,
          payment.currency,
          orderId,
          paymentId,
          paidAt,
          expiresAt,
        ]
      );
      await client.query("COMMIT");
      return {
        user_id: payment.user_id,
        mac_address: payment.mac_address,
        order_id: orderId,
        payment_id: paymentId,
        selected_classes: parseJsonSafe(payment.selected_classes, []),
        expires_at: expiresAt,
      };
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  }

  async markPaymentFailed({ orderId, paymentId = null, status = "failed", rawPayload = null }) {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      const { rows } = await client.query(
        "SELECT * FROM payments WHERE razorpay_order_id = $1 FOR UPDATE",
        [orderId]
      );
      const payment = rows[0];
      if (!payment) {
        await client.query("COMMIT");
        return null;
      }
      await client.query(
        `UPDATE payments SET status = $1,
          razorpay_payment_id = COALESCE($2, razorpay_payment_id),
          raw_payload = $3::jsonb
         WHERE razorpay_order_id = $4`,
        [status, paymentId, rawPayload ? JSON.stringify(rawPayload) : null, orderId]
      );
      await client.query(
        `UPDATE subscriptions SET status = 'unpaid', updated_at = CURRENT_TIMESTAMP
         WHERE user_id = $1 AND mac_address = $2 AND razorpay_order_id = $3`,
        [payment.user_id, payment.mac_address, orderId]
      );
      await client.query("COMMIT");
      return { user_id: payment.user_id, mac_address: payment.mac_address };
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  }

  async getSubscriptionStatus({ userId, macAddress = null }) {
    const normMac = macAddress ? normalizeMac(macAddress) : null;
    const query = normMac
      ? this.pool.query(
          "SELECT * FROM subscriptions WHERE user_id = $1 AND mac_address = $2",
          [userId, normMac]
        )
      : this.pool.query(
          "SELECT * FROM subscriptions WHERE user_id = $1 ORDER BY updated_at DESC LIMIT 1",
          [userId]
        );
    const { rows } = await query;
    const sub = rows[0];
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
    const expMs = sub.expires_at ? new Date(sub.expires_at).getTime() : 0;
    const isActive = sub.status === "active" && expMs > Date.now();
    return {
      paid: isActive,
      allowed_to_start: isActive,
      status: isActive ? "active" : sub.status === "active" ? "expired" : sub.status,
      selected_classes: parseJsonSafe(sub.selected_classes, []),
      desired_classes: parseJsonSafe(sub.desired_classes, []),
      pending_classes: parseJsonSafe(sub.pending_classes, []),
      mandate_status: sub.mandate_status || "inactive",
      razorpay_subscription_id: sub.razorpay_subscription_id || null,
      pending_subscription_id: sub.pending_subscription_id || null,
      period_started_at: sub.period_started_at,
      amount_paise: sub.amount_paise,
      currency: sub.currency,
      razorpay_order_id: sub.razorpay_order_id,
      razorpay_payment_id: sub.razorpay_payment_id,
      paid_at: sub.paid_at,
      expires_at: sub.expires_at,
      mac_address: sub.mac_address,
    };
  }

  async syncCameras({ userId, macAddress, cameras }) {
    const normMac = normalizeMac(macAddress);
    for (const cam of cameras) {
      await this.pool.query(
        `INSERT INTO device_cameras
          (user_id, mac_address, camera_id, name, stream_url, ip_address, onvif_port)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (user_id, mac_address, camera_id) DO UPDATE SET
          name = CASE
            WHEN device_cameras.name IS NULL OR device_cameras.name = ''
              OR device_cameras.name = device_cameras.camera_id
            THEN EXCLUDED.name ELSE device_cameras.name END,
          stream_url = EXCLUDED.stream_url,
          ip_address = EXCLUDED.ip_address, onvif_port = EXCLUDED.onvif_port,
          updated_at = CURRENT_TIMESTAMP`,
        [
          userId,
          normMac,
          cam.camera_id,
          cam.name || cam.camera_id,
          "",
          cam.ip_address || cam.ip || "",
          Number(cam.onvif_port || cam.port || 80),
        ]
      );
    }
    return cameras.length;
  }

  async getCamerasForUser(userId, macAddress = null) {
    const { rows } = macAddress
      ? await this.pool.query(
          "SELECT * FROM device_cameras WHERE user_id = $1 AND mac_address = $2 ORDER BY camera_id",
          [userId, normalizeMac(macAddress)]
        )
      : await this.pool.query(
          "SELECT * FROM device_cameras WHERE user_id = $1 ORDER BY updated_at DESC",
          [userId]
        );
    return rows;
  }

  async updateCameraName({ userId, macAddress, cameraId, name }) {
    const { rows } = await this.pool.query(
      `UPDATE device_cameras SET name = $1, updated_at = CURRENT_TIMESTAMP
       WHERE user_id = $2 AND mac_address = $3 AND camera_id = $4
       RETURNING *`,
      [name, userId, normalizeMac(macAddress), cameraId]
    );
    return rows[0] || null;
  }

  async updateDeviceHeartbeat(userId, macAddress) {
    const result = await this.pool.query(
      `UPDATE devices SET status = 'online', last_seen_at = CURRENT_TIMESTAMP,
       updated_at = CURRENT_TIMESTAMP WHERE user_id = $1 AND mac_address = $2`,
      [userId, normalizeMac(macAddress)]
    );
    return result.rowCount > 0;
  }

  async createCloudContainer({ id, name, baseUrl, cameraCapacity }) {
    const normalizedUrl = baseUrl.replace(/\/$/, "");
    await this.pool.query(
      `INSERT INTO cloud_containers (id, name, base_url, camera_capacity)
       VALUES ($1, $2, $3, $4)`,
      [id, name, normalizedUrl, cameraCapacity]
    );
    return {
      id,
      name,
      base_url: normalizedUrl,
      camera_capacity: cameraCapacity,
      health_status: "unknown",
      enabled: true,
    };
  }

  async listCloudContainers() {
    const { rows } = await this.pool.query(
      `SELECT c.*,
        COALESCE(SUM(a.camera_count) FILTER (
          WHERE s.status = 'active' AND s.expires_at > CURRENT_TIMESTAMP
        ), 0)::INT AS assigned_cameras
       FROM cloud_containers c
       LEFT JOIN cloud_container_assignments a ON a.container_id = c.id
       LEFT JOIN subscriptions s ON s.user_id = a.user_id AND s.mac_address = a.mac_address
       GROUP BY c.id ORDER BY c.created_at DESC`
    );
    return rows;
  }

  async setCloudContainerHealth(containerId, healthStatus) {
    await this.pool.query(
      `UPDATE cloud_containers SET health_status = $1, last_health_check = CURRENT_TIMESTAMP,
       updated_at = CURRENT_TIMESTAMP WHERE id = $2`,
      [healthStatus, containerId]
    );
  }

  async allocateCloudContainer({ userId, macAddress, cameraCount }) {
    const normMac = normalizeMac(macAddress);
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      const { rows: containers } = await client.query(
        `SELECT * FROM cloud_containers
         WHERE enabled = TRUE AND health_status = 'healthy' FOR UPDATE`
      );
      if (containers.length === 0) {
        await client.query("ROLLBACK");
        return null;
      }
      const { rows: assignments } = await client.query(
        `SELECT a.container_id, a.user_id, a.mac_address, a.camera_count
         FROM cloud_container_assignments a
         JOIN subscriptions s ON s.user_id = a.user_id AND s.mac_address = a.mac_address
         WHERE s.status = 'active' AND s.expires_at > CURRENT_TIMESTAMP
         FOR UPDATE OF a`
      );
      const usedByContainer = new Map(containers.map((container) => [container.id, 0]));
      for (const assignment of assignments) {
        if (usedByContainer.has(assignment.container_id)) {
          usedByContainer.set(
            assignment.container_id,
            usedByContainer.get(assignment.container_id) + Number(assignment.camera_count)
          );
        }
      }
      const { rows: existingRows } = await client.query(
        `SELECT container_id, camera_count FROM cloud_container_assignments
         WHERE user_id = $1 AND mac_address = $2 FOR UPDATE`,
        [userId, normMac]
      );
      const existing = existingRows[0];
      const existingIsActive = existing && assignments.some(
        (item) => item.user_id === userId && item.mac_address === normMac
      );
      let candidates = containers.filter((container) =>
        Number(container.camera_capacity) - usedByContainer.get(container.id) >= cameraCount
      );
      if (existing && existingIsActive && usedByContainer.has(existing.container_id)) {
        const currentUsed = usedByContainer.get(existing.container_id) - Number(existing.camera_count);
        const current = containers.find((item) => item.id === existing.container_id);
        if (current && Number(current.camera_capacity) - currentUsed >= cameraCount) {
          candidates = [current];
        }
      }
      candidates.sort((a, b) => {
        const usedA = usedByContainer.get(a.id) -
          (existingIsActive && a.id === existing?.container_id ? Number(existing.camera_count) : 0);
        const usedB = usedByContainer.get(b.id) -
          (existingIsActive && b.id === existing?.container_id ? Number(existing.camera_count) : 0);
        return (a.camera_capacity - usedA - cameraCount) -
          (b.camera_capacity - usedB - cameraCount);
      });
      const selected = candidates[0];
      if (!selected) {
        await client.query("ROLLBACK");
        return null;
      }
      await client.query(
        `INSERT INTO cloud_container_assignments
          (user_id, mac_address, container_id, camera_count)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (user_id, mac_address) DO UPDATE SET
          container_id = EXCLUDED.container_id,
          camera_count = EXCLUDED.camera_count,
          updated_at = CURRENT_TIMESTAMP`,
        [userId, normMac, selected.id, cameraCount]
      );
      await client.query("COMMIT");
      return selected;
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  }

  async listAdminCustomers() {
    const { rows } = await this.pool.query(
      `SELECT u.id, u.email, u.name, u.phone, u.company_name, u.organization, u.place, u.created_at,
        d.mac_address, d.device_name, d.max_cameras,
        CASE WHEN d.last_seen_at >= CURRENT_TIMESTAMP - INTERVAL '3 minutes'
          THEN 'online' ELSE 'offline' END AS device_status,
        d.last_seen_at, s.status AS subscription_status, s.expires_at,
        s.selected_classes
       FROM users u
       LEFT JOIN devices d ON d.user_id = u.id
       LEFT JOIN subscriptions s ON s.user_id = d.user_id AND s.mac_address = d.mac_address
       WHERE u.role = 'customer'
       ORDER BY u.created_at DESC`
    );
    return rows.map((row) => ({
      ...row,
      selected_classes: parseJsonSafe(row.selected_classes, []),
      subscription_status:
        row.subscription_status === "active" && row.expires_at && new Date(row.expires_at) > new Date()
          ? "active"
          : row.subscription_status === "active"
            ? "expired"
            : row.subscription_status || "unpaid",
    }));
  }

  async setUserRole(userId, role) {
    await this.pool.query("UPDATE users SET role = $1 WHERE id = $2", [role, userId]);
  }

  async setUserRoleByEmail(email, role) {
    await this.pool.query(
      "UPDATE users SET role = $1 WHERE email = $2",
      [role, email.toLowerCase()]
    );
  }

  async saveThreatEvent(ev) {
    const normMac = normalizeMac(ev.mac_address);
    const createdAt = ev.timestamp ? new Date(Number(ev.timestamp) * 1000) : new Date();
    await this.pool.query(
      `INSERT INTO threat_events (
        alert_id, user_id, mac_address, camera_id, threat_class, confidence, score,
        direction, vehicle_class, faces_json, snapshot_url, crop_url, video_url, overview,
        duration_seconds, created_at
       ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11, $12, $13, $14, $15, $16)
       ON CONFLICT (alert_id) DO UPDATE SET overview = EXCLUDED.overview`,
      [
        ev.alert_id,
        ev.user_id,
        normMac,
        ev.camera_id,
        ev.threat_class,
        Number(ev.confidence || 0),
        Number(ev.score || 0),
        ev.direction || null,
        ev.vehicle_class || null,
        JSON.stringify(ev.faces || []),
        ev.snapshot_url || null,
        ev.crop_url || null,
        ev.video_url || null,
        ev.overview || "",
        Number(ev.duration_seconds || 0),
        createdAt,
      ]
    );
    return { ...ev, mac_address: normMac, created_at: createdAt.toISOString() };
  }

  async updateEventMedia({ alertId, snapshotUrl = null, cropUrl = null, videoUrl = null }) {
    await this.pool.query(
      `UPDATE threat_events SET
        snapshot_url = COALESCE($1, snapshot_url),
        crop_url = COALESCE($2, crop_url),
        video_url = COALESCE($3, video_url)
       WHERE alert_id = $4`,
      [snapshotUrl, cropUrl, videoUrl, alertId]
    );
    const { rows } = await this.pool.query(
      "SELECT * FROM threat_events WHERE alert_id = $1",
      [alertId]
    );
    return rows[0] || null;
  }

  async getEventsForUser(userId, { days = 30, macAddress = null, threatClass = null, limit = 500 } = {}) {
    const values = [userId, Number(days) || 30];
    const clauses = [
      "user_id = $1",
      "created_at >= CURRENT_TIMESTAMP - make_interval(days => $2)",
    ];
    if (macAddress) {
      values.push(normalizeMac(macAddress));
      clauses.push(`mac_address = $${values.length}`);
    }
    if (threatClass) {
      values.push(threatClass);
      clauses.push(`threat_class = $${values.length}`);
    }
    values.push(Math.min(2000, Number(limit) || 500));
    const { rows } = await this.pool.query(
      `SELECT * FROM threat_events WHERE ${clauses.join(" AND ")}
       ORDER BY created_at DESC LIMIT $${values.length}`,
      values
    );
    return rows.map((row) => ({
      ...row,
      faces: parseJsonSafe(row.faces_json, []),
    }));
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
    const normMac = macAddress ? normalizeMac(macAddress) : null;
    const client = await this.pool.connect();
    let rows;
    try {
      await client.query("BEGIN");
      ({ rows } = await client.query(
        `INSERT INTO user_notifications
          (user_id, mac_address, kind, title, message, payload_json, dedupe_key)
         VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7)
         ON CONFLICT (user_id, dedupe_key) WHERE dedupe_key IS NOT NULL DO NOTHING
         RETURNING id, created_at`,
        [userId, normMac, kind, title, message, JSON.stringify(payload), dedupeKey]
      ));
      if (rows.length === 0 && dedupeKey) {
        ({ rows } = await client.query(
          `SELECT id, created_at FROM user_notifications
           WHERE user_id = $1 AND dedupe_key = $2`,
          [userId, dedupeKey]
        ));
      }
      if (!rows[0]) throw new Error("Unable to persist user notification");
      if (enqueuePush) {
        await client.query(
          `INSERT INTO push_delivery_outbox
            (notification_id, user_id, account_user_id, kind)
           SELECT $1, recipient.user_id, $2, $3
           FROM (
             SELECT $2::VARCHAR AS user_id
             UNION
             SELECT beneficiary_user_id
             FROM account_beneficiaries
             WHERE account_user_id = $2
           ) AS recipient
           ON CONFLICT (notification_id, user_id) DO NOTHING`,
          [rows[0].id, userId, kind]
        );
      }
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
    return {
      id: rows[0].id,
      user_id: userId,
      mac_address: normMac,
      kind,
      title,
      message,
      payload,
      is_read: false,
      created_at: rows[0].created_at,
    };
  }

  async getNotificationsForUser(userId, limit = 100) {
    const { rows } = await this.pool.query(
      `SELECT id, user_id, mac_address, kind, title, message, payload_json, is_read, created_at
       FROM user_notifications WHERE user_id = $1 ORDER BY created_at DESC LIMIT $2`,
      [userId, Number(limit) || 100]
    );
    return rows.map((row) => ({
      ...row,
      payload: parseJsonSafe(row.payload_json, {}),
    }));
  }

  async markNotificationsRead(userId) {
    await this.pool.query(
      "UPDATE user_notifications SET is_read = TRUE WHERE user_id = $1",
      [userId]
    );
  }

  async savePushSubscription({ userId, endpoint, p256dh, auth }) {
    await this.pool.query(
      `INSERT INTO web_push_subscriptions (user_id, endpoint, p256dh, auth)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT (endpoint) DO UPDATE SET
        user_id = EXCLUDED.user_id,
        p256dh = EXCLUDED.p256dh,
        auth = EXCLUDED.auth,
        updated_at = CURRENT_TIMESTAMP`,
      [userId, endpoint, p256dh, auth]
    );
  }

  async deletePushSubscription(userId, endpoint) {
    const result = await this.pool.query(
      "DELETE FROM web_push_subscriptions WHERE user_id = $1 AND endpoint = $2",
      [userId, endpoint]
    );
    return result.rowCount > 0;
  }

  async getPushSubscriptionsForUser(userId) {
    const { rows } = await this.pool.query(
      `SELECT endpoint, p256dh, auth FROM web_push_subscriptions
       WHERE user_id = $1 ORDER BY id`,
      [userId]
    );
    return rows;
  }

  async claimPushDeliveries({ limit = 20, lockDurationMs = 60000 } = {}) {
    const { rows } = await this.pool.query(
      `WITH pending AS (
         SELECT id FROM push_delivery_outbox
         WHERE delivered_at IS NULL AND failed_at IS NULL
           AND next_attempt_at <= CURRENT_TIMESTAMP
           AND (locked_until IS NULL OR locked_until < CURRENT_TIMESTAMP)
         ORDER BY next_attempt_at, id
         LIMIT $1
         FOR UPDATE SKIP LOCKED
       )
       UPDATE push_delivery_outbox AS job
       SET locked_until = CURRENT_TIMESTAMP + ($2 * INTERVAL '1 millisecond')
       FROM pending
       WHERE job.id = pending.id
       RETURNING job.id, job.notification_id, job.user_id, job.account_user_id,
         job.kind, job.attempts`,
      [Math.max(1, Math.min(100, Number(limit) || 20)), Number(lockDurationMs) || 60000]
    );
    return rows;
  }

  async markPushDeliveryDelivered(id) {
    await this.pool.query(
      `UPDATE push_delivery_outbox
       SET delivered_at = CURRENT_TIMESTAMP, locked_until = NULL, last_error = NULL
       WHERE id = $1`,
      [id]
    );
  }

  async retryPushDelivery({ id, error, delayMs, maxAttempts }) {
    await this.pool.query(
      `UPDATE push_delivery_outbox
       SET attempts = attempts + 1,
           locked_until = NULL,
           last_error = $2,
           next_attempt_at = CASE
             WHEN attempts + 1 >= $4 THEN next_attempt_at
             ELSE CURRENT_TIMESTAMP + ($3 * INTERVAL '1 millisecond')
           END,
           failed_at = CASE
             WHEN attempts + 1 >= $4 THEN CURRENT_TIMESTAMP
             ELSE NULL
           END
       WHERE id = $1 AND delivered_at IS NULL`,
      [id, error, Number(delayMs) || 30000, Number(maxAttempts) || 8]
    );
  }

  async getDeviceRules(userId, macAddress = "DEFAULT") {
    const { rows } = await this.pool.query(
      "SELECT rules_json FROM device_rules WHERE user_id = $1 AND mac_address = $2",
      [userId, normalizeMac(macAddress)]
    );
    return rows[0] ? parseJsonSafe(rows[0].rules_json, {}) : {};
  }

  async upsertDeviceRules(userId, macAddress = "DEFAULT", rules = {}) {
    const normMac = normalizeMac(macAddress);
    await this.pool.query(
      `INSERT INTO device_rules (user_id, mac_address, rules_json)
       VALUES ($1, $2, $3::jsonb)
       ON CONFLICT (user_id, mac_address) DO UPDATE SET
        rules_json = EXCLUDED.rules_json, updated_at = CURRENT_TIMESTAMP`,
      [userId, normMac, JSON.stringify(rules)]
    );
    return rules;
  }

  async close() {
    if (this.pool) {
      await this.pool.end();
      this.pool = null;
    }
  }
}
