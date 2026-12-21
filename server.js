import http from "node:http";
import path from "node:path";
import dotenv from "dotenv";
import { fileURLToPath } from "node:url";
import { loadBackendConfig } from "./src/config.js";
import { PostgresStore } from "./src/db.js";
import { createBackendApp } from "./src/app.js";

const backendDirectory = path.dirname(fileURLToPath(import.meta.url));
const deploymentEnvPath = path.resolve(backendDirectory, "..", ".env");
dotenv.config({ path: deploymentEnvPath });

async function main() {
  const config = loadBackendConfig();
  const requiredSecrets = [
    ["INTERNAL_API_SECRET", config.internalSecret],
    ["COOKIE_SECRET", config.cookieSecret],
    ["CLOUD_TOKEN_SECRET", config.cloudTokenSecret],
  ];
  for (const [name, value] of requiredSecrets) {
    const secretLength = Buffer.byteLength(value || "");
    if (secretLength === 0) {
      throw new Error(`${name} is missing; set it in ${deploymentEnvPath} or the process environment`);
    }
    if (secretLength < 32) {
      throw new Error(`${name} must contain at least 32 bytes`);
    }
  }
  const hasDatabaseUrl = Boolean(config.postgres.connectionString);
  const hasPostgresFields = Boolean(
    config.postgres.host && config.postgres.user && config.postgres.password
  );
  if (!hasDatabaseUrl && !hasPostgresFields) {
    throw new Error("Set DATABASE_URL or POSTGRES_HOST, POSTGRES_USER, and POSTGRES_PASSWORD");
  }
  if (
    process.env.NODE_ENV === "production" &&
    config.postgres.sslEnabled &&
    !config.postgres.sslCaBase64
  ) {
    throw new Error("POSTGRES_SSL_CA_BASE64 must be configured for verified PostgreSQL TLS in production");
  }
  const credentialKey = process.env.DEVICE_CREDENTIAL_KEY || "";
  const parsedCredentialKey = /^[0-9a-f]{64}$/i.test(credentialKey)
    ? Buffer.from(credentialKey, "hex")
    : Buffer.from(credentialKey, "base64");
  if (parsedCredentialKey.length !== 32) {
    throw new Error("DEVICE_CREDENTIAL_KEY must encode exactly 32 bytes as base64 or 64-character hex");
  }
  if (!config.adminBootstrapEmail) {
    throw new Error("ADMIN_BOOTSTRAP_EMAIL must be configured");
  }
  const store = new PostgresStore(config.postgres);
  await store.init();
  await store.setUserRoleByEmail(config.adminBootstrapEmail, "admin");

  const app = createBackendApp({ store, config });
  const server = http.createServer(app);
  app.locals.attachWebSocket(server);

  server.listen(config.port, config.host, () => {
    console.log(
      `VigorVision Express.js Backend listening on http://${config.host}:${config.port} (PostgreSQL=${config.postgres.host || "DATABASE_URL"}/${config.postgres.database})`
    );
  });
}

main().catch((err) => {
  console.error("Failed to start Express.js backend:", err);
  process.exit(1);
});
