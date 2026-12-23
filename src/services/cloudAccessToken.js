import crypto from "node:crypto";

const TOKEN_ISSUER = "vigorvision-backend";
const TOKEN_AUDIENCE = "vigorvision-cloud";

function encodeJson(value) {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

export function issueCloudAccessToken({
  userId,
  macAddress,
  requestedClasses,
  cameraCount,
  containerId,
  intrusionRules,
  secret,
  ttlSeconds,
}) {
  if (!secret || Buffer.byteLength(secret) < 32) {
    throw new Error("CLOUD_TOKEN_SECRET must contain at least 32 bytes");
  }
  const now = Math.floor(Date.now() / 1000);
  const payload = encodeJson({
    iss: TOKEN_ISSUER,
    aud: TOKEN_AUDIENCE,
    sub: userId,
    mac_id: macAddress,
    classes: requestedClasses,
    camera_count: cameraCount,
    container_id: containerId,
    intrusion_rules: intrusionRules,
    iat: now,
    exp: now + ttlSeconds,
  });
  const signature = crypto
    .createHmac("sha256", secret)
    .update(payload)
    .digest("base64url");
  return { token: `${payload}.${signature}`, expires_at: new Date((now + ttlSeconds) * 1000).toISOString() };
}

