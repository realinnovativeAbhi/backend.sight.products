FROM node:22-alpine

ENV NODE_ENV=production

WORKDIR /app

ARG VIGORVISION_API_BASE_URL
ARG VITE_VAPID_PUBLIC_KEY

COPY backend/package.json backend/package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund

COPY backend/ ./

RUN npm ci --prefix public --include=dev --no-audit --no-fund \
    && VIGORVISION_API_BASE_URL="${VIGORVISION_API_BASE_URL}" VITE_VAPID_PUBLIC_KEY="${VITE_VAPID_PUBLIC_KEY}" npm run build --prefix public \
    && rm -rf public/node_modules

RUN mkdir -p /app/media

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -qO- http://127.0.0.1:3000/health || exit 1

CMD ["node", "server.js"]
