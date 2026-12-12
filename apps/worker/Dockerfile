# Build from the repo root: docker build -f apps/worker/Dockerfile .
FROM node:22-bookworm-slim AS build
ENV PNPM_HOME=/pnpm PATH=/pnpm:$PATH CI=true
RUN corepack enable && corepack prepare pnpm@10.28.0 --activate \
 && apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY . .
RUN pnpm install --frozen-lockfile && pnpm db:generate \
 && pnpm --filter @tracea/contracts --filter @tracea/domain --filter @tracea/db --filter @tracea/worker build
ENV NODE_ENV=production
USER node
CMD ["node", "apps/worker/dist/main.js"]
HEALTHCHECK CMD node -e "const s=require(\"fs\").statSync(\"/tmp/tracea-worker.alive\");process.exit(Date.now()-s.mtimeMs<60000?0:1)"
