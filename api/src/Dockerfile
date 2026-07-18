# api/src/Dockerfile
# Build from repo root context (package.json lives at the repo root)

FROM node:20-slim AS builder
WORKDIR /workspace

# Copy package files (from repo root) and install build deps
COPY package*.json ./
RUN npm ci

# Copy the whole repo into the builder workspace
COPY . .

# ---------- runtime stage ----------
FROM node:20-slim AS runtime

# create non-root user
RUN addgroup --system appgroup && adduser --system --ingroup appgroup appuser

# set app workdir
WORKDIR /usr/src/app

# copy production deps only
COPY --from=builder /workspace/package*.json ./
RUN npm ci --omit=dev --no-audit --no-fund

# copy app source (from repo's api/src) — this now includes src/db, src/config, etc.
COPY --from=builder /workspace/api/src ./

# ensure permissions
RUN chown -R appuser:appgroup /usr/src/app

ENV NODE_ENV=production
EXPOSE 4000

USER appuser
CMD ["node", "index.js"]
