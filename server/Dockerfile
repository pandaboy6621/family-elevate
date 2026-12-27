# syntax=docker/dockerfile:1.7
# ---- build: compile TypeScript, then keep only production deps ----
FROM node:22-bookworm-slim AS build
WORKDIR /app
# Toolchain only in case better-sqlite3 has no prebuilt binary for this platform.
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ \
    && rm -rf /var/lib/apt/lists/*
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json ./
COPY src ./src
COPY public ./public
RUN npm run build && npm prune --omit=dev

# ---- runtime ----
FROM node:22-bookworm-slim
ARG VERSION=dev
LABEL org.opencontainers.image.title="Family Elevate server" \
      org.opencontainers.image.description="Temporary admin rights for family Windows PCs, approved from your phone with a passkey" \
      org.opencontainers.image.source="https://github.com/pandaboy6621/family-elevate" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}"
ENV NODE_ENV=production \
    ELEVATE_VERSION=${VERSION} \
    DB_PATH=/data/elevate.db \
    PORT=3000 \
    HOST=0.0.0.0
WORKDIR /app
COPY --from=build --chown=root:root /app/node_modules ./node_modules
COPY --from=build --chown=root:root /app/dist ./dist
COPY --from=build --chown=root:root /app/public ./public
COPY --from=build --chown=root:root /app/package.json ./
# The Windows agent, served to PCs at install (/agent/setup.ps1, /agent/claim). It lives in the
# repository's windows/ folder: build with  --build-context agent=../windows
COPY --from=agent --chown=root:root setup.ps1 install.ps1 FamilyElevate.Common.psm1 FamilyElevate.User.psm1 \
     Agent.ps1 Notifier.ps1 RequestAdmin.ps1 RequestAdmin.vbs uninstall.ps1 update-passkeys.ps1 set-uac-account.ps1 \
     unattended-mode.ps1 update-key.json ./agent/
# Built by CI into credprov/bin (empty apart from .gitkeep otherwise): the UAC prompt tile and, in
# releases, the signed update manifest.
COPY --from=agent --chown=root:root credprov/bin/ ./agent/
# `docker exec elevate elevate <command>` runs the admin CLI.
RUN printf '#!/bin/sh\nexec node /app/dist/cli.js "$@"\n' > /usr/local/bin/elevate \
    && chmod 755 /usr/local/bin/elevate \
    && mkdir -p /data && chown node:node /data
USER node
VOLUME ["/data"]
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/healthz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"
CMD ["node", "dist/index.js"]
