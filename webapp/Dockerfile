# REA Web: the REA reverse-engineering engine behind a mobile web interface.
FROM node:24-bookworm-slim

# chromium: website analysis over CDP; procps: REA's process supervision on Linux;
# binutils: disassembly through REA's objdump provider; fonts: legible screenshots.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      chromium procps binutils tar gzip ca-certificates tini \
      fonts-liberation fonts-noto-core fonts-noto-cjk \
 && rm -rf /var/lib/apt/lists/*

ENV NODE_ENV=production \
    CHROMIUM_PATH=/usr/bin/chromium \
    DATA_DIR=/app/data \
    PORT=10000

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund && npm cache clean --force
COPY . .
RUN mkdir -p /app/data && chown -R node:node /app/data

USER node
EXPOSE 10000
HEALTHCHECK --interval=60s --timeout=5s CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||10000)+'/healthz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["node", "server.mjs"]
