# One image, one public port: the console serves the UI and proxies /api to the control plane inside the container.
FROM node:22-slim AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
ENV CHAINWARD_STANDALONE=1 NEXT_TELEMETRY_DISABLED=1
RUN npm run build

FROM python:3.12-slim
WORKDIR /app
COPY --from=node:22-slim /usr/local/bin/node /usr/local/bin/node
RUN apt-get update && apt-get install -y --no-install-recommends libstdc++6 && rm -rf /var/lib/apt/lists/*
COPY backend/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/chainward ./chainward
COPY backend/tools ./tools
COPY backend/sdk ./sdk
COPY --from=web /web/.next/standalone ./web
COPY --from=web /web/.next/static ./web/.next/static
COPY deploy/start.sh ./start.sh
RUN useradd --create-home chainward && mkdir /data && chown chainward /data && sed -i 's/\r$//' start.sh
USER chainward
ENV CHAINWARD_VAR_DIR=/data PORT=3000 NODE_ENV=production CHAINWARD_WORKERS=2
# Mount a volume at /data to keep workspaces and keys. Not declared here, because some hosts reject VOLUME.
EXPOSE 3000
HEALTHCHECK --interval=15s --start-period=20s CMD python -c "import os,urllib.request as u; u.urlopen(f'http://127.0.0.1:{os.environ[\"PORT\"]}/api/health', timeout=3)"
CMD ["bash", "start.sh"]
