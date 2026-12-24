# ── Dashboard: built once into plain files ──
FROM node:22-slim AS dashboard
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY app ./app
COPY components ./components
COPY lib ./lib
COPY public ./public
COPY next.config.mjs postcss.config.mjs tailwind.config.ts tsconfig.json ./
RUN NEXT_TELEMETRY_DISABLED=1 npx next build

# ── Server ──
FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    THREATMAPX_DATA_DIR=/data THREATMAPX_FRONTEND_DIR=/app/out THREATMAPX_GEOIP_DB=/app/geoip/country.mmdb
WORKDIR /app/backend
COPY backend/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/threatmapx ./threatmapx
COPY agent/threatmapx_agent.py /app/agent/threatmapx_agent.py
RUN python -m threatmapx.fetch_geoip /app/geoip/country.mmdb \
    && useradd --system --uid 10001 threatmapx && mkdir /data && chown threatmapx /data
COPY --from=dashboard /src/out /app/out
USER threatmapx
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/session', timeout=4)"]
# One worker on purpose: detection keeps short-term counts in memory.
CMD ["uvicorn", "threatmapx.app:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
