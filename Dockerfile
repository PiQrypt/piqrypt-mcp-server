FROM node:22-slim

# Python engine: the open AISS standard with the native post-quantum backend
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-venv \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/piqrypt-venv \
    && /opt/piqrypt-venv/bin/pip install --no-cache-dir --disable-pip-version-check \
        "aiss-standard[post-quantum-native]>=2.1.0,<3"

WORKDIR /app
COPY package.json package-lock.json tsconfig.json ./
RUN npm ci --ignore-scripts
COPY src ./src
RUN npm run build && npm prune --omit=dev

# Keys and events live in /data (HOME), mount a volume there to keep them
RUN mkdir -p /data && chown node:node /data
ENV HOME=/data \
    USERPROFILE=/data \
    PIQRYPT_PYTHON=/opt/piqrypt-venv/bin/python
VOLUME /data
USER node

ENTRYPOINT ["node", "/app/dist/index.js"]
