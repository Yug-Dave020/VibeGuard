FROM node:20-alpine AS base
WORKDIR /app

FROM base AS deps
COPY package*.json ./
RUN npm install

FROM base AS builder
COPY --from=deps /app/node_modules ./node_modules
COPY . .
ARG NEXT_PUBLIC_API_URL=http://localhost:8000
ENV NEXT_PUBLIC_API_URL=${NEXT_PUBLIC_API_URL}
RUN npm run build

FROM base AS runner
ENV NODE_ENV=production \
    HOME=/home/appuser

RUN addgroup -S -g 10001 appuser \
    && adduser -S -u 10001 -G appuser -h /home/appuser appuser \
    && mkdir -p /app/.next/cache /home/appuser/.npm \
    && chown -R appuser:appuser /app /home/appuser

COPY --from=builder --chown=appuser:appuser /app/package.json ./package.json
COPY --from=builder --chown=appuser:appuser /app/node_modules ./node_modules
COPY --from=builder --chown=appuser:appuser /app/.next ./.next

EXPOSE 3000

USER appuser

CMD ["npm", "run", "start"]
