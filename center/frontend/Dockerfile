FROM node:20-alpine@sha256:fb4cd12c85ee03686f6af5362a0b0d56d50c58a04632e6c0fb8363f609372293 AS build

WORKDIR /app
COPY frontend_shared frontend_shared
COPY center/frontend/package.json center/frontend/package.json
COPY center/frontend/pnpm-lock.yaml center/frontend/pnpm-lock.yaml
COPY center/frontend/pnpm-workspace.yaml center/frontend/pnpm-workspace.yaml
COPY center/frontend/tsconfig.json center/frontend/vite.config.ts center/frontend/index.html center/frontend/
COPY center/frontend/src center/frontend/src
WORKDIR /app/center/frontend
RUN corepack enable && corepack prepare pnpm@10.13.1 --activate && pnpm install --frozen-lockfile && pnpm run build

FROM nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10
COPY --from=build /app/center/frontend/dist /usr/share/nginx/html
COPY center/frontend/nginx.conf /etc/nginx/conf.d/default.conf
