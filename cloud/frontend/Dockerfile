FROM node:20-alpine@sha256:fb4cd12c85ee03686f6af5362a0b0d56d50c58a04632e6c0fb8363f609372293 AS build

WORKDIR /app
COPY frontend_shared frontend_shared
COPY cloud/frontend/package.json cloud/frontend/package.json
COPY cloud/frontend/pnpm-lock.yaml cloud/frontend/pnpm-lock.yaml
COPY cloud/frontend/pnpm-workspace.yaml cloud/frontend/pnpm-workspace.yaml
COPY cloud/frontend/tsconfig.json cloud/frontend/vite.config.ts cloud/frontend/index.html cloud/frontend/
COPY cloud/frontend/src cloud/frontend/src
WORKDIR /app/cloud/frontend
RUN corepack enable && corepack prepare pnpm@10.13.1 --activate && pnpm install --frozen-lockfile && pnpm run build

FROM nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10
COPY --from=build /app/cloud/frontend/dist /usr/share/nginx/html
COPY cloud/frontend/nginx.conf /etc/nginx/conf.d/default.conf
