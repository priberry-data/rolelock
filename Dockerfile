# Rolelock demo: scans the three fake apps in demo/ and serves a small HTML report.
# Run it with `docker compose up` from this folder, then open http://127.0.0.1:8088/
# With plain `docker run`, publish the port on this machine only: `docker run -p 127.0.0.1:8088:8088 ...`. The
# server listens on every interface inside the container, so `-p 8088:8088` would open it to your whole network.
#
# - Node LTS on Alpine, pinned by version and digest.
# - It runs the published bundle (cli/dist: one .mjs file plus the parser's .wasm), which has no dependencies, so
#   nothing is installed and the image has no node_modules. Build dist/ first if you changed src/ (npm run build).
# - Runs as the unprivileged `node` user. The app writes nothing, so a read-only root file system works.
# - npm, npx and yarn are removed from the final image: nothing installs at run time.
# - Alpine's packages are upgraded at build time, so a fix published after the pinned image (busybox, 7 Dec 2026)
#   is in the image without waiting for a new Node image.

FROM node:26.13.1-alpine3.23@sha256:39d8c143e60e99ae98f014bebea1e72fc96d3c9bdf9504bc3a27af5c05bfa39f
ENV NODE_ENV=production
RUN apk upgrade --no-cache && \
    rm -rf /usr/local/lib/node_modules /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
           /usr/local/bin/yarn /usr/local/bin/yarnpkg /opt/yarn-*
WORKDIR /app
COPY cli/package.json ./package.json
COPY cli/dist ./dist
COPY cli/scripts/report-html.mjs ./scripts/report-html.mjs
USER node
EXPOSE 8088
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:8088/healthz').then(r => process.exit(r.ok ? 0 : 1), () => process.exit(1))"]
ENTRYPOINT ["node", "scripts/report-html.mjs"]
CMD ["--serve", "8088", "--host", "0.0.0.0", "/demo/clinic-booking", "/demo/clinic-booking-fixed", "/demo/loyalty-tricky"]
