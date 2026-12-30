# Shared SHA-pinned Fleet CI Tools OCI Image (`ghcr.io/kjgryboski/fleet-ci-gate-tools`)
# Keeps heavy CI-only scanners (@lhci/cli, lighthouse, react-doctor, @stryker-mutator)
# completely out of application lockfiles and Dependabot surfaces.
FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f

LABEL org.opencontainers.image.source="https://github.com/kjgryboski/fleet-ci-gate"

RUN apk add --no-cache coreutils git python3 py3-markdown-it-py ripgrep chromium nss freetype harfbuzz ca-certificates ttf-freefont \
 && git config --system safe.directory '*' \
 && corepack enable \
 && corepack prepare pnpm@12.30.1 --activate

ENV CHROME_PATH=/usr/bin/chromium-browser \
    PUPPETEER_EXECUTABLE_PATH=/usr/bin/chromium-browser \
    PUPPETEER_SKIP_DOWNLOAD=true \
    PATH="/opt/fleet-ci-tools/bin:/opt/fleet-ci-tools/node_modules/.bin:${PATH}"

WORKDIR /opt/fleet-ci-tools
COPY bin/ /opt/fleet-ci-tools/bin/
RUN chmod 0755 /opt/fleet-ci-tools/bin/*
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile --ignore-scripts \
 && chown -R node:node /opt/fleet-ci-tools

USER node
WORKDIR /workspace
ENTRYPOINT ["sh", "-c"]
