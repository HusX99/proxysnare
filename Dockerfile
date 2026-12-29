# syntax=docker/dockerfile:1

FROM node:22-alpine AS builder

WORKDIR /build

COPY package.json LICENSE README.md ./
COPY src/ ./src/
COPY bin/ ./bin/
COPY packaging/build-release.js ./packaging/build-release.js

RUN node packaging/build-release.js --standalone-only \
    && (cd dist && sha256sum -c SHA256SUMS.txt)

FROM node:22-alpine

ARG VERSION=2.5.2
ARG REVISION=unknown

LABEL org.opencontainers.image.title="ProxySnare" \
      org.opencontainers.image.description="Zero-dependency HTTP Repeater, Intercepting Proxy, DevTools & Firecrawl defense (PS_ECDH_V2)" \
      org.opencontainers.image.url="https://github.com/HusX99/proxysnare" \
      org.opencontainers.image.source="https://github.com/HusX99/proxysnare" \
      org.opencontainers.image.documentation="https://github.com/HusX99/proxysnare/blob/main/docs/PACKAGING.md" \
      org.opencontainers.image.vendor="HusX99" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

RUN apk upgrade --no-cache \
    && rm -rf /usr/local/lib/node_modules/npm \
           /usr/local/lib/node_modules/corepack \
           /usr/local/bin/npm \
           /usr/local/bin/npx \
           /usr/local/bin/corepack \
           /usr/local/bin/yarn \
           /usr/local/bin/yarnpkg \
           /opt/yarn-* \
    && install -d -m 0755 /usr/share/proxysnare /usr/share/doc/proxysnare

COPY --from=builder --chmod=0755 /build/dist/proxysnare-cli.cjs /usr/local/bin/proxysnare
COPY --from=builder --chmod=0644 /build/dist/proxysnare-guard.js /usr/share/proxysnare/proxysnare-guard.js
COPY --from=builder --chmod=0644 /build/dist/SRI.txt /usr/share/proxysnare/SRI.txt
COPY --from=builder --chmod=0644 /build/LICENSE /usr/share/doc/proxysnare/LICENSE

WORKDIR /home/node
USER node

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/proxysnare"]
CMD ["--help"]
