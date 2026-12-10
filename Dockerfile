# QR Login backend (Project 06) - permanent cloud deployment.
#
# Builds the Dart server (with its bundled SQLite library) and serves the web
# demo and the Android APK from one container. Works on any container host
# (Back4app Containers, Render, ...): the host's HTTPS proxy is trusted, so the
# server puts the public HTTPS name the visitor used into every login QR — no
# address has to be configured. A platform-provided PORT overrides 8080.

FROM dart:3.11 AS build
WORKDIR /app/backend_service
COPY backend_service/pubspec.yaml backend_service/pubspec.lock ./
RUN dart pub get
COPY backend_service/ ./
RUN dart build cli --target=bin/server.dart --output=/app/out

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --create-home --uid 10001 qr
WORKDIR /app/backend_service
COPY --from=build /app/out/bundle/ ./bundle/
COPY web_demo/ /app/web_demo/
COPY documentation/apk/ /app/documentation/apk/
RUN mkdir -p data && chown qr:qr data
USER qr

# The phone recognises "its" server by this id, so it must not change when
# the cloud host wipes the disk on a restart. (Not a secret: it is in every QR.)
ENV QR_SERVER_ID=qZ06lcmd1dZj \
    PORT=8080 \
    QR_TRUST_PROXY=true \
    QR_DISCOVERY_PORT=0 \
    QR_TUNNEL=off
EXPOSE 8080
CMD ["./bundle/bin/server"]
