#!/usr/bin/env bash
# Native build for hosts without Docker (e.g. Render "Node" runtime):
# downloads the Dart SDK and compiles the server with its SQLite library.
set -euo pipefail
DART_VERSION=3.11.1
ROOT="$(cd "$(dirname "$0")" && pwd)"
SDK="$ROOT/.dart-sdk"
if [ ! -x "$SDK/dart-sdk/bin/dart" ]; then
  echo "Downloading Dart $DART_VERSION ..."
  curl -fsSL -o /tmp/dart.zip \
    "https://storage.googleapis.com/dart-archive/channels/stable/release/$DART_VERSION/sdk/dartsdk-linux-x64-release.zip"
  mkdir -p "$SDK"
  if command -v unzip >/dev/null 2>&1; then
    unzip -q /tmp/dart.zip -d "$SDK"
  else
    python3 -m zipfile -e /tmp/dart.zip "$SDK"
    chmod -R +x "$SDK/dart-sdk/bin"
  fi
fi
export PATH="$SDK/dart-sdk/bin:$PATH"
dart --version
cd "$ROOT/backend_service"
dart pub get
dart build cli --target=bin/server.dart --output="$ROOT/out"
ls -la "$ROOT/out/bundle/bin" "$ROOT/out/bundle/lib"
