#!/usr/bin/env bash
# Builds the Keycloakify theme jar with Docker (no Node/Java needed on the host).
# Usage: proto/build-theme.sh [theme repo, default ../scoutid-keycloak-theme]
# Output: ./keycloak-theme-for-kc-all-other-versions.jar (what docker-compose.yml mounts)
set -euo pipefail
cd "$(dirname "$0")/.."
theme=$(realpath "${1:-../scoutid-keycloak-theme}")
mkdir -p "$HOME/.m2"
docker build -q -t scoutid-theme-builder proto/theme-builder >/dev/null
docker run --rm -e CI=true -v "$theme":/w -v "$HOME/.m2":/root/.m2 -w /w scoutid-theme-builder \
  sh -c 'pnpm install --frozen-lockfile && pnpm run build-keycloak-theme; rc=$?; chown -R '"$(id -u):$(id -g)"' /w/dist /w/dist_keycloak /w/node_modules 2>/dev/null; exit $rc'
cp "$theme"/dist_keycloak/keycloak-theme-for-kc-all-other-versions.jar .
echo "built keycloak-theme-for-kc-all-other-versions.jar"
