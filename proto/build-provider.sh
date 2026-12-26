#!/usr/bin/env bash
# Builds the provider from source with Docker (no Java/Maven needed on the host)
# and copies it to target/keycloak-scoutnet-authenticator-proto.jar (what docker-compose.yml mounts).
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p "$HOME/.m2"
docker run --rm -v "$PWD":/w -v "$HOME/.m2":/root/.m2 -w /w maven:3.9-eclipse-temurin-21 ./mvnw -q -DskipTests package
# the container runs as root; give the files back
docker run --rm -v "$PWD":/w -w /w --entrypoint chown maven:3.9-eclipse-temurin-21 -R "$(id -u):$(id -g)" target
jar=$(ls target/keycloak-scoutnet-authenticator-*.jar | grep -v -e proto -e original -e sources | head -1)
cp "$jar" target/keycloak-scoutnet-authenticator-proto.jar
echo "built $jar -> target/keycloak-scoutnet-authenticator-proto.jar"
