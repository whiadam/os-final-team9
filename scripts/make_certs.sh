#!/usr/bin/env bash
# Makes a self-signed TLS certificate for the chat server.
#
#   ./scripts/make_certs.sh [dir]      (default dir: certs)
#
# server.key is the PRIVATE key: mode 0600, and .gitignore keeps it out of git.
# server.crt is public. Clients load it with --ca to trust only our server.
set -euo pipefail
DIR=${1:-certs}
mkdir -p "$DIR"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
    -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -keyout "$DIR/server.key" -out "$DIR/server.crt" 2>/dev/null
chmod 600 "$DIR/server.key"
echo "wrote $DIR/server.crt and $DIR/server.key"
