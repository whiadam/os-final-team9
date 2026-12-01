#!/usr/bin/env bash
# Starts a fresh server with its own certificate and users file, runs the
# attack lab against it, then prints the server's SECURITY log lines.
#
#   ./tests/run_attack_lab.sh [build_dir]
set -uo pipefail
BUILD=$(cd "${1:-build}" && pwd)
HERE=$(cd "$(dirname "$0")/.." && pwd)
PORT=${PORT:-$((5700 + RANDOM % 200))}
WORK=$(mktemp -d /tmp/attack_lab.XXXXXX)

"$HERE/scripts/make_certs.sh" "$WORK" > /dev/null

# The server won't run as root. If we are root (like in a container), run it
# as "nobody" and give nobody the files it needs.
RUN=()
if [ "$(id -u)" -eq 0 ]; then
    chown -R nobody "$WORK"
    RUN=(runuser -u nobody --)
fi

${RUN[@]+"${RUN[@]}"} "$BUILD/chat_server" --port "$PORT" --cert "$WORK/server.crt" --key "$WORK/server.key" \
    --users "$WORK/users.db" > "$WORK/server.log" 2>&1 &
SERVER=$!
for _ in $(seq 50); do
    grep -q listening "$WORK/server.log" 2>/dev/null && break
    sleep 0.1
done

"$BUILD/attacker" --port "$PORT" --ca "$WORK/server.crt"
CODE=$?

# Signal the server itself (when run as root, $SERVER is runuser, which
# doesn't pass signals on).
pkill -INT -f "chat_server --port $PORT " 2>/dev/null
wait $SERVER 2>/dev/null
echo
echo "== server SECURITY log (evidence for the report) =="
grep SECURITY "$WORK/server.log"
rm -rf "$WORK"
exit $CODE
