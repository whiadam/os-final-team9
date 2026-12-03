#!/usr/bin/env bash
# Starts the server and N bot clients that chat in two groups, then shuts down.
#
#   ./tests/run_bots.sh [N] [build_dir]
#
# Bot 0 makes group 1 ("os") and bot 1 makes group 2 ("games"). Even bots
# join group 1, odd bots join group 2, then everyone sends a few messages.
# Each bot's output goes to /tmp/bot_<i>.log. Uses a throwaway certificate
# and users file, so it doesn't touch your real ones.

set -uo pipefail
N=${1:-5}
BUILD=$(cd "${2:-build}" && pwd)
HERE=$(cd "$(dirname "$0")/.." && pwd)
PORT=${PORT:-5599}
WORK=$(mktemp -d /tmp/bots.XXXXXX)
"$HERE/scripts/make_certs.sh" "$WORK" > /dev/null

RUN=()
if [ "$(id -u)" -eq 0 ]; then  # the server refuses to run as root
    chown -R nobody "$WORK"
    RUN=(runuser -u nobody --)
fi
${RUN[@]+"${RUN[@]}"} "$BUILD/chat_server" --port "$PORT" --cert "$WORK/server.crt" --key "$WORK/server.key" \
    --users "$WORK/users.db" > /tmp/bot_server.log 2>&1 &
SERVER=$!
sleep 0.5

bot() {
    local i=$1 group=$(( $1 % 2 + 1 ))
    {
        echo "/login bot$i botpassword$i"
        if [ "$i" -lt 2 ]; then
            if [ "$i" -eq 0 ]; then echo "/create os"; else echo "/sleep 150"; echo "/create games"; fi
        else
            echo "/sleep 300"
            echo "/join $group"
        fi
        echo "/sleep 500"
        for k in 1 2 3; do echo "hello $k from bot$i"; echo "/sleep 100"; done
        echo "/sleep 1000"
        echo "/quit"
    } | "$BUILD/chat_client" --port "$PORT" --ca "$WORK/server.crt" > "/tmp/bot_$i.log" 2>&1
}

PIDS=()
for i in $(seq 0 $((N - 1))); do bot "$i" & PIDS+=($!); done
wait "${PIDS[@]}"

pkill -INT -f "chat_server --port $PORT " 2>/dev/null
wait $SERVER 2>/dev/null
rm -rf "$WORK"

echo "== what bot0 (group 1) saw =="
cat /tmp/bot_0.log
echo
echo "== server log =="
cat /tmp/bot_server.log
