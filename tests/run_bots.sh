#!/usr/bin/env bash
# Starts the server and N bot clients that chat in two groups, then shuts down.
#
#   ./tests/run_bots.sh [N] [build_dir]
#
# Bot 0 makes group 1 ("os") and bot 1 makes group 2 ("games"). Even bots
# join group 1, odd bots join group 2, then everyone sends a few messages.
# Each bot's output goes to /tmp/bot_<i>.log.

set -euo pipefail
N=${1:-5}
BUILD=${2:-build}
PORT=${PORT:-5599}

"$BUILD/chat_server" --port "$PORT" > /tmp/bot_server.log 2>&1 &
SERVER=$!
trap 'kill -INT $SERVER 2>/dev/null || true' EXIT
sleep 0.3

bot() {
    local i=$1 group=$(( $1 % 2 + 1 ))
    {
        echo "/login bot$i"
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
    } | "$BUILD/chat_client" --port "$PORT" > "/tmp/bot_$i.log" 2>&1
}

for i in $(seq 0 $((N - 1))); do bot "$i" & done
wait $(jobs -p | grep -v "^$SERVER$") 2>/dev/null || true

echo "== what bot0 (group 1) saw =="
cat /tmp/bot_0.log
echo
echo "== server log =="
cat /tmp/bot_server.log
