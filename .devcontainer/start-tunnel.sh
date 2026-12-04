#!/usr/bin/env bash
# Codespace 每次啟動時執行：授權 VM 的公鑰 + 啟動 WebSocket→SSH 拆封端。
# 全部輸出寫進 ~/tunnel-boot.log，可經拆封端的 /log 路徑從外面讀回來除錯。
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LOG="$HOME/tunnel-boot.log"
exec >>"$LOG" 2>&1
echo "=== start-tunnel $(date -Is) user=$(whoami) root=$ROOT"
mkdir -p "$HOME/.ssh" && chmod 700 "$HOME/.ssh"
touch "$HOME/.ssh/authorized_keys" && chmod 600 "$HOME/.ssh/authorized_keys"
KEY="$(cat "$ROOT/tunnel/vm-key.pub")"
grep -qxF "$KEY" "$HOME/.ssh/authorized_keys" || echo "$KEY" >> "$HOME/.ssh/authorized_keys"
echo "authorized_keys lines: $(wc -l < "$HOME/.ssh/authorized_keys")"
ss -tln 2>/dev/null | grep -E ':(2222|22) ' || echo "WARN: no sshd port listening yet"
command -v python3 >/dev/null 2>&1 || { echo "python3 missing, installing"; sudo apt-get update -qq && sudo apt-get install -y -qq python3; }
pkill -f tun_server.py 2>/dev/null || true
sleep 1
setsid nohup python3 "$ROOT/tunnel/tun_server.py" >>"$HOME/tunnel-server.log" 2>&1 < /dev/null &
echo "tun_server launched"
