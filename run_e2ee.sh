#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$PROJECT_DIR"

echo "== e2ee-chat run script =="
echo "Project dir: $PROJECT_DIR"
echo

# 0. basic checks
command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 not found"; exit 1; }
python3 -V

# 1. Recreate virtualenv cleanly
echo "Removing old .venv (if any) and creating a fresh one..."
rm -rf .venv
python3 -m venv .venv
# activate for the rest of the script
. .venv/bin/activate

# 2. Install dependencies
echo "Upgrading pip and installing requirements..."
pip install --upgrade pip
if [ -f requirements.txt ]; then
  pip install -r requirements.txt
else
  # common packages for Flask + SocketIO + encryption
  pip install flask flask-socketio python-socketio cryptography eventlet
fi

# 3. Start the server (prefer tmux; otherwise background + log)
if command -v tmux >/dev/null 2>&1; then
  echo "tmux found — creating session 'e2ee' with server + two client windows..."
  # kill old session if exists
  tmux kill-session -t e2ee 2>/dev/null || true
  tmux new-session -d -s e2ee -n server "bash -lc 'source \"$PROJECT_DIR/.venv/bin/activate\" && python server.py'"
  tmux new-window -t e2ee -n client1 "bash -lc 'source \"$PROJECT_DIR/.venv/bin/activate\" && python client.py --name client1 || bash -i'"
  tmux new-window -t e2ee -n client2 "bash -lc 'source \"$PROJECT_DIR/.venv/bin/activate\" && python client.py --name client2 || bash -i'"
  echo "tmux session 'e2ee' created."
  echo "Attach to see windows: tmux attach -t e2ee"
else
  echo "tmux not found — starting server in background and creating log file server.log"
  nohup python server.py > server.log 2>&1 &
  echo "Server started in background (pid $!). Log: $PROJECT_DIR/server.log"
  # start sample python clients in background (if client.py exists)
  if [ -f client.py ]; then
    nohup python client.py --name client1 > client1.log 2>&1 &
    nohup python client.py --name client2 > client2.log 2>&1 &
    echo "Started client.py instances in background; logs: client1.log client2.log"
  else
    echo "No client.py found. Open two browser tabs to http://127.0.0.1:5000"
  fi
fi

# 4. Try to open two browser tabs if GUI available
if command -v xdg-open >/dev/null 2>&1; then
  xdg-open "http://127.0.0.1:5000" >/dev/null 2>&1 || true
  xdg-open "http://127.0.0.1:5000" >/dev/null 2>&1 || true
  echo "Opened two browser tabs (if your environment supports it)."
fi

echo
echo "== Done =="
echo "If tmux: run 'tmux attach -t e2ee' to view. Use Ctrl+b then n/p to switch windows."
echo "If background: tail -f server.log"
