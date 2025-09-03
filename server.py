# server.py
import socketio
from flask import Flask
import eventlet
import eventlet.wsgi
from typing import Dict, List
import time

sio = socketio.Server(cors_allowed_origins="*")
app = Flask(__name__)
app.wsgi_app = socketio.WSGIApp(sio, app.wsgi_app)

# In-memory stores (for demo). Use DB for persistence in production.
connected_users: Dict[str, str] = {}     # username -> sid
user_pubkeys: Dict[str, str] = {}        # username -> public_key_pem
message_store: Dict[str, List[dict]] = {}  # recipient -> list of message objects

def broadcast_users():
    sio.emit("users_online", {"users": list(connected_users.keys()), "pubkeys": user_pubkeys})

@sio.event
def connect(sid, environ):
    print(f"[+] Connected: {sid}")

@sio.event
def register(sid, data):
    """
    data = {"username": str, "public_key": "<PEM string>"}
    """
    username = data.get("username")
    public_key = data.get("public_key")
    if not username or not public_key:
        sio.emit("register_response", {"success": False, "error": "Missing username or public_key"}, to=sid)
        return

    # Replace old session if present (optional)
    old = connected_users.get(username)
    if old and old != sid:
        print(f"[!] Replacing existing session for {username}")

    connected_users[username] = sid
    user_pubkeys[username] = public_key
    message_store.setdefault(username, [])  # ensure list exists

    sio.emit("register_response", {"success": True, "username": username}, to=sid)
    broadcast_users()
    print(f"[+] Registered {username} -> {sid}")

@sio.event
def message(sid, data):
    """
    Expects full encrypted payload (server stores+forwards, never decrypts).
    data must include at least:
      - sender
      - recipient
      - message_id
      - encrypted_key_b64
      - nonce_b64
      - ciphertext_b64
      - tag_b64
      - signature_b64
      - timestamp (optional)
      - in_reply_to (optional)
    """
    recipient = data.get("recipient")
    sender = data.get("sender")

    if not recipient or not sender or not data.get("message_id"):
        sio.emit("error", {"error": "Invalid message payload"}, to=sid)
        return

    # store message for recipient (so offline recipients can fetch later)
    msg_obj = {
        "sender": sender,
        "recipient": recipient,
        "message_id": data["message_id"],
        "encrypted_key_b64": data.get("encrypted_key_b64"),
        "nonce_b64": data.get("nonce_b64"),
        "ciphertext_b64": data.get("ciphertext_b64"),
        "tag_b64": data.get("tag_b64"),
        "signature_b64": data.get("signature_b64"),
        "timestamp": data.get("timestamp", int(time.time())),
        "in_reply_to": data.get("in_reply_to"),
        "seen": False,
        "seen_by": None
    }
    message_store.setdefault(recipient, []).append(msg_obj)

    # forward to recipient if online
    if recipient in connected_users:
        recipient_sid = connected_users[recipient]
        sio.emit("message", msg_obj, to=recipient_sid)

    # ack back to sender that message was stored/sent
    sio.emit("message_stored", {"message_id": data["message_id"], "recipient": recipient}, to=sid)
    print(f"[>] Stored message {data['message_id']} from {sender} -> {recipient}")

@sio.event
def fetch_messages(sid, data):
    """
    Client requests queued messages:
      data = {"username": "<your username>"}
    Server returns list of stored messages for that username
    """
    username = data.get("username")
    if not username:
        sio.emit("error", {"error": "Missing username in fetch_messages"}, to=sid)
        return
    msgs = message_store.get(username, [])
    # send entire list (client will process and then optionally request to delete or mark)
    sio.emit("fetched_messages", {"messages": msgs}, to=sid)
    print(f"[*] Sent {len(msgs)} messages to {username}")

@sio.event
def mark_seen(sid, data):
    """
    Recipient notifies server that they 'saw' a message.
    data = {"username": recipient, "message_id": "..."}
    Server will update store and notify original sender if online.
    """
    username = data.get("username")
    message_id = data.get("message_id")
    if not username or not message_id:
        sio.emit("error", {"error": "Missing fields in mark_seen"}, to=sid)
        return

    # find message in store for username
    msgs = message_store.get(username, [])
    found = None
    for m in msgs:
        if m["message_id"] == message_id:
            found = m
            break

    if not found:
        sio.emit("error", {"error": f"Message {message_id} not found for {username}"}, to=sid)
        return

    found["seen"] = True
    found["seen_by"] = username
    # notify the sender
    sender = found["sender"]
    if sender in connected_users:
        sio.emit("seen", {"message_id": message_id, "from": username}, to=connected_users[sender])
    # Optionally, keep message in store (now marked seen) or remove it. We'll keep it.
    sio.emit("marked_seen", {"message_id": message_id, "username": username}, to=sid)
    print(f"[✓] {username} marked message {message_id} as seen (notify {sender})")

@sio.event
def disconnect(sid):
    # remove any username mapped to this sid
    to_remove = None
    for u, s in connected_users.items():
        if s == sid:
            to_remove = u
            break
    if to_remove:
        del connected_users[to_remove]
        # user_pubkeys keeps key (optional to remove)
        broadcast_users()
        print(f"[-] {to_remove} disconnected.")

if __name__ == "__main__":
    print("[*] Starting E2EE server on http://0.0.0.0:5000")
    eventlet.wsgi.server(eventlet.listen(("0.0.0.0", 5000)), app)

