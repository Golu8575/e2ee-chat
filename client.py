# client.py
import socketio
import threading
import uuid
import time
import json
import os
from crypto_utils import (
    generate_rsa_keypair,
    export_public_key_pem,
    import_public_key_pem,
    rsa_encrypt_with_pubkey,
    rsa_decrypt_with_privkey,
    rsa_sign,
    rsa_verify_signature,
    generate_aes_key,
    aes_gcm_encrypt,
    aes_gcm_decrypt,
    b64, ub64, export_private_key_pem, import_private_key_pem
)

SERVER_URL = "http://localhost:5000"  # change to your server host/port after deployment

sio = socketio.Client(reconnection=True)

# client state
username = None
_privkey = None        # RSA private key object
_pubkey_pem = None     # my public key PEM string
known_pubkeys = {}     # username -> RSA pubkey object
aes_sessions = {}      # username -> last AES key bytes (ephemeral; regenerated per message)
sent_messages_local = {}  # message_id -> metadata

# optional key persistence: save RSA private PEM to disk to reuse identity across runs
KEY_DIR = os.path.join(os.path.expanduser("~"), ".e2ee_chat")
PRIVATE_KEY_FILE = os.path.join(KEY_DIR, "private.pem")
PUBLIC_KEY_FILE = os.path.join(KEY_DIR, "public.pem")

def save_keys_to_disk(priv_pem: str, pub_pem: str):
    os.makedirs(KEY_DIR, exist_ok=True)
    with open(PRIVATE_KEY_FILE, "w") as f:
        f.write(priv_pem)
    with open(PUBLIC_KEY_FILE, "w") as f:
        f.write(pub_pem)

def load_keys_from_disk():
    if os.path.exists(PRIVATE_KEY_FILE) and os.path.exists(PUBLIC_KEY_FILE):
        with open(PRIVATE_KEY_FILE, "r") as f:
            priv_pem = f.read()
        with open(PUBLIC_KEY_FILE, "r") as f:
            pub_pem = f.read()
        return priv_pem, pub_pem
    return None, None

def prepare_identity(ask_username=True):
    global username, _privkey, _pubkey_pem
    # If keys exist on disk, reuse them
    priv_pem, pub_pem = load_keys_from_disk()
    if priv_pem and pub_pem:
        try:
            _privkey = import_private_key_pem(priv_pem)
            _pubkey_pem = pub_pem
            print("[*] Loaded keys from disk.")
        except Exception:
            priv_pem = pub_pem = None

    if not _privkey:
        # generate
        priv, pub = generate_rsa_keypair()
        _privkey = priv
        _pubkey_pem = export_public_key_pem(pub)
        # persist keys
        save_keys_to_disk(export_private_key_pem(_privkey), _pubkey_pem)
        print("[*] Generated new RSA keypair and saved to disk.")

    if ask_username:
        username = input("Enter your username: ").strip()
        if not username:
            print("Username cannot be empty. Exiting.")
            exit(1)

def connect_and_register():
    sio.connect(SERVER_URL)
    sio.emit("register", {"username": username, "public_key": _pubkey_pem})

# ------------- socket handlers -------------
@sio.on("connect")
def on_connect():
    print("[*] Connected to server.")

@sio.on("register_response")
def on_register_response(data):
    if data.get("success"):
        print(f"[*] Registered as {data.get('username')}")
    else:
        print("[!] Registration failed:", data.get("error"))
        sio.disconnect()

@sio.on("users_online")
def on_users_online(data):
    """
    data = {"users": [...], "pubkeys": {username: pem, ...}}
    """
    users = data.get("users", [])
    pubkeys = data.get("pubkeys", {})
    print("[*] Users online:", users)
    # import pubkeys
    for u, pem in pubkeys.items():
        try:
            known_pubkeys[u] = import_public_key_pem(pem)
        except Exception:
            # skip invalid
            pass

@sio.on("message")
def on_message(data):
    """
    Server forwarded encrypted message (or fetched when online).
    data holds full encrypted payload (identical to what was sent by sender).
    We'll just notify user about incoming message and store into a local buffer.
    """
    sender = data.get("sender")
    mid = data.get("message_id")
    in_reply_to = data.get("in_reply_to")
    timestamp = data.get("timestamp")
    # Store in a local temp buffer for user to view
    # We'll immediately try to decrypt (if encrypted_key is for us)
    try:
        enc_key_b64 = data.get("encrypted_key_b64")
        if not enc_key_b64:
            print("[!] Incoming message missing encrypted AES key. Skipping.")
            return

        enc_key = ub64(enc_key_b64)
        aes_key = rsa_decrypt_with_privkey(enc_key, _privkey)

        nonce = ub64(data.get("nonce_b64"))
        ciphertext = ub64(data.get("ciphertext_b64"))
        tag = ub64(data.get("tag_b64"))
        plaintext_bytes = aes_gcm_decrypt(nonce, ciphertext, tag, aes_key)
        plaintext = plaintext_bytes.decode()

        signature = ub64(data.get("signature_b64"))
        verified = False
        if sender in known_pubkeys:
            verified = rsa_verify_signature(nonce + ciphertext + tag, signature, known_pubkeys[sender])

        # present message summary
        print("\n--- New message received ---")
        print(f"From   : {sender}")
        print(f"ID     : {mid}")
        if in_reply_to:
            print(f"InReplyTo: {in_reply_to}")
        print(f"Time   : {time.ctime(timestamp)}")
        print(f"Text   : {plaintext}")
        print(f"Signed : {'yes' if verified else 'no'}")
        print("--- end message ---\n")

        # store locally to allow reply/mark seen later
        sent_messages_local[mid] = {
            "sender": sender,
            "recipient": username,
            "text": plaintext,
            "timestamp": timestamp,
            "in_reply_to": in_reply_to,
            "status": "delivered"  # will change to 'seen' when marked
        }

        # Auto-send seen? we won't auto send; user can run "seen <message_id>" or "seen all"
        # Optionally, to auto mark seen uncomment:
        # sio.emit("mark_seen", {"username": username, "message_id": mid})

    except Exception as e:
        print(f"[!] Failed to decrypt/process incoming message: {e}")

@sio.on("message_stored")
def on_message_stored(data):
    print(f"[+] Server stored message {data.get('message_id')} for {data.get('recipient')}")

@sio.on("fetched_messages")
def on_fetched_messages(data):
    msgs = data.get("messages", [])
    print(f"[*] Fetched {len(msgs)} messages (server-side stored).")
    for m in msgs:
        # let on_message handle decryption/display by reusing structure
        on_message(m)

@sio.on("marked_seen")
def on_marked_seen(data):
    print(f"[✓] Marked seen: {data.get('message_id')}")

@sio.on("seen")
def on_seen(data):
    """
    Notification that someone has seen your message
    data: {"message_id": ..., "from": "<username>"}
    """
    mid = data.get("message_id")
    who = data.get("from")
    print(f"[✓] Your message {mid} was seen by {who}")
    if mid in sent_messages_local:
        sent_messages_local[mid]["status"] = f"seen by {who}"

@sio.on("error")
def on_error(data):
    print("[!] Server error:", data.get("error"))

# ------------- send / helper flows -------------
def send_plaintext(recipient: str, text: str, in_reply_to: str = None):
    if recipient == username:
        print("Cannot send to yourself.")
        return
    if recipient not in known_pubkeys:
        print(f"[!] Don't have {recipient}'s public key yet. Ask them to connect or wait for users_online event.")
        return

    aes_key = generate_aes_key()
    nonce, ciphertext, tag = aes_gcm_encrypt(text.encode(), aes_key)

    recipient_pub = known_pubkeys[recipient]
    enc_key = rsa_encrypt_with_pubkey(aes_key, recipient_pub)

    sig_data = nonce + ciphertext + tag
    signature = rsa_sign(sig_data, _privkey)

    message_id = str(uuid.uuid4())
    payload = {
        "sender": username,
        "recipient": recipient,
        "message_id": message_id,
        "encrypted_key_b64": b64(enc_key),
        "nonce_b64": b64(nonce),
        "ciphertext_b64": b64(ciphertext),
        "tag_b64": b64(tag),
        "signature_b64": b64(signature),
        "timestamp": int(time.time()),
        "in_reply_to": in_reply_to
    }
    # send to server (server stores & forwards)
    sio.emit("message", payload)
    sent_messages_local[message_id] = {"recipient": recipient, "text": text, "status": "sent", "timestamp": payload["timestamp"]}
    print(f"[→] Sent message id={message_id} to {recipient}")

def fetch_messages():
    sio.emit("fetch_messages", {"username": username})

def mark_seen(message_id: str):
    sio.emit("mark_seen", {"username": username, "message_id": message_id})

def interactive_loop():
    print("\nCommands:\n  send          - send a message\n  reply <id>    - reply to a message id\n  fetch         - fetch queued messages from server\n  seen <id>     - mark a message id as seen\n  seen all      - mark all fetched messages seen\n  users         - show known users\n  exit          - quit\n")
    while True:
        try:
            cmd = input("cmd> ").strip()
            if not cmd:
                continue
            parts = cmd.split()
            if parts[0] == "send":
                to = input("Send to: ").strip()
                text = input("Message: ")
                send_plaintext(to, text)
            elif parts[0] == "reply":
                if len(parts) < 2:
                    print("Usage: reply <message_id>")
                    continue
                mid = parts[1]
                if mid not in sent_messages_local:
                    print(f"No local record for {mid}. You can `fetch` to load server-side messages.")
                    # still allow reply by asking details
                to = input("Reply to (username): ").strip()
                text = input("Message: ")
                send_plaintext(to, text, in_reply_to=mid)
            elif parts[0] == "fetch":
                fetch_messages()
            elif parts[0] == "seen":
                if len(parts) < 2:
                    print("Usage: seen <message_id> | seen all")
                    continue
                if parts[1] == "all":
                    # mark all known messages seen
                    for mid in list(sent_messages_local.keys()):
                        # only mark those where we are recipient
                        meta = sent_messages_local[mid]
                        if meta.get("recipient") == username or meta.get("sender") != username:
                            mark_seen(mid)
                    continue
                else:
                    mid = parts[1]
                    mark_seen(mid)
            elif parts[0] == "users":
                print("Known users:", list(known_pubkeys.keys()))
            elif parts[0] == "exit":
                print("Exiting...")
                sio.disconnect()
                break
            else:
                print("Unknown command.")
        except KeyboardInterrupt:
            print("Interrupted, exiting.")
            sio.disconnect()
            break
        except Exception as e:
            print("Error:", e)

def main():
    prepare_identity(ask_username=True)
    connect_and_register()
    # start interactive loop
    interactive_loop()

if __name__ == "__main__":
    main()

