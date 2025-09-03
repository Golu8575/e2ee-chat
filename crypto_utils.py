# crypto_utils.py
import os
import base64
from typing import Tuple
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256

# ---------------- RSA helpers ----------------
def generate_rsa_keypair(bits: int = 2048) -> Tuple[RSA.RsaKey, RSA.RsaKey]:
    key = RSA.generate(bits)
    return key, key.publickey()

def export_public_key_pem(pub: RSA.RsaKey) -> str:
    return pub.export_key(format="PEM").decode()

def export_private_key_pem(priv: RSA.RsaKey) -> str:
    return priv.export_key(format="PEM").decode()

def import_public_key_pem(pem: str) -> RSA.RsaKey:
    return RSA.import_key(pem.encode())

def import_private_key_pem(pem: str) -> RSA.RsaKey:
    return RSA.import_key(pem.encode())

def rsa_encrypt_with_pubkey(data: bytes, pubkey: RSA.RsaKey) -> bytes:
    cipher = PKCS1_OAEP.new(pubkey)
    return cipher.encrypt(data)

def rsa_decrypt_with_privkey(ciphertext: bytes, privkey: RSA.RsaKey) -> bytes:
    cipher = PKCS1_OAEP.new(privkey)
    return cipher.decrypt(ciphertext)

def rsa_sign(data: bytes, privkey: RSA.RsaKey) -> bytes:
    h = SHA256.new(data)
    signer = pkcs1_15.new(privkey)
    return signer.sign(h)

def rsa_verify_signature(data: bytes, signature: bytes, pubkey: RSA.RsaKey) -> bool:
    h = SHA256.new(data)
    verifier = pkcs1_15.new(pubkey)
    try:
        verifier.verify(h, signature)
        return True
    except (ValueError, TypeError):
        return False

# ---------------- AES-GCM helpers ----------------
def aes_gcm_encrypt(plaintext: bytes, key: bytes) -> tuple:
    """
    Returns (nonce, ciphertext, tag) as bytes. Key must be 16/24/32 bytes.
    We'll use 32-byte keys.
    """
    nonce = os.urandom(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return nonce, ciphertext, tag

def aes_gcm_decrypt(nonce: bytes, ciphertext: bytes, tag: bytes, key: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)

# ---------------- base64 helpers ----------------
def b64(e: bytes) -> str:
    return base64.b64encode(e).decode()

def ub64(s: str) -> bytes:
    return base64.b64decode(s.encode())

# ---------------- helpers to create ephemeral key ----------------
def generate_aes_key(length: int = 32) -> bytes:
    return os.urandom(length)

