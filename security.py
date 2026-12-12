"""AES-GCM message helpers used by both the client and server."""

import base64
import json
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from config import KEY_FILE


MESSAGE_CONTEXT = b"os-project-demo"
FILE_CONTEXT = b"os-project-pending-file"
MAX_MESSAGE_SIZE = 2 * 1024 * 1024


def get_key(create=False):
    """Read the shared demo key, or create it when the server starts."""
    KEY_FILE.parent.mkdir(parents=True, exist_ok=True)

    if not KEY_FILE.exists():
        if not create:
            raise FileNotFoundError("Start the local server first so it can create the key file.")
        KEY_FILE.write_bytes(os.urandom(32))

    return KEY_FILE.read_bytes()


def encrypt_message(message, key):
    json_text = json.dumps(message, ensure_ascii=False).encode("utf-8")
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, json_text, MESSAGE_CONTEXT)
    return base64.b64encode(nonce + ciphertext)


def decrypt_message(token, key):
    encrypted_message = base64.b64decode(token, validate=True)
    nonce = encrypted_message[:12]
    ciphertext = encrypted_message[12:]
    json_text = AESGCM(key).decrypt(nonce, ciphertext, MESSAGE_CONTEXT)
    return json.loads(json_text.decode("utf-8"))


def encrypt_file_bytes(file_bytes, key):
    """Encrypt a queued file before it is saved on the server."""
    nonce = os.urandom(12)
    encrypted = AESGCM(key).encrypt(nonce, file_bytes, FILE_CONTEXT)
    return nonce + encrypted


def decrypt_file_bytes(encrypted_file, key):
    """Decrypt a queued file after checking its AES-GCM tag."""
    if len(encrypted_file) < 28:
        raise ValueError("Stored file is incomplete.")
    nonce, ciphertext = encrypted_file[:12], encrypted_file[12:]
    return AESGCM(key).decrypt(nonce, ciphertext, FILE_CONTEXT)


def send_secure(sock, message, key):
    """Send one encrypted JSON message followed by a newline."""
    encrypted_line = encrypt_message(message, key) + b"\n"
    if len(encrypted_line) > MAX_MESSAGE_SIZE:
        raise ValueError("Message is too large.")
    sock.sendall(encrypted_line)


def receive_secure(reader, key):
    """Read and decrypt one newline-delimited message."""
    line = reader.readline(MAX_MESSAGE_SIZE + 1)
    if not line:
        raise EOFError("The other side disconnected.")
    if len(line) > MAX_MESSAGE_SIZE or not line.endswith(b"\n"):
        raise ValueError("Message is too large or incomplete.")
    return decrypt_message(line.strip(), key)
