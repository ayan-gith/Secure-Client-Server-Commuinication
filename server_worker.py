"""Socket work done by one child process for each client."""
import base64
import binascii
import hashlib
import json
import os
import select
import signal
import socket
import sqlite3
import threading

from cryptography.exceptions import InvalidTag
from auth import check_login, list_pending_files, register_user, take_inbox
from config import MAX_FILE_SIZE
from security import receive_secure, send_secure

MAX_TEXT = 1000
WORKER_STOPPING = False


def send_pipe(pipe_fd, message):
    data = json.dumps(message).encode("utf-8") + b"\n"
    remaining = memoryview(data)
    while remaining:
        count = os.write(pipe_fd, remaining)
        remaining = remaining[count:]


def stop_worker(_signal, _frame):
    global WORKER_STOPPING
    WORKER_STOPPING = True
    raise KeyboardInterrupt


def clean_filename(filename):
    filename = os.path.basename(filename.replace("\\", "/"))
    filename = "".join(char for char in filename if char.isalnum() or char in "._-")
    return filename[:80] or "shared_file.bin"


def login_client(reader, client_socket, event_pipe, key, client_ip):
    while True:
        request = receive_secure(reader, key)
        action = request.get("type")
        username = str(request.get("username", "")).strip().lower()[:32]
        password = str(request.get("password", ""))
        if action == "register":
            ok, message = register_user(username, password)
            inbox, files = [], []
        elif action == "login":
            ok, message = check_login(username, password)
            inbox = take_inbox(username) if ok else []
            files = list_pending_files(username) if ok else []
        else:
            ok, message, inbox, files = False, "Choose Register or Login first.", [], []
        send_secure(client_socket, {
            "type": "login_result", "ok": ok, "message": message,
            "username": username, "pid": os.getpid(), "ppid": os.getppid(),
            "inbox": inbox, "files": files,
        }, key)
        if action == "register" and ok:
            return None
        if ok:
            return username
        send_pipe(event_pipe, {"event": "login_failed", "ip": client_ip})


def make_event(request, username):
    kind = request.get("type")
    if kind == "chat":
        text = str(request.get("text", ""))[:MAX_TEXT].strip()
        return {"event": "chat", "username": username, "text": text} if text else None
    if kind == "direct":
        text = str(request.get("text", ""))[:MAX_TEXT].strip()
        recipient = str(request.get("to", "")).strip().lower()[:32]
        if text and recipient:
            return {"event": "direct", "username": username, "to": recipient, "text": text}
    if kind == "history":
        return {"event": "history", "search": str(request.get("search", ""))[:32]}
    if kind == "list_files":
        return {"event": "list_files", "username": username}
    if kind in ("download_file", "file_received"):
        try:
            file_id = int(request.get("id", 0))
        except (TypeError, ValueError):
            return None
        return {"event": kind, "username": username, "id": file_id}
    if kind == "file":
        recipient = str(request.get("to", "")).strip().lower()[:32]
        if not recipient:
            return None
        file_bytes = base64.b64decode(request.get("data", ""), validate=True)
        file_hash = hashlib.sha256(file_bytes).hexdigest()
        if len(file_bytes) > MAX_FILE_SIZE or file_hash != request.get("sha256"):
            return {"event": "bad_file"}
        return {"event": "file", "username": username, "to": recipient,
                "filename": clean_filename(str(request.get("filename", "shared_file.bin"))),
                "sha256": file_hash, "data": base64.b64encode(file_bytes).decode("ascii")}
    if kind == "quit":
        return {"event": "quit"}
    return None


def worker_process(client_socket, command_pipe, event_pipe, key, address):
    global WORKER_STOPPING
    WORKER_STOPPING = False
    reader = client_socket.makefile("rb")
    stopped = threading.Event()
    send_lock = threading.Lock()
    logged_in = False
    username = None
    try:
        username = login_client(reader, client_socket, event_pipe, key, address[0])
        if username is None:
            return
        logged_in = True
        print(f"[WORKER] user={username} PID={os.getpid()} PPID={os.getppid()} handles socket.", flush=True)

        def send_messages():
            thread_id = threading.get_native_id()
            print(f"[THREAD] name=socket-sender TID={thread_id} "
                  f"PID={os.getpid()} sends encrypted replies.", flush=True)
            send_pipe(event_pipe, {"event": "sender_thread_ready", "tid": thread_id})
            buffer = bytearray()
            while not stopped.is_set():
                try:
                    ready, _, _ = select.select([command_pipe], [], [], 0.2)
                    if not ready:
                        continue
                    chunk = os.read(command_pipe, 65536)
                    if not chunk:
                        stopped.set()
                        return
                    buffer.extend(chunk)
                    while b"\n" in buffer:
                        line, _, rest = buffer.partition(b"\n")
                        buffer = bytearray(rest)
                        command = json.loads(line.decode("utf-8"))
                        payload = command.get("payload")
                        if isinstance(payload, dict):
                            with send_lock:
                                send_secure(client_socket, payload, key)
                except (OSError, ValueError, InvalidTag):
                    stopped.set()
                    return

        threading.Thread(target=send_messages, name="socket-sender", daemon=True).start()
        send_pipe(event_pipe, {"event": "joined", "username": username, "ip": address[0]})
        while not stopped.is_set():
            request = receive_secure(reader, key)
            event = make_event(request, username)
            if event:
                send_pipe(event_pipe, event)
                if event["event"] == "quit":
                    break
    except (EOFError, OSError, ValueError, KeyError, sqlite3.Error,
            binascii.Error, InvalidTag, KeyboardInterrupt):
        pass
    finally:
        stopped.set()
        if logged_in and not WORKER_STOPPING:
            try:
                send_pipe(event_pipe, {"event": "left", "username": username})
            except OSError:
                pass
        try:
            reader.close()
            client_socket.close()
            os.close(command_pipe)
            os.close(event_pipe)
        except OSError:
            pass
