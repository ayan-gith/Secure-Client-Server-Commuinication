"""Parent server process: accepts clients and routes their events."""
import base64
import fcntl
import hashlib
import json
import os
import select
import signal
import socket
import sqlite3
import threading
import uuid
from datetime import datetime
from cryptography.exceptions import InvalidTag
from auth import (get_history, get_pending_file, initialize_database,
                  list_pending_files, remove_pending_file, save_history,
                  save_group_message, save_pending_file, save_private_message,
                  user_exists)
from config import LOG_FILE, MAX_FILE_SIZE, PORT, RECEIVED_DIR, SERVER_HOST
from security import decrypt_file_bytes, encrypt_file_bytes, get_key
from server_worker import send_pipe, stop_worker, worker_process

STOP_SERVER = False
CHILD_FINISHED = False

def stop_server(_signal, _frame):
    global STOP_SERVER
    STOP_SERVER = True

def child_finished(_signal, _frame):
    global CHILD_FINISHED
    CHILD_FINISHED = True

def log_event(text):
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(LOG_FILE, "a", encoding="utf-8") as log_file:
        fcntl.flock(log_file.fileno(), fcntl.LOCK_EX)
        try:
            log_file.write(f"{datetime.now():%H:%M:%S} {text}\n")
            log_file.flush()
        finally:
            fcntl.flock(log_file.fileno(), fcntl.LOCK_UN)

def close_worker(worker, active_clients):
    active_clients.pop(worker["pid"], None)
    for name in ("event_fd", "command_fd"):
        try:
            os.close(worker[name])
        except OSError:
            pass
def run_server():
    global STOP_SERVER, CHILD_FINISHED
    STOP_SERVER = CHILD_FINISHED = False
    if not hasattr(os, "fork"):
        print("This server needs Ubuntu/Linux because it uses fork().")
        return
    key = get_key(create=True)
    initialize_database()
    RECEIVED_DIR.mkdir(parents=True, exist_ok=True)
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind((SERVER_HOST, PORT))
    server_socket.listen(10)
    server_socket.setblocking(False)
    workers, active_clients = {}, {}
    signal.signal(signal.SIGCHLD, child_finished)
    signal.signal(signal.SIGINT, stop_server)
    signal.signal(signal.SIGTERM, stop_server)
    print(f"[SERVER] PID={os.getpid()} PPID={os.getppid()} "
          f"TID={threading.get_native_id()} listening on {SERVER_HOST}:{PORT}")
    log_event(f"server_started PID={os.getpid()}")

    def send_to_client(pid, message):
        worker = workers.get(pid)
        if worker is None:
            return False
        try:
            send_pipe(worker["command_fd"], {"payload": message})
            return True
        except OSError:
            return False
    def send_to_all(message):
        for client_pid in list(active_clients):
            send_to_client(client_pid, message)
    def handle_event(pid, event):
        worker = workers.get(pid)
        if worker is None:
            return
        kind = event.get("event")
        if kind == "sender_thread_ready":
            worker["sender_tid"] = event["tid"]
            print(f"[THREAD-READY] worker_PID={pid} socket-sender_TID={event['tid']}", flush=True)
        elif kind == "joined":
            active_clients[pid] = event["username"]
            worker["username"] = event["username"]
            line = (f"[JOIN] user={event['username']} worker_PID={pid} "
                    f"worker_PPID={os.getpid()} server_TID={threading.get_native_id()} "
                    f"ip={worker['ip']} AES-GCM")
            print(line, flush=True)
            log_event(line)
        elif kind == "chat":
            username = event["username"]
            sent_at = datetime.now().strftime("%H:%M:%S")
            save_history("group", username, "*", event["text"], sent_at)
            queued = save_group_message(username, event["text"], sent_at, active_clients.values())
            send_to_all({"type": "chat", "from": username, "text": event["text"],
                         "time": sent_at, "sender_pid": pid, "server_pid": os.getpid()})
            if queued:
                send_to_client(pid, {"type": "system", "text":
                                     f"Group message saved to {queued} other user inbox(es)."})
        elif kind == "direct":
            sender, recipient = event["username"], event["to"]
            sent_at = datetime.now().strftime("%H:%M:%S")
            if user_exists(recipient):
                save_history("private", sender, recipient, event["text"], sent_at)
                save_private_message(recipient, sender, event["text"], sent_at)
                reply = f"Message saved in {recipient}'s inbox."
                log_event(f"message_queued from={sender} to={recipient} sender_PID={pid}")
            else:
                reply = f"Account {recipient} does not exist."
            send_to_client(pid, {"type": "system", "text": reply})
        elif kind == "file":
            recipient = event["to"]
            print(f"[IPC] client socket -> worker_PID={pid} -> event pipe -> "
                  f"server_PID={os.getpid()} TID={threading.get_native_id()}", flush=True)
            if not user_exists(recipient):
                send_to_client(pid, {"type": "system", "text": f"Account {recipient} does not exist."})
                return
            file_bytes = base64.b64decode(event["data"], validate=True)
            file_hash = hashlib.sha256(file_bytes).hexdigest()
            if len(file_bytes) > MAX_FILE_SIZE or file_hash != event["sha256"]:
                send_to_client(pid, {"type": "system", "text": "File hash check failed."})
                return
            stored_name = f"{uuid.uuid4().hex}.enc"
            stored_path = RECEIVED_DIR / stored_name
            sent_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            try:
                stored_path.write_bytes(encrypt_file_bytes(file_bytes, key))
                file_id = save_pending_file(
                    recipient, event["username"], event["filename"],
                    stored_name, file_hash, sent_at,
                )
            except (OSError, sqlite3.Error, ValueError) as error:
                try:
                    stored_path.unlink(missing_ok=True)
                except OSError:
                    pass
                send_to_client(pid, {"type": "system", "text": f"File could not be saved: {error}"})
                return
            reply = f"Encrypted file saved for {recipient} (inbox ID {file_id})."
            send_to_client(pid, {"type": "system", "text": reply})
            line = (f"[FILE-QUEUED] id={file_id} from={event['username']} to={recipient} "
                    f"file={event['filename']} hash={file_hash} server_PID={os.getpid()} "
                    f"worker_PID={pid} TID={threading.get_native_id()} "
                    "transport=AES-GCM stored=AES-GCM")
            print(line, flush=True)
            log_event(line)
        elif kind == "list_files":
            send_to_client(pid, {"type": "files", "files": list_pending_files(event["username"])})
        elif kind == "download_file":
            row = get_pending_file(event["username"], event["id"])
            if row is None:
                send_to_client(pid, {"type": "system", "text": "That file is not in your inbox."})
                return
            sender, filename, stored_name, file_hash = row
            try:
                encrypted = (RECEIVED_DIR / stored_name).read_bytes()
                file_bytes = decrypt_file_bytes(encrypted, key)
                if hashlib.sha256(file_bytes).hexdigest() != file_hash:
                    raise ValueError("File hash check failed.")
                payload = {"type": "file_data", "id": event["id"], "from": sender,
                           "filename": filename, "sha256": file_hash,
                           "data": base64.b64encode(file_bytes).decode("ascii")}
                send_to_client(pid, payload)
                print(f"[IPC] server_PID={os.getpid()} -> command pipe -> worker_PID={pid} "
                      f"-> socket-sender_TID={worker.get('sender_tid', '?')}", flush=True)
                print(f"[FILE-SENT] id={event['id']} to={event['username']} "
                      f"worker_PID={pid} server_TID={threading.get_native_id()} "
                      "transport=AES-GCM", flush=True)
            except (OSError, ValueError, InvalidTag) as error:
                send_to_client(pid, {"type": "system", "text": f"Could not read pending file: {error}"})
        elif kind == "file_received":
            try:
                stored_name = remove_pending_file(event["username"], event["id"])
                if stored_name:
                    (RECEIVED_DIR / stored_name).unlink(missing_ok=True)
                    log_event(f"file_downloaded id={event['id']} user={event['username']}")
            except (OSError, sqlite3.Error) as error:
                log_event(f"file_cleanup_failed id={event['id']} error={error}")
        elif kind == "history":
            username = active_clients.get(pid, "")
            send_to_client(pid, {"type": "history", "rows": get_history(username, event["search"])})
        elif kind == "bad_file":
            send_to_client(pid, {"type": "system", "text": "File hash check failed."})
        elif kind == "login_failed":
            log_event(f"login_rejected ip={event['ip']}")
        elif kind == "left":
            active_clients.pop(pid, None)
            log_event(f"disconnected user={event['username']} PID={pid}")
    try:
        while not STOP_SERVER:
            read_fds = [server_socket] + [item["event_fd"] for item in workers.values()]
            ready_fds, _, _ = select.select(read_fds, [], [], 0.5)
            for ready in ready_fds:
                if ready == server_socket:
                    client_socket, address = server_socket.accept()
                    client_socket.setblocking(True)
                    command_read, command_write = os.pipe()
                    event_read, event_write = os.pipe()
                    pid = os.fork()
                    if pid == 0:
                        os.close(command_write)
                        os.close(event_read)
                        server_socket.close()
                        for old_worker in workers.values():
                            for name in ("event_fd", "command_fd"):
                                try:
                                    os.close(old_worker[name])
                                except OSError:
                                    pass
                        signal.signal(signal.SIGINT, signal.SIG_IGN)
                        signal.signal(signal.SIGTERM, stop_worker)
                        try:
                            worker_process(client_socket, command_read, event_write, key, address)
                        finally:
                            os._exit(0)
                    os.close(command_read)
                    os.close(event_write)
                    client_socket.close()
                    os.set_blocking(event_read, False)
                    workers[pid] = {"pid": pid, "event_fd": event_read,
                                    "command_fd": command_write, "buffer": bytearray(), "ip": address[0]}
                    print(f"[ACCEPT] client_IP={address[0]} worker_PID={pid} server_PID={os.getpid()}")
                else:
                    pid = next((key for key, item in workers.items()
                                if item["event_fd"] == ready), None)
                    if pid is None:
                        continue
                    worker = workers[pid]
                    try:
                        chunk = os.read(ready, 65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        close_worker(worker, active_clients)
                        workers.pop(pid, None)
                        continue
                    worker["buffer"].extend(chunk)
                    while b"\n" in worker["buffer"]:
                        line, _, rest = worker["buffer"].partition(b"\n")
                        worker["buffer"] = bytearray(rest)
                        try:
                            handle_event(pid, json.loads(line.decode("utf-8")))
                        except (ValueError, KeyError, sqlite3.Error, OSError) as error:
                            log_event(f"event_error worker_PID={pid} error={error}")
            if CHILD_FINISHED:
                CHILD_FINISHED = False
                while True:
                    try:
                        child_pid, _ = os.waitpid(-1, os.WNOHANG)
                    except ChildProcessError:
                        break
                    if child_pid == 0:
                        break
                    active_clients.pop(child_pid, None)
    finally:
        server_socket.close()
        for pid in list(workers):
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        for worker in list(workers.values()):
            try:
                os.waitpid(worker["pid"], 0)
            except ChildProcessError:
                pass
            close_worker(worker, active_clients)
        log_event("server_stopped")
        print("Socket server stopped.")

if __name__ == "__main__":
    run_server()
