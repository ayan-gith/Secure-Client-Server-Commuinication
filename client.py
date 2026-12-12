"""Client login, chat, inbox, and encrypted file sharing."""
import base64
import binascii
import getpass
import hashlib
import os
import queue
import socket
import subprocess
import threading
from pathlib import Path

from cryptography.exceptions import InvalidTag
from config import CLIENT_HOST, CLIENT_PORT, DOWNLOAD_DIR, MAX_FILE_SIZE
from security import get_key, receive_secure, send_secure


class ClientSession:
    def __init__(self):
        self.connection = None
        self.reader = None
        self.key = None
        self.username = None
        self.worker_pid = None
        self.server_pid = None
        self.connected = False
        self.send_lock = threading.Lock()
        self.output_lock = threading.Lock()
        self.files_list = queue.Queue()
        self.file_data = queue.Queue()
        self.inbox_messages = []
        self.pending_files = []
        self.receiver_thread = None

    def show(self, text):
        with self.output_lock:
            print(f"\n{text}\n", flush=True)

    def show_trace(self, action):
        thread = threading.current_thread()
        with self.output_lock:
            print(f"[CLIENT] {action} | user={self.username or '-'} "
                  f"PID={os.getpid()} PPID={os.getppid()} "
                  f"TID={threading.get_native_id()} thread={thread.name} "
                  f"server_worker_PID={self.worker_pid or '-'} "
                  f"server_parent_PID={self.server_pid or '-'}", flush=True)

    def connect(self):
        try:
            self.key = get_key()
            self.connection = socket.create_connection(
                (CLIENT_HOST, CLIENT_PORT), timeout=5
            )
            self.connection.settimeout(None)
            self.reader = self.connection.makefile("rb")
            return True
        except (OSError, FileNotFoundError) as error:
            print(f"Could not connect. Start the Docker server first: {error}")
            return False

    def register(self):
        if not self.connect():
            return
        username = input("New username (3-20 letters/numbers/_): ").strip()
        password = getpass.getpass("Password (at least 6 characters): ")
        try:
            send_secure(self.connection, {"type": "register", "username": username,
                         "password": password}, self.key)
            result = receive_secure(self.reader, self.key)
            print(result.get("message", "Registration failed."))
        except (OSError, ValueError, EOFError, binascii.Error, InvalidTag) as error:
            print(f"Registration failed: {error}")
        finally:
            self.close()

    def login(self):
        if not self.connect():
            return False
        for attempt in range(3):
            username = input("Username: ").strip()
            password = getpass.getpass("Password: ")
            try:
                send_secure(self.connection, {"type": "login", "username": username,
                             "password": password}, self.key)
                result = receive_secure(self.reader, self.key)
            except (OSError, ValueError, EOFError, binascii.Error, InvalidTag) as error:
                print(f"Login failed: {error}")
                self.close()
                return False
            print(result.get("message", "Login failed."))
            if result.get("ok"):
                self.username = result.get("username", username).lower()
                self.worker_pid = result.get("pid")
                self.server_pid = result.get("ppid")
                self.inbox_messages = result.get("inbox", [])
                self.pending_files = result.get("files", [])
                self.connected = True
                self.show_trace("login complete; AES-GCM TCP socket active")
                self.show(f"Logged in as {self.username}. Server worker PID={self.worker_pid}, "
                          f"server parent PID={self.server_pid}.")
                for message in self.inbox_messages:
                    label = "Group" if message.get("kind") == "group" else "Private"
                    self.show(f"[Inbox {label} message {message['time']}] "
                              f"{message['from']}: {message['text']}")
                if self.pending_files:
                    self.show(f"Inbox has {len(self.pending_files)} pending file(s). "
                              "Choose option 9 to download and open one.")
                self.receiver_thread = threading.Thread(
                    target=self.receive_messages, name="client-receiver", daemon=True
                )
                self.receiver_thread.start()
                return True
            if "blocked" in result.get("message", "").lower():
                break
            if attempt < 2:
                print("If this account is new, register it from the main menu.")
        self.close()
        return False

    def receive_messages(self):
        self.show_trace("receiver thread started")
        try:
            while self.connected:
                message = receive_secure(self.reader, self.key)
                kind = message.get("type")
                if kind == "chat":
                    sender = message.get("from", "unknown")
                    if message.get("private"):
                        self.show(f"[Private {message.get('time')}] {sender}: {message.get('text')}")
                    else:
                        self.show(f"[Group {message.get('time')}] {sender} "
                                  f"(worker PID {message.get('sender_pid')}) -> all connected clients.\n"
                                  f"Route: encrypted socket -> worker process -> server PID "
                                  f"{message.get('server_pid')} -> pipes -> client workers.\n"
                                  f"Message: {message.get('text')}")
                elif kind == "system":
                    self.show(f"[Server] {message.get('text')}")
                elif kind == "files":
                    self.files_list.put(message.get("files", []))
                elif kind == "file_data":
                    self.show_trace("file data received on socket")
                    self.file_data.put(message)
                elif kind == "history":
                    rows = message.get("rows", [])
                    if not rows:
                        self.show("No matching message history.")
                    else:
                        for row in rows:
                            self.show(f"[{row['kind']} {row['time']}] {row['sender']} -> "
                                      f"{row['recipient']}: {row['text']}")
        except (EOFError, OSError, ValueError, KeyError, binascii.Error, InvalidTag) as error:
            if self.connected:
                self.show(f"Server connection ended: {error}")
                self.connected = False

    def send(self, message):
        if not self.connected:
            print("Log in first.")
            return False
        self.show_trace(f"sending {message.get('type')} request")
        try:
            with self.send_lock:
                send_secure(self.connection, message, self.key)
            return True
        except (OSError, ValueError) as error:
            print(f"Could not send: {error}")
            return False

    def show_inbox(self):
        if not self.inbox_messages:
            print("No new messages in this login session.")
        else:
            print("Messages:")
            for message in self.inbox_messages:
                label = "Group" if message.get("kind") == "group" else "Private"
                print(f"[{label} {message['time']}] {message['from']}: {message['text']}")
        files = self.request_pending_files()
        if files:
            print("Pending files:")
            for item in files:
                print(f"ID {item['id']} | {item['from']} | {item['filename']} | {item['time']}")
        else:
            print("No pending files.")

    def send_group_message(self):
        print(f"Group chat: client PID={os.getpid()}, worker PID={self.worker_pid}, "
              f"server parent PID={self.server_pid}; encrypted TCP socket.")
        text = input("Group message: ").strip()
        if text:
            self.send({"type": "chat", "text": text[:1000]})

    def send_private_message(self):
        recipient = input("Recipient username: ").strip().lower()
        text = input(f"Private message to {recipient}: ").strip()
        if recipient and text:
            self.send({"type": "direct", "to": recipient, "text": text[:1000]})

    def send_file(self):
        recipient = input("Share with username: ").strip().lower()
        if not recipient:
            print("Enter the recipient's username.")
            return
        path = Path(input("File path (maximum 1 MB): ").strip().strip('"'))
        try:
            file_bytes = path.read_bytes()
        except OSError as error:
            print(f"Could not read file: {error}")
            return
        if len(file_bytes) > MAX_FILE_SIZE:
            print("Choose a file no larger than 1 MB.")
            return
        file_hash = hashlib.sha256(file_bytes).hexdigest()
        print(f"File: {path.name}\nSize: {len(file_bytes)} bytes\nSHA-256: {file_hash}")
        print("Transfer: AES-GCM encrypted socket; queued copy is encrypted on the server.")
        if input(f"Send this file to {recipient}? [y/N]: ").strip().lower() != "y":
            print("File sharing cancelled.")
            return
        self.send({"type": "file", "to": recipient, "filename": path.name,
                   "data": base64.b64encode(file_bytes).decode("ascii"),
                   "sha256": file_hash})

    def request_pending_files(self):
        while not self.files_list.empty():
            self.files_list.get_nowait()
        if not self.send({"type": "list_files"}):
            return []
        try:
            self.pending_files = self.files_list.get(timeout=5)
            return self.pending_files
        except queue.Empty:
            print("No reply while checking the file inbox.")
            return []

    def receive_file(self):
        files = self.request_pending_files()
        if not files:
            print("No pending files to download.")
            return
        print("Files shared with you:")
        for item in files:
            print(f"ID {item['id']} | {item['from']} | {item['filename']} | "
                  f"{item['time']} | SHA-256 {item['sha256']}")
        try:
            file_id = int(input("Enter file ID to download and open: ").strip())
        except ValueError:
            print("Enter a number from the file list.")
            return
        if not any(item["id"] == file_id for item in files):
            print("That ID is not in your inbox.")
            return
        while not self.file_data.empty():
            self.file_data.get_nowait()
        if not self.send({"type": "download_file", "id": file_id}):
            return
        try:
            message = self.file_data.get(timeout=10)
        except queue.Empty:
            print("The server did not return the file. It remains in your inbox.")
            return
        self.save_received_file(message)

    def save_received_file(self, message):
        self.show_trace("decrypting, checking, and saving file")
        try:
            file_bytes = base64.b64decode(message.get("data", ""), validate=True)
            if len(file_bytes) > MAX_FILE_SIZE:
                raise ValueError("The file is larger than the allowed size.")
            file_hash = hashlib.sha256(file_bytes).hexdigest()
            if file_hash != message.get("sha256"):
                raise ValueError("SHA-256 check failed; file was not saved.")
            user_folder = DOWNLOAD_DIR / self.username
            user_folder.mkdir(parents=True, exist_ok=True)
            filename = Path(message.get("filename", "shared_file.bin")).name
            saved_path = user_folder / filename
            if saved_path.exists() and input(f"{saved_path} exists. Overwrite? [y/N]: ").strip().lower() != "y":
                print("File remains in your inbox; it was not overwritten.")
                return
            saved_path.write_bytes(file_bytes)
        except (OSError, ValueError, TypeError, binascii.Error) as error:
            print(f"Could not save the file: {error}")
            return
        print(f"File from {message.get('from')} saved at {saved_path}. "
              "AES-GCM decrypted; SHA-256 verified.")
        self.send({"type": "file_received", "id": message.get("id")})
        self.pending_files = [item for item in self.pending_files if item["id"] != message.get("id")]
        if input("Open with the default app now? [y/N]: ").strip().lower() == "y":
            try:
                if os.name == "nt":
                    os.startfile(saved_path)
                else:
                    subprocess.Popen(["xdg-open", str(saved_path)])
            except OSError as error:
                print(f"File saved, but no viewer could be opened: {error}")

    def show_history(self):
        search = input("Filter by username, or Enter for all history: ").strip()
        self.send({"type": "history", "search": search})

    def show_process_activity(self):
        self.show_trace("process and thread activity")
        if self.receiver_thread is not None:
            self.show(f"[CLIENT-THREAD] name={self.receiver_thread.name} "
                      f"TID={self.receiver_thread.native_id} alive={self.receiver_thread.is_alive()}")

    def close(self):
        self.connected = False
        if self.connection is not None:
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.connection.close()
            self.connection = None
        if self.reader is not None:
            try:
                self.reader.close()
            except OSError:
                pass
            self.reader = None

    def logout(self):
        if self.connected and self.connection is not None:
            try:
                with self.send_lock:
                    send_secure(self.connection, {"type": "quit"}, self.key)
            except (OSError, ValueError):
                pass
        self.close()
        self.username = None
