"""Small set of settings shared by the project files."""

from pathlib import Path
import os


PROJECT_DIR = Path(__file__).resolve().parent
DATA_DIR = PROJECT_DIR / "data"
DATABASE_FILE = DATA_DIR / "users.db"
KEY_FILE = DATA_DIR / "chat.key"
LOG_FILE = DATA_DIR / "server.log"
RECEIVED_DIR = DATA_DIR / "received_files"  # AES-GCM encrypted files waiting for users.
DOWNLOAD_DIR = PROJECT_DIR / "downloads"  # Received files are saved in a user folder.

CLIENT_HOST = "127.0.0.1"  # Client always connects to this computer.
SERVER_HOST = os.environ.get("CHAT_BIND_HOST", "127.0.0.1")
PORT = 5050
CLIENT_PORT = 5051
MAX_FILE_SIZE = 1024 * 1024  # 1 MB
