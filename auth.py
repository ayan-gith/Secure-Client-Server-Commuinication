"""SQLite accounts and message storage."""

import hashlib
import hmac
import re
import secrets
import sqlite3

from config import DATA_DIR, DATABASE_FILE

MAX_LOGIN_TRIES = 3


def open_database():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    database = sqlite3.connect(DATABASE_FILE, timeout=10)
    database.execute("PRAGMA busy_timeout = 10000")
    return database


def initialize_database():
    database = open_database()
    try:
        database.execute(
            """CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                salt TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                blocked INTEGER NOT NULL DEFAULT 0
            )"""
        )
        database.execute(
            """CREATE TABLE IF NOT EXISTS inbox (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                recipient TEXT NOT NULL,
                sender TEXT NOT NULL,
                message TEXT NOT NULL,
                sent_at TEXT NOT NULL,
                kind TEXT NOT NULL DEFAULT 'private'
            )"""
        )
        inbox_columns = {row[1] for row in database.execute("PRAGMA table_info(inbox)")}
        if "kind" not in inbox_columns:
            database.execute("ALTER TABLE inbox ADD COLUMN kind TEXT NOT NULL DEFAULT 'private'")
        database.execute(
            """CREATE TABLE IF NOT EXISTS chat_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                sender TEXT NOT NULL,
                recipient TEXT NOT NULL,
                message TEXT NOT NULL,
                sent_at TEXT NOT NULL
            )"""
        )
        database.execute(
            """CREATE TABLE IF NOT EXISTS pending_files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                recipient TEXT NOT NULL,
                sender TEXT NOT NULL,
                filename TEXT NOT NULL,
                stored_name TEXT NOT NULL UNIQUE,
                sha256 TEXT NOT NULL,
                sent_at TEXT NOT NULL
            )"""
        )
        database.commit()
    finally:
        database.close()


def register_user(username, password):
    username = username.strip().lower()
    if not re.fullmatch(r"[a-z0-9_]{3,20}", username):
        return False, "Username must be 3-20 letters, numbers, or underscores."
    if len(password) < 6:
        return False, "Password must contain at least 6 characters."
    salt = secrets.token_hex(16)
    password_hash = hashlib.sha256(f"{salt}:{password}".encode()).hexdigest()
    database = open_database()
    try:
        database.execute(
            "INSERT INTO users(username, salt, password_hash) VALUES (?, ?, ?)",
            (username, salt, password_hash),
        )
        database.commit()
        return True, "Account created. Log in from the menu."
    except sqlite3.IntegrityError:
        return False, "That username already exists."
    finally:
        database.close()


def check_login(username, password):
    username = username.strip().lower()
    database = open_database()
    try:
        database.execute("BEGIN IMMEDIATE")
        account = database.execute(
            "SELECT salt, password_hash, failed_attempts, blocked "
            "FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        if account is None:
            database.commit()
            return False, "Account not found. Register first."

        salt, saved_hash, failed, blocked = account
        if blocked or failed >= MAX_LOGIN_TRIES:
            database.execute(
                "UPDATE users SET blocked = 1 WHERE username = ?", (username,)
            )
            database.commit()
            return False, "Account is blocked after three wrong passwords."

        entered_hash = hashlib.sha256(f"{salt}:{password}".encode()).hexdigest()
        if hmac.compare_digest(entered_hash, saved_hash):
            database.execute(
                "UPDATE users SET failed_attempts = 0 WHERE username = ?",
                (username,),
            )
            database.commit()
            return True, "Login successful."

        failed += 1
        blocked = int(failed >= MAX_LOGIN_TRIES)
        database.execute(
            "UPDATE users SET failed_attempts = ?, blocked = ? WHERE username = ?",
            (failed, blocked, username),
        )
        database.commit()
        if blocked:
            return False, "Account blocked after three wrong passwords."
        return False, f"Wrong password. {MAX_LOGIN_TRIES - failed} tries left."
    finally:
        database.close()


def user_exists(username):
    database = open_database()
    try:
        row = database.execute(
            "SELECT 1 FROM users WHERE username = ?", (username.lower(),)
        ).fetchone()
        return row is not None
    finally:
        database.close()


def save_private_message(recipient, sender, message, sent_at):
    database = open_database()
    try:
        database.execute(
            "INSERT INTO inbox(recipient, sender, message, sent_at, kind) "
            "VALUES (?, ?, ?, ?, 'private')",
            (recipient, sender, message, sent_at),
        )
        database.commit()
    finally:
        database.close()


def save_group_message(sender, message, sent_at, connected_users):
    connected_users = set(connected_users)
    database = open_database()
    try:
        users = database.execute("SELECT username FROM users").fetchall()
        recipients = [row[0] for row in users if row[0] != sender and row[0] not in connected_users]
        database.executemany(
            "INSERT INTO inbox(recipient, sender, message, sent_at, kind) "
            "VALUES (?, ?, ?, ?, 'group')",
            [(name, sender, message, sent_at) for name in recipients],
        )
        database.commit()
        return len(recipients)
    finally:
        database.close()


def save_pending_file(recipient, sender, filename, stored_name, file_hash, sent_at):
    database = open_database()
    try:
        cursor = database.execute(
            "INSERT INTO pending_files(recipient, sender, filename, stored_name, sha256, sent_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (recipient, sender, filename, stored_name, file_hash, sent_at),
        )
        database.execute(
            "INSERT INTO chat_history(kind, sender, recipient, message, sent_at) "
            "VALUES ('file', ?, ?, ?, ?)",
            (sender, recipient, f"{filename} | SHA-256 {file_hash}", sent_at),
        )
        database.commit()
        return cursor.lastrowid
    finally:
        database.close()


def list_pending_files(username):
    database = open_database()
    try:
        rows = database.execute(
            "SELECT id, sender, filename, sha256, sent_at FROM pending_files "
            "WHERE recipient = ? ORDER BY id LIMIT 50",
            (username.lower(),),
        ).fetchall()
        return [
            {"id": row[0], "from": row[1], "filename": row[2],
             "sha256": row[3], "time": row[4]}
            for row in rows
        ]
    finally:
        database.close()


def get_pending_file(username, file_id):
    database = open_database()
    try:
        return database.execute(
            "SELECT sender, filename, stored_name, sha256 FROM pending_files "
            "WHERE id = ? AND recipient = ?",
            (file_id, username.lower()),
        ).fetchone()
    finally:
        database.close()


def remove_pending_file(username, file_id):
    database = open_database()
    try:
        row = database.execute(
            "SELECT stored_name FROM pending_files WHERE id = ? AND recipient = ?",
            (file_id, username.lower()),
        ).fetchone()
        if row is None:
            return None
        database.execute(
            "DELETE FROM pending_files WHERE id = ? AND recipient = ?",
            (file_id, username.lower()),
        )
        database.commit()
        return row[0]
    finally:
        database.close()


def take_inbox(username):
    database = open_database()
    try:
        database.execute("BEGIN IMMEDIATE")
        rows = database.execute(
            "SELECT kind, sender, message, sent_at FROM inbox "
            "WHERE recipient = ? ORDER BY id",
            (username,),
        ).fetchall()
        database.execute("DELETE FROM inbox WHERE recipient = ?", (username,))
        database.commit()
        return [
            {"kind": row[0], "from": row[1], "text": row[2], "time": row[3]}
            for row in rows
        ]
    finally:
        database.close()


def save_history(kind, sender, recipient, message, sent_at):
    database = open_database()
    try:
        database.execute(
            "INSERT INTO chat_history(kind, sender, recipient, message, sent_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (kind, sender, recipient, message, sent_at),
        )
        database.commit()
    finally:
        database.close()


def get_history(username, search=""):
    username = username.lower()
    search = search.strip().lower()
    database = open_database()
    try:
        rows = database.execute(
            """SELECT kind, sender, recipient, message, sent_at
            FROM chat_history
            WHERE (kind = 'group' OR sender = ? OR recipient = ?)
            AND (? = '' OR sender LIKE ? OR recipient LIKE ?)
            ORDER BY id DESC LIMIT 30""",
            (username, username, search, f"%{search}%", f"%{search}%"),
        ).fetchall()
        return [
            {
                "kind": row[0],
                "sender": row[1],
                "recipient": row[2],
                "text": row[3],
                "time": row[4],
            }
            for row in rows
        ]
    finally:
        database.close()
