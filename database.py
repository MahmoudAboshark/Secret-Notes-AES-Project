import sqlite3
import os

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from encryption import generate_salt


DATABASE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "secret_notes.db"
)

password_hasher = PasswordHasher()


def get_connection():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    with get_connection() as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                encryption_salt BLOB
            )
        """)

        columns = [
            row["name"]
            for row in conn.execute("PRAGMA table_info(users)")
        ]

        if "encryption_salt" not in columns:
            conn.execute(
                "ALTER TABLE users ADD COLUMN encryption_salt BLOB"
            )

        users = conn.execute("""
            SELECT id FROM users
            WHERE encryption_salt IS NULL
        """).fetchall()

        for user in users:
            conn.execute("""
                UPDATE users
                SET encryption_salt = ?
                WHERE id = ?
            """, (generate_salt(), user["id"]))

        conn.execute("""
            CREATE TABLE IF NOT EXISTS notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                nonce TEXT NOT NULL,
                ciphertext TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id)
                    REFERENCES users(id)
                    ON DELETE CASCADE
            )
        """)

        note_columns = [
            row["name"]
            for row in conn.execute("PRAGMA table_info(notes)")
        ]

        if "title" not in note_columns:
            conn.execute("""
                ALTER TABLE notes
                ADD COLUMN title TEXT NOT NULL DEFAULT 'Untitled Note'
            """)


def create_user(username, password):
    password_hash = password_hasher.hash(password)
    salt = generate_salt()

    try:
        with get_connection() as conn:
            conn.execute("""
                INSERT INTO users
                (username, password_hash, encryption_salt)
                VALUES (?, ?, ?)
            """, (username, password_hash, salt))

        return True

    except sqlite3.IntegrityError:
        return False


def verify_user(username, password):
    with get_connection() as conn:
        user = conn.execute("""
            SELECT id, password_hash
            FROM users
            WHERE username = ?
        """, (username,)).fetchone()

    if user is None:
        return None

    try:
        password_hasher.verify(
            user["password_hash"],
            password
        )
        return user["id"]

    except VerifyMismatchError:
        return None


def get_user_salt(user_id):
    with get_connection() as conn:
        user = conn.execute("""
            SELECT encryption_salt
            FROM users
            WHERE id = ?
        """, (user_id,)).fetchone()

    return user["encryption_salt"] if user else None


def create_note(user_id, title, nonce, ciphertext):
    with get_connection() as conn:
        cursor = conn.execute("""
            INSERT INTO notes
            (user_id, title, nonce, ciphertext)
            VALUES (?, ?, ?, ?)
        """, (user_id, title, nonce, ciphertext))

        return cursor.lastrowid


def get_user_notes(user_id):
    with get_connection() as conn:
        return conn.execute("""
            SELECT id, title, created_at
            FROM notes
            WHERE user_id = ?
            ORDER BY id ASC
        """, (user_id,)).fetchall()


def get_note(note_id, user_id):
    with get_connection() as conn:
        return conn.execute("""
            SELECT id, title, nonce, ciphertext, created_at
            FROM notes
            WHERE id = ? AND user_id = ?
        """, (note_id, user_id)).fetchone()


def delete_note(note_id, user_id):
    with get_connection() as conn:
        cursor = conn.execute("""
            DELETE FROM notes
            WHERE id = ? AND user_id = ?
        """, (note_id, user_id))

        return cursor.rowcount > 0