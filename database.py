"""Database helpers for the Password Manager project.

This module owns all SQLite operations:
- creates the required tables
- seeds the default login account
- authenticates the user
- stores and retrieves encrypted password records
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import sqlite3
from pathlib import Path
from typing import Optional


DATABASE_PATH = Path(__file__).resolve().with_name("passwords.db")
DEFAULT_USERNAME = "admin"
DEFAULT_PASSWORD = "admin123"

PBKDF2_ITERATIONS = 390_000
SALT_SIZE = 16


def get_connection() -> sqlite3.Connection:
	"""Return a SQLite connection configured for row access."""

	connection = sqlite3.connect(DATABASE_PATH)
	connection.row_factory = sqlite3.Row
	return connection


def _hash_password(password: str, salt: bytes) -> str:
	"""Create a secure PBKDF2 hash for authentication."""

	password_hash = hashlib.pbkdf2_hmac(
		"sha256",
		password.encode("utf-8"),
		salt,
		PBKDF2_ITERATIONS,
	)
	return base64.urlsafe_b64encode(password_hash).decode("utf-8")


def initialize_database() -> None:
	"""Create tables if they do not already exist and seed the default user."""

	try:
		with get_connection() as connection:
			cursor = connection.cursor()

			cursor.execute(
				"""
				CREATE TABLE IF NOT EXISTS users (
					username TEXT PRIMARY KEY,
					password_hash TEXT NOT NULL,
					salt TEXT NOT NULL
				)
				"""
			)

			cursor.execute(
				"""
				CREATE TABLE IF NOT EXISTS passwords (
					id INTEGER PRIMARY KEY AUTOINCREMENT,
					website TEXT NOT NULL,
					username TEXT NOT NULL,
					password TEXT NOT NULL
				)
				"""
			)

			cursor.execute("SELECT username FROM users WHERE username = ?", (DEFAULT_USERNAME,))
			existing_user = cursor.fetchone()
			if existing_user is None:
				salt = os.urandom(SALT_SIZE)
				cursor.execute(
					"""
					INSERT INTO users (username, password_hash, salt)
					VALUES (?, ?, ?)
					""",
					(
						DEFAULT_USERNAME,
						_hash_password(DEFAULT_PASSWORD, salt),
						base64.urlsafe_b64encode(salt).decode("utf-8"),
					),
				)

			connection.commit()
	except sqlite3.Error as exc:
		raise RuntimeError(f"Failed to initialize the database: {exc}") from exc


def get_user(username: str) -> Optional[sqlite3.Row]:
	"""Return a user row for the given username, if it exists."""

	with get_connection() as connection:
		cursor = connection.cursor()
		cursor.execute("SELECT username, password_hash, salt FROM users WHERE username = ?", (username,))
		return cursor.fetchone()


def authenticate_user(username: str, password: str) -> Optional[sqlite3.Row]:
	"""Validate login credentials and return the matching user row on success."""

	user = get_user(username)
	if user is None:
		return None

	salt = base64.urlsafe_b64decode(user["salt"])
	candidate_hash = _hash_password(password, salt)
	if hmac.compare_digest(candidate_hash, user["password_hash"]):
		return user
	return None


def add_password(website: str, username: str, encrypted_password: str) -> None:
	"""Insert a new encrypted password record."""

	try:
		with get_connection() as connection:
			connection.execute(
				"INSERT INTO passwords (website, username, password) VALUES (?, ?, ?)",
				(website, username, encrypted_password),
			)
			connection.commit()
	except sqlite3.Error as exc:
		raise RuntimeError(f"Failed to add password: {exc}") from exc


def get_all_passwords() -> list[sqlite3.Row]:
	"""Return every stored password record ordered by newest first."""

	with get_connection() as connection:
		cursor = connection.cursor()
		cursor.execute("SELECT id, website, username, password FROM passwords ORDER BY id DESC")
		return cursor.fetchall()


def search_passwords(search_term: str) -> list[sqlite3.Row]:
	"""Return password records that match the website search term."""

	with get_connection() as connection:
		cursor = connection.cursor()
		cursor.execute(
			"""
			SELECT id, website, username, password
			FROM passwords
			WHERE website LIKE ?
			ORDER BY id DESC
			""",
			(f"%{search_term}%",),
		)
		return cursor.fetchall()


def get_password_by_id(record_id: int) -> Optional[sqlite3.Row]:
	"""Return a single password record by primary key."""

	with get_connection() as connection:
		cursor = connection.cursor()
		cursor.execute("SELECT id, website, username, password FROM passwords WHERE id = ?", (record_id,))
		return cursor.fetchone()


def update_password(record_id: int, website: str, username: str, encrypted_password: str) -> None:
	"""Update an existing password record."""

	try:
		with get_connection() as connection:
			cursor = connection.cursor()
			cursor.execute(
				"""
				UPDATE passwords
				SET website = ?, username = ?, password = ?
				WHERE id = ?
				""",
				(website, username, encrypted_password, record_id),
			)
			if cursor.rowcount == 0:
				raise RuntimeError("Password record not found.")
			connection.commit()
	except sqlite3.Error as exc:
		raise RuntimeError(f"Failed to update password: {exc}") from exc


def delete_password(record_id: int) -> None:
	"""Delete a password record by id."""

	try:
		with get_connection() as connection:
			cursor = connection.cursor()
			cursor.execute("DELETE FROM passwords WHERE id = ?", (record_id,))
			if cursor.rowcount == 0:
				raise RuntimeError("Password record not found.")
			connection.commit()
	except sqlite3.Error as exc:
		raise RuntimeError(f"Failed to delete password: {exc}") from exc
