"""Encryption helpers for stored passwords.

The app derives a Fernet key from the login password and the stored user salt.
That keeps the project simple for a beginner while still demonstrating secure
encryption with the `cryptography` package.
"""

from __future__ import annotations

import base64

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


PBKDF2_ITERATIONS = 390_000


def derive_key(password: str, salt: bytes) -> bytes:
	"""Derive a URL-safe Fernet key from the login password and salt."""

	kdf = PBKDF2HMAC(
		algorithm=hashes.SHA256(),
		length=32,
		salt=salt,
		iterations=PBKDF2_ITERATIONS,
	)
	return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def encrypt_password(plain_text: str, key: bytes) -> str:
	"""Encrypt a plaintext password and return the token as a string."""

	fernet = Fernet(key)
	return fernet.encrypt(plain_text.encode("utf-8")).decode("utf-8")


def decrypt_password(token: str, key: bytes) -> str:
	"""Decrypt a stored token back into readable text."""

	fernet = Fernet(key)
	return fernet.decrypt(token.encode("utf-8")).decode("utf-8")


__all__ = ["derive_key", "encrypt_password", "decrypt_password", "InvalidToken"]
