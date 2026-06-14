"""Strong password generator used by the GUI."""

from __future__ import annotations

import secrets
import string


def generate_password(
	length: int = 16,
	use_uppercase: bool = True,
	use_lowercase: bool = True,
	use_digits: bool = True,
	use_symbols: bool = True,
) -> str:
	"""Generate a strong random password.

	The function guarantees at least one character from each selected category.
	"""

	if length < 8:
		raise ValueError("Password length should be at least 8 characters.")

	pools = []
	guaranteed = []

	if use_uppercase:
		pools.append(string.ascii_uppercase)
		guaranteed.append(secrets.choice(string.ascii_uppercase))
	if use_lowercase:
		pools.append(string.ascii_lowercase)
		guaranteed.append(secrets.choice(string.ascii_lowercase))
	if use_digits:
		pools.append(string.digits)
		guaranteed.append(secrets.choice(string.digits))
	if use_symbols:
		pools.append("!@#$%^&*()-_=+[]{};:,.<>?/")
		guaranteed.append(secrets.choice("!@#$%^&*()-_=+[]{};:,.<>?/"))

	if not pools:
		raise ValueError("Select at least one character type.")

	if length < len(guaranteed):
		raise ValueError("Length is too short for the selected character types.")

	all_characters = "".join(pools)
	remaining_length = length - len(guaranteed)
	password_characters = guaranteed + [secrets.choice(all_characters) for _ in range(remaining_length)]
	secrets.SystemRandom().shuffle(password_characters)
	return "".join(password_characters)
