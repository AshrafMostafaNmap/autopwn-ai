"""Secrets: argon2id hashes, PIN and password rules (T6.3)."""
from __future__ import annotations

import re
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

# argon2id; RFC 9106 "second recommended" profile (64 MiB, t=3, p=4)
_HASHER = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=4)
_DUMMY = _HASHER.hash("timing-equalizer")

COMMON_PINS = frozenset({
    "123456", "654321", "111111", "000000", "123123", "121212", "112233", "123321", "696969", "159753",
    "147258", "258369", "987654", "102030", "112358", "131313", "142536", "202020", "123654", "999999",
    "12345678", "87654321", "11111111", "00000000", "12341234", "11223344", "1234567", "7654321",
})
USERNAME = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")


def hash_secret(secret: str) -> str:
    return _HASHER.hash(secret)


def verify_secret(stored: str, secret: str) -> bool:
    """Constant-ish time: an unknown user still pays for one argon2 check."""
    try:
        return _HASHER.verify(stored or _DUMMY, secret) and bool(stored)
    except (VerificationError, InvalidHashError):
        return False


def needs_rehash(stored: str) -> bool:
    try:
        return _HASHER.check_needs_rehash(stored)
    except InvalidHashError:
        return False


def pin_problem(pin: str) -> str:
    """Why a PIN is refused ("" = acceptable)."""
    if not pin.isdigit() or not pin.isascii():
        return "a PIN is digits only"
    if not 6 <= len(pin) <= 12:
        return "a PIN has 6 to 12 digits"
    if len(set(pin)) == 1:
        return "a PIN cannot repeat one digit"
    if pin in COMMON_PINS:
        return "that PIN is too common"
    steps = {(int(b) - int(a)) % 10 for a, b in zip(pin, pin[1:], strict=False)}
    if steps in ({1}, {9}):
        return "a PIN cannot be a sequence"
    for size in (2, 3, 4):
        if len(pin) % size == 0 and pin == pin[:size] * (len(pin) // size):
            return "a PIN cannot repeat a short pattern"
    if len(set(pin)) <= 2:
        return "a PIN needs at least 3 different digits"
    return ""


def password_problem(password: str) -> str:
    if len(password) < 12:
        return "a password has at least 12 characters"
    if len(set(password)) < 6:
        return "that password is too simple"
    return ""


def one_time_pin(length: int = 8) -> str:
    """A random PIN that passes `pin_problem` (handed out on enrolment / reset)."""
    while True:
        pin = "".join(secrets.choice("0123456789") for _ in range(length))
        if not pin_problem(pin):
            return pin


def token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)
