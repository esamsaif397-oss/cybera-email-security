import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken
from flask import current_app


PREFIX = "fernet:"


def fernet():
    secret = current_app.config["SECRET_KEY"].encode("utf-8")
    key = base64.urlsafe_b64encode(hashlib.sha256(b"cybera-content-" + secret).digest())
    return Fernet(key)


def encrypt_text(text):
    if text is None:
        return None
    return PREFIX + fernet().encrypt(text.encode("utf-8")).decode("ascii")


def decrypt_text(value):
    if not value:
        return value
    if not value.startswith(PREFIX):
        return value
    try:
        return fernet().decrypt(value[len(PREFIX):].encode("ascii")).decode("utf-8")
    except InvalidToken:
        current_app.logger.error("Stored message content could not be decrypted")
        return None
