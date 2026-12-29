#!/usr/bin/env python3
"""Encrypt CPBL data JSON into data/cpbl-data.enc.js.

Format (v1), shared byte-for-byte with the pure-JS decryptor in
app/src/main/assets/index.html (Android 8.1 WebView cannot rely on
crypto.subtle under file://, so both sides implement this by hand):

    window.CPBL_ENCRYPTED_DATA = "<base64>";
    base64 payload = salt(16) || nonce(12) || tag(16) || ciphertext
    key        = PBKDF2-HMAC-SHA256(password, salt, 10000, dklen=32)
    ciphertext = ChaCha20(key, nonce, counter=1) XOR utf8(json)
    tag        = HMAC-SHA256(key, b"cpbl-data-v1" || salt || nonce
                             || ciphertext)[:16]

Security note: this is obfuscation-grade protection. The password is
embedded in the APK, so anyone who decompiles the APK can extract it
and decrypt the file. It only stops casual reading of the public data
repo. Never put personal data in the encrypted payload.

Password comes from the DATA_PASSWORD environment variable only.
"""
import base64
import hashlib
import hmac
import os
import struct
import sys

ITERATIONS = 10000
MAGIC = b"cpbl-data-v1"


def _rotl(v, c):
    return ((v << c) | (v >> (32 - c))) & 0xFFFFFFFF


def _quarter_round(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] ^= x[a]; x[d] = _rotl(x[d], 16)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] ^= x[c]; x[b] = _rotl(x[b], 12)
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] ^= x[a]; x[d] = _rotl(x[d], 8)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] ^= x[c]; x[b] = _rotl(x[b], 7)


def chacha20_xor(key: bytes, nonce: bytes, data: bytes, counter: int = 1) -> bytes:
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("ChaCha20 needs a 32-byte key and 12-byte nonce")
    constants = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    key_words = list(struct.unpack("<8I", key))
    nonce_words = list(struct.unpack("<3I", nonce))
    out = bytearray(len(data))
    for block_index in range((len(data) + 63) // 64):
        state = constants + key_words + [counter + block_index] + nonce_words
        work = state[:]
        for _ in range(10):
            _quarter_round(work, 0, 4, 8, 12)
            _quarter_round(work, 1, 5, 9, 13)
            _quarter_round(work, 2, 6, 10, 14)
            _quarter_round(work, 3, 7, 11, 15)
            _quarter_round(work, 0, 5, 10, 15)
            _quarter_round(work, 1, 6, 11, 12)
            _quarter_round(work, 2, 7, 8, 13)
            _quarter_round(work, 3, 4, 9, 14)
        keystream = struct.pack(
            "<16I", *[((work[i] + state[i]) & 0xFFFFFFFF) for i in range(16)]
        )
        chunk = data[block_index * 64:(block_index + 1) * 64]
        for i, byte in enumerate(chunk):
            out[block_index * 64 + i] = byte ^ keystream[i]
    return bytes(out)


def derive_key(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, ITERATIONS, dklen=32
    )


def encrypt_bytes(plaintext: bytes, password: str,
                  salt: bytes = None, nonce: bytes = None) -> bytes:
    salt = salt if salt is not None else os.urandom(16)
    nonce = nonce if nonce is not None else os.urandom(12)
    key = derive_key(password, salt)
    ciphertext = chacha20_xor(key, nonce, plaintext)
    tag = hmac.new(key, MAGIC + salt + nonce + ciphertext,
                   hashlib.sha256).digest()[:16]
    return salt + nonce + tag + ciphertext


def decrypt_bytes(payload: bytes, password: str) -> bytes:
    if len(payload) < 16 + 12 + 16:
        raise ValueError("payload too short")
    salt, nonce, tag, ciphertext = (
        payload[:16], payload[16:28], payload[28:44], payload[44:])
    key = derive_key(password, salt)
    expected = hmac.new(key, MAGIC + salt + nonce + ciphertext,
                        hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(tag, expected):
        raise ValueError("tag mismatch: wrong password or corrupted data")
    return chacha20_xor(key, nonce, ciphertext)


def to_js(payload: bytes) -> str:
    b64 = base64.b64encode(payload).decode("ascii")
    return ('// CPBL data encrypted with DATA_PASSWORD (ChaCha20 + '
            'PBKDF2-HMAC-SHA256, format v1).\n'
            '// The password lives inside the app; this only prevents '
            'casual reading.\n'
            'window.CPBL_ENCRYPTED_DATA = "' + b64 + '";\n')


def main(argv):
    if len(argv) != 3:
        print("usage: encrypt_data.py <input.json> <output.enc.js>",
              file=sys.stderr)
        return 2
    password = os.environ.get("DATA_PASSWORD", "")
    if not password:
        print("ERROR: DATA_PASSWORD environment variable is not set",
              file=sys.stderr)
        return 2
    with open(argv[1], "rb") as fh:
        plaintext = fh.read()
    js = to_js(encrypt_bytes(plaintext, password))
    tmp = argv[2] + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(js)
    os.replace(tmp, argv[2])
    print("wrote %s (%d bytes plaintext -> %d bytes js)"
          % (argv[2], len(plaintext), len(js)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
