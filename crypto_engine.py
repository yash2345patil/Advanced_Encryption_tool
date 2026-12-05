"""
Core AES-256-GCM File Encryption and Decryption Engine.

Uses:
- AES-256 in Galois/Counter Mode (GCM) for authenticated encryption (AEAD).
- PBKDF2-HMAC-SHA256 with a 16-byte random salt and 600,000 iterations for key derivation.
- Streaming 64 KB chunk processing for constant-memory handling of large files.

Encrypted File Format (AET1):
    [4 bytes]  Magic header: b"AET1"
    [16 bytes] Random salt for PBKDF2-HMAC-SHA256
    [12 bytes] Random 96-bit nonce (IV) for AES-GCM
    [2 bytes]  Unsigned big-endian length of original filename (N)
    [N bytes]  UTF-8 encoded original filename
    [...bytes] AES-256-GCM ciphertext
    [16 bytes] AES-GCM authentication tag
"""

from __future__ import annotations

import os
import struct
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"AET1"
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
KEY_SIZE = 32  # 256 bits
PBKDF2_ITERATIONS = 600_000
CHUNK_SIZE = 64 * 1024  # 64 KB


class EncryptionToolError(Exception):
    """Base exception for the encryption tool."""


class InvalidFileFormatError(EncryptionToolError):
    """Raised when an input file does not match the AET1 encrypted format."""


class DecryptionError(EncryptionToolError):
    """Raised when decryption fails due to wrong password or file tampering."""


@dataclass(frozen=True)
class PasswordStrength:
    """Represents password strength assessment."""

    score: int  # 0 to 4
    label: str
    feedback: str


ProgressCallback = Optional[Callable[[int, int], None]]


def derive_key(password: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> bytes:
    """Derive a 256-bit AES key from a password and salt using PBKDF2-HMAC-SHA256."""
    if not password:
        raise ValueError("Password cannot be empty.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def evaluate_password_strength(password: str) -> PasswordStrength:
    """Evaluate password strength on a 0-4 scale with actionable feedback."""
    if not password:
        return PasswordStrength(0, "Empty", "Enter a password.")

    checks = {
        "length_8": len(password) >= 8,
        "length_12": len(password) >= 12,
        "upper": any(c.isupper() for c in password),
        "lower": any(c.islower() for c in password),
        "digit": any(c.isdigit() for c in password),
        "symbol": any(not c.isalnum() for c in password),
    }

    variety = sum([checks["upper"], checks["lower"], checks["digit"], checks["symbol"]])
    if len(password) < 8:
        return PasswordStrength(1, "Weak", "Use at least 8 characters (12+ recommended).")
    if checks["length_12"] and variety >= 3:
        return PasswordStrength(4, "Strong", "Strong password.")
    if variety >= 3 or (checks["length_12"] and variety >= 2):
        return PasswordStrength(3, "Good", "Add more length or symbols to make it stronger.")
    return PasswordStrength(2, "Fair", "Mix uppercase, lowercase, numbers, and symbols.")


def _build_header(salt: bytes, nonce: bytes, original_filename: str) -> bytes:
    """Serialize the AET1 binary header."""
    name_bytes = original_filename.encode("utf-8")
    if len(name_bytes) > 65535:
        name_bytes = name_bytes[:65535]
    return MAGIC + salt + nonce + struct.pack(">H", len(name_bytes)) + name_bytes


def read_encrypted_metadata(input_path: str | Path) -> str:
    """Read and validate the header of an encrypted file, returning the original filename."""
    path = Path(input_path)
    min_size = len(MAGIC) + SALT_SIZE + NONCE_SIZE + 2 + TAG_SIZE
    file_size = path.stat().st_size
    if file_size < min_size:
        raise InvalidFileFormatError("File is too small to be a valid AET1 encrypted file.")

    with path.open("rb") as f:
        magic = f.read(len(MAGIC))
        if magic != MAGIC:
            raise InvalidFileFormatError("Invalid file signature. Not an AET1 encrypted file.")
        f.seek(len(MAGIC) + SALT_SIZE + NONCE_SIZE)
        (name_len,) = struct.unpack(">H", f.read(2))
        if file_size < min_size + name_len:
            raise InvalidFileFormatError("Corrupted AET1 header.")
        name_bytes = f.read(name_len)
    return name_bytes.decode("utf-8", errors="replace")


def encrypt_file(
    input_path: str | Path,
    output_path: Optional[str | Path],
    password: str,
    progress_callback: ProgressCallback = None,
    iterations: int = PBKDF2_ITERATIONS,
) -> Path:
    """
    Encrypt a file using AES-256-GCM.

    Args:
        input_path: Path to the plaintext file.
        output_path: Destination path for encrypted file. Defaults to `<input_path>.enc`.
        password: User passphrase used to derive the 256-bit key.
        progress_callback: Optional callback `(bytes_processed, total_bytes)`.
        iterations: PBKDF2 iteration count (default 600,000).

    Returns:
        Path to the created encrypted file.
    """
    src = Path(input_path)
    if not src.is_file():
        raise FileNotFoundError(f"Input file not found: {src}")
    if not password:
        raise ValueError("Password cannot be empty.")

    dst = Path(output_path) if output_path else Path(f"{src}.enc")
    dst.parent.mkdir(parents=True, exist_ok=True)

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt, iterations=iterations)
    header = _build_header(salt, nonce, src.name)

    cipher = Cipher(algorithms.AES(key), modes.GCM(nonce))
    encryptor = cipher.encryptor()
    # Bind the header to the GCM authentication tag so header tampering is detected
    encryptor.authenticate_additional_data(header)

    total_bytes = src.stat().st_size
    processed = 0

    fd, tmp_name = tempfile.mkstemp(prefix=".aet_enc_", dir=str(dst.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as out_f, src.open("rb") as in_f:
            out_f.write(header)
            while True:
                chunk = in_f.read(CHUNK_SIZE)
                if not chunk:
                    break
                out_f.write(encryptor.update(chunk))
                processed += len(chunk)
                if progress_callback:
                    progress_callback(processed, total_bytes)

            encryptor.finalize()
            out_f.write(encryptor.tag)

        if progress_callback and total_bytes == 0:
            progress_callback(0, 0)

        tmp_path.replace(dst)
        return dst
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def decrypt_file(
    input_path: str | Path,
    output_path: Optional[str | Path],
    password: str,
    progress_callback: ProgressCallback = None,
    iterations: int = PBKDF2_ITERATIONS,
) -> Path:
    """
    Decrypt an AET1 AES-256-GCM encrypted file.

    Args:
        input_path: Path to the `.enc` file.
        output_path: Destination path for decrypted file. If None, restores the original
            filename in the same directory as `input_path` (avoiding overwrite if needed).
        password: User passphrase used during encryption.
        progress_callback: Optional callback `(bytes_processed, total_bytes)`.
        iterations: PBKDF2 iteration count (must match encryption).

    Returns:
        Path to the decrypted file.
    """
    src = Path(input_path)
    if not src.is_file():
        raise FileNotFoundError(f"Input file not found: {src}")
    if not password:
        raise ValueError("Password cannot be empty.")

    file_size = src.stat().st_size
    min_size = len(MAGIC) + SALT_SIZE + NONCE_SIZE + 2 + TAG_SIZE
    if file_size < min_size:
        raise InvalidFileFormatError("File is too small to be a valid AET1 encrypted file.")

    with src.open("rb") as in_f:
        magic = in_f.read(len(MAGIC))
        if magic != MAGIC:
            raise InvalidFileFormatError("Invalid file signature. Not an AET1 encrypted file.")

        salt = in_f.read(SALT_SIZE)
        nonce = in_f.read(NONCE_SIZE)
        (name_len,) = struct.unpack(">H", in_f.read(2))

        header_len = len(MAGIC) + SALT_SIZE + NONCE_SIZE + 2 + name_len
        if file_size < header_len + TAG_SIZE:
            raise InvalidFileFormatError("Corrupted AET1 header or truncated file.")

        name_bytes = in_f.read(name_len)
        original_name = name_bytes.decode("utf-8", errors="replace") or "decrypted_output"

        in_f.seek(0)
        header = in_f.read(header_len)

        # Read the 16-byte GCM authentication tag from the end of the file
        in_f.seek(file_size - TAG_SIZE)
        tag = in_f.read(TAG_SIZE)

        ciphertext_len = file_size - header_len - TAG_SIZE
        key = derive_key(password, salt, iterations=iterations)

        cipher = Cipher(algorithms.AES(key), modes.GCM(nonce, tag))
        decryptor = cipher.decryptor()
        decryptor.authenticate_additional_data(header)

        if output_path:
            dst = Path(output_path)
        else:
            candidate = src.parent / Path(original_name).name
            if candidate.exists() and candidate.resolve() == src.resolve():
                candidate = src.parent / f"decrypted_{candidate.name}"
            dst = candidate

        dst.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".aet_dec_", dir=str(dst.parent))
        tmp_path = Path(tmp_name)

        try:
            with os.fdopen(fd, "wb") as out_f:
                in_f.seek(header_len)
                remaining = ciphertext_len
                processed = 0

                while remaining > 0:
                    to_read = min(CHUNK_SIZE, remaining)
                    chunk = in_f.read(to_read)
                    if not chunk:
                        raise InvalidFileFormatError("Unexpected end of encrypted file.")
                    out_f.write(decryptor.update(chunk))
                    remaining -= len(chunk)
                    processed += len(chunk)
                    if progress_callback:
                        progress_callback(processed, ciphertext_len)

                # Verifies GCM tag; raises InvalidTag if password is wrong or data tampered
                decryptor.finalize()

            if progress_callback and ciphertext_len == 0:
                progress_callback(0, 0)

            tmp_path.replace(dst)
            return dst
        except InvalidTag as exc:
            tmp_path.unlink(missing_ok=True)
            raise DecryptionError(
                "Decryption failed: incorrect password or the file has been tampered with."
            ) from exc
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise
