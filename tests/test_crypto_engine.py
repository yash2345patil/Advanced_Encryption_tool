"""
Unit tests for the AES-256-GCM encryption engine and CLI.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from cli import run_cli
from crypto_engine import (
    MAGIC,
    DecryptionError,
    InvalidFileFormatError,
    decrypt_file,
    encrypt_file,
    evaluate_password_strength,
    read_encrypted_metadata,
)

FAST_ITERATIONS = 1000


class TestCryptoEngine(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.work_dir = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_roundtrip_text_file(self) -> None:
        src = self.work_dir / "secret.txt"
        content = b"Confidential project notes: AES-256-GCM verification."
        src.write_bytes(content)

        enc_path = encrypt_file(src, None, "StrongPass!123", iterations=FAST_ITERATIONS)
        self.assertTrue(enc_path.exists())
        self.assertEqual(enc_path.name, "secret.txt.enc")
        self.assertNotEqual(enc_path.read_bytes(), content)
        self.assertEqual(read_encrypted_metadata(enc_path), "secret.txt")

        dec_path = self.work_dir / "restored.txt"
        result = decrypt_file(enc_path, dec_path, "StrongPass!123", iterations=FAST_ITERATIONS)
        self.assertEqual(result, dec_path)
        self.assertEqual(dec_path.read_bytes(), content)

    def test_roundtrip_large_multichunk_binary_file(self) -> None:
        src = self.work_dir / "large.bin"
        # 200 KB (> 3 x 64 KB chunks)
        data = os.urandom(200 * 1024 + 137)
        src.write_bytes(data)

        progress_updates: list[tuple[int, int]] = []
        enc = encrypt_file(
            src,
            self.work_dir / "large.bin.enc",
            "LargeFilePass#99",
            progress_callback=lambda d, t: progress_updates.append((d, t)),
            iterations=FAST_ITERATIONS,
        )
        self.assertGreater(len(progress_updates), 1)
        self.assertEqual(progress_updates[-1][0], len(data))

        dec = decrypt_file(
            enc,
            self.work_dir / "large_restored.bin",
            "LargeFilePass#99",
            iterations=FAST_ITERATIONS,
        )
        self.assertEqual(dec.read_bytes(), data)

    def test_roundtrip_empty_file(self) -> None:
        src = self.work_dir / "empty.txt"
        src.write_bytes(b"")

        enc = encrypt_file(src, None, "EmptyPass!1", iterations=FAST_ITERATIONS)
        dec = decrypt_file(
            enc,
            self.work_dir / "empty_out.txt",
            "EmptyPass!1",
            iterations=FAST_ITERATIONS,
        )
        self.assertEqual(dec.read_bytes(), b"")

    def test_wrong_password_raises_and_leaves_no_output(self) -> None:
        src = self.work_dir / "data.txt"
        src.write_text("Top secret", encoding="utf-8")

        enc = encrypt_file(src, None, "CorrectPass!1", iterations=FAST_ITERATIONS)
        out = self.work_dir / "should_not_exist.txt"

        with self.assertRaises(DecryptionError):
            decrypt_file(enc, out, "WrongPass!1", iterations=FAST_ITERATIONS)

        self.assertFalse(out.exists())

    def test_tampered_ciphertext_detected(self) -> None:
        src = self.work_dir / "integrity.txt"
        src.write_bytes(b"Do not alter this message.")

        enc = encrypt_file(src, None, "IntegrityPass!1", iterations=FAST_ITERATIONS)
        raw = bytearray(enc.read_bytes())
        # Flip a byte in the ciphertext/tag region
        raw[-20] ^= 0xFF
        enc.write_bytes(bytes(raw))

        with self.assertRaises(DecryptionError):
            decrypt_file(
                enc,
                self.work_dir / "bad.txt",
                "IntegrityPass!1",
                iterations=FAST_ITERATIONS,
            )

    def test_tampered_header_detected(self) -> None:
        src = self.work_dir / "header.txt"
        src.write_bytes(b"Header authenticated via AAD.")

        enc = encrypt_file(src, None, "HeaderPass!1", iterations=FAST_ITERATIONS)
        raw = bytearray(enc.read_bytes())
        # Modify a byte in the stored filename inside the header
        header_name_offset = len(MAGIC) + 16 + 12 + 2
        raw[header_name_offset] ^= 0x01
        enc.write_bytes(bytes(raw))

        with self.assertRaises(DecryptionError):
            decrypt_file(
                enc,
                self.work_dir / "bad_header.txt",
                "HeaderPass!1",
                iterations=FAST_ITERATIONS,
            )

    def test_invalid_file_format(self) -> None:
        bad_file = self.work_dir / "not_encrypted.txt"
        bad_file.write_bytes(b"Just plain text")

        with self.assertRaises(InvalidFileFormatError):
            read_encrypted_metadata(bad_file)

        with self.assertRaises(InvalidFileFormatError):
            decrypt_file(bad_file, self.work_dir / "out.txt", "Pass!1", iterations=FAST_ITERATIONS)

    def test_password_strength_evaluator(self) -> None:
        self.assertEqual(evaluate_password_strength("").score, 0)
        self.assertEqual(evaluate_password_strength("abc").score, 1)
        self.assertEqual(evaluate_password_strength("abcdefgh").score, 2)
        self.assertEqual(evaluate_password_strength("Abcdef12").score, 3)
        self.assertEqual(evaluate_password_strength("Abcdef12!@#xyz").score, 4)

    def test_cli_encrypt_decrypt_roundtrip(self) -> None:
        src = self.work_dir / "cli_test.txt"
        src.write_text("CLI roundtrip test", encoding="utf-8")
        enc = self.work_dir / "cli_test.txt.enc"
        dec = self.work_dir / "cli_restored.txt"

        rc1 = run_cli(["encrypt", str(src), "-o", str(enc), "-p", "CliPass!123"])
        self.assertEqual(rc1, 0)
        self.assertTrue(enc.exists())

        rc2 = run_cli(["decrypt", str(enc), "-o", str(dec), "-p", "CliPass!123"])
        self.assertEqual(rc2, 0)
        self.assertEqual(dec.read_text(encoding="utf-8"), "CLI roundtrip test")


if __name__ == "__main__":
    unittest.main()
