"""
Command-Line Interface (CLI) for the AES-256-GCM Advanced Encryption Tool.
"""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path
from typing import Sequence

from crypto_engine import (
    EncryptionToolError,
    decrypt_file,
    encrypt_file,
    evaluate_password_strength,
)


def _prompt_password(confirm: bool = False) -> str:
    """Prompt the user securely for a password without echoing characters."""
    password = getpass.getpass("Enter password: ")
    if not password:
        print("Error: Password cannot be empty.", file=sys.stderr)
        sys.exit(1)

    if confirm:
        strength = evaluate_password_strength(password)
        print(f"Password strength: {strength.label} ({strength.feedback})")
        again = getpass.getpass("Confirm password: ")
        if password != again:
            print("Error: Passwords do not match.", file=sys.stderr)
            sys.exit(1)
    return password


def _print_progress(done: int, total: int) -> None:
    """Render a simple inline progress indicator."""
    pct = 100.0 if total == 0 else (done / total) * 100.0
    print(f"\rProgress: {pct:5.1f}% ({done}/{total} bytes)", end="", flush=True)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="aet",
        description="Advanced Encryption Tool (AES-256-GCM + PBKDF2-HMAC-SHA256).",
    )
    parser.add_argument(
        "--gui",
        action="store_true",
        help="Launch the graphical user interface.",
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    for cmd in ("encrypt", "decrypt"):
        sub = subparsers.add_parser(cmd, help=f"{cmd.capitalize()} a file using AES-256-GCM.")
        sub.add_argument("input_file", help="Path to the input file.")
        sub.add_argument(
            "-o",
            "--output",
            dest="output_file",
            default=None,
            help="Optional output file path.",
        )
        sub.add_argument(
            "-p",
            "--password",
            dest="password",
            default=None,
            help="Encryption/decryption password (omit to prompt securely).",
        )
        sub.add_argument(
            "--delete-source",
            action="store_true",
            help="Delete the source file after a successful operation.",
        )

    return parser


def run_cli(argv: Sequence[str] | None = None) -> int:
    """Execute the CLI with the given argument list."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.gui or args.command is None:
        from gui import launch_gui

        launch_gui()
        return 0

    src = Path(args.input_file)
    if not src.is_file():
        print(f"Error: Input file not found: {src}", file=sys.stderr)
        return 1

    password = args.password or _prompt_password(confirm=(args.command == "encrypt"))

    try:
        if args.command == "encrypt":
            out = encrypt_file(
                src,
                args.output_file,
                password,
                progress_callback=_print_progress,
            )
        else:
            out = decrypt_file(
                src,
                args.output_file,
                password,
                progress_callback=_print_progress,
            )

        print(f"\nSuccess: {out}")
        if args.delete_source and src.resolve() != out.resolve():
            src.unlink(missing_ok=True)
            print(f"Deleted source file: {src}")
        return 0
    except EncryptionToolError as exc:
        print(f"\nError: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"\nUnexpected error: {exc}", file=sys.stderr)
        return 1
