# Advanced Encryption Tool (AES-256-GCM)

A robust, user-friendly Python file encryption and decryption application built with **AES-256-GCM** (Authenticated Encryption with Associated Data) and **PBKDF2-HMAC-SHA256** key derivation. Includes both a modern **Tkinter GUI** and a **CLI**.

## Features

- **AES-256-GCM Encryption:** Provides both confidentiality and integrity/authenticity (detects wrong passwords and file tampering automatically).
- **PBKDF2-HMAC-SHA256 Key Derivation:** Uses a unique 16-byte random salt per file and 600,000 iterations (OWASP-recommended).
- **Streaming Chunked Processing:** Processes files in 64 KB chunks for constant memory usage, supporting large files with real-time progress updates.
- **Atomic Safe Writes:** Writes to a temporary file and verifies the GCM authentication tag before committing the final output file.
- **User-Friendly GUI & CLI:**
  - Tkinter GUI with password strength meter, show/hide password toggle, auto-suggested output paths, and background threading.
  - CLI with `encrypt` and `decrypt` subcommands and secure `getpass` prompting.

## Project Structure

```text
.
├── main.py                 # Entry point (launches GUI by default, or CLI with args)
├── gui.py                  # Tkinter graphical user interface
├── cli.py                  # Command-line interface
├── crypto_engine.py        # Core AES-256-GCM encryption/decryption engine
├── requirements.txt        # Python dependencies
├── README.md               # Documentation
└── tests/
    └── test_crypto_engine.py  # Unit tests
```

## Installation

1. Ensure Python 3.10+ is installed (with `tkinter` support, included in standard Windows/macOS Python installers).
2. Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

### Graphical User Interface (GUI)

Launch the GUI by running `main.py` with no arguments (or `--gui`):

```bash
python main.py
```

1. Choose **Encrypt File** or **Decrypt File**.
2. Browse for your input file (the output path is automatically suggested).
3. Enter your password (and confirm it when encrypting).
4. Click **Encrypt File** or **Decrypt File**.

### Command-Line Interface (CLI)

**Encrypt a file** (prompts securely for password):

```bash
python main.py encrypt secret.pdf
```

**Encrypt with explicit output path and password:**

```bash
python main.py encrypt secret.pdf -o secret.pdf.enc -p "YourStrongPassword!"
```

**Decrypt a file:**

```bash
python main.py decrypt secret.pdf.enc -o restored.pdf
```

## Encrypted File Format (`AET1`)

| Offset / Size | Field | Description |
|---|---|---|
| 4 bytes | Magic | `AET1` format identifier |
| 16 bytes | Salt | Random PBKDF2-HMAC-SHA256 salt |
| 12 bytes | Nonce | Random 96-bit AES-GCM IV |
| 2 bytes | Filename Length | Big-endian unsigned integer (`N`) |
| `N` bytes | Original Filename | UTF-8 original filename (authenticated via AAD) |
| Variable | Ciphertext | AES-256-GCM encrypted payload |
| 16 bytes | Tag | AES-GCM authentication tag |

## Running Tests

```bash
python -m unittest discover -s tests -v
```
