"""
Entry point for the Advanced Encryption Tool.
Launches the GUI by default, or runs in CLI mode when subcommands are supplied.
"""

from __future__ import annotations

import sys

from cli import run_cli

if __name__ == "__main__":
    sys.exit(run_cli())
