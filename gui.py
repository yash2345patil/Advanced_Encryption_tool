"""
User-friendly Tkinter GUI for the AES-256-GCM Advanced Encryption Tool.
"""

from __future__ import annotations

import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from crypto_engine import (
    EncryptionToolError,
    decrypt_file,
    encrypt_file,
    evaluate_password_strength,
    read_encrypted_metadata,
)

STRENGTH_COLORS = {
    0: "#64748b",
    1: "#ef4444",
    2: "#f59e0b",
    3: "#3b82f6",
    4: "#10b981",
}


class EncryptionApp(tk.Tk):
    """Main GUI window for encrypting and decrypting files with AES-256-GCM."""

    def __init__(self) -> None:
        super().__init__()
        self.title("Advanced Encryption Tool — AES-256-GCM")
        self.geometry("640x520")
        self.minsize(580, 480)
        self.configure(bg="#0f172a")

        self._is_busy = False
        self.mode_var = tk.StringVar(value="encrypt")
        self.input_var = tk.StringVar()
        self.output_var = tk.StringVar()
        self.password_var = tk.StringVar()
        self.confirm_var = tk.StringVar()
        self.show_pw_var = tk.BooleanVar(value=False)
        self.delete_src_var = tk.BooleanVar(value=False)
        self.status_var = tk.StringVar(value="Ready. Select a file and enter a password.")

        self._configure_styles()
        self._build_ui()
        self._on_mode_change()
        self.password_var.trace_add("write", lambda *_: self._update_strength())

    def _configure_styles(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")

        style.configure("App.TFrame", background="#0f172a")
        style.configure("Card.TFrame", background="#1e293b")
        style.configure(
            "Title.TLabel",
            background="#0f172a",
            foreground="#f8fafc",
            font=("Segoe UI", 16, "bold"),
        )
        style.configure(
            "Subtitle.TLabel",
            background="#0f172a",
            foreground="#94a3b8",
            font=("Segoe UI", 9),
        )
        style.configure(
            "Field.TLabel",
            background="#1e293b",
            foreground="#e2e8f0",
            font=("Segoe UI", 10),
        )
        style.configure(
            "Status.TLabel",
            background="#0f172a",
            foreground="#cbd5e1",
            font=("Segoe UI", 9),
        )
        style.configure(
            "Mode.TRadiobutton",
            background="#1e293b",
            foreground="#f8fafc",
            font=("Segoe UI", 10, "bold"),
        )
        style.map("Mode.TRadiobutton", background=[("active", "#1e293b")])
        style.configure(
            "Card.TCheckbutton",
            background="#1e293b",
            foreground="#cbd5e1",
            font=("Segoe UI", 9),
        )
        style.map("Card.TCheckbutton", background=[("active", "#1e293b")])
        style.configure(
            "Primary.TButton",
            font=("Segoe UI", 10, "bold"),
            padding=(16, 8),
        )
        style.configure(
            "Horizontal.TProgressbar",
            troughcolor="#334155",
            background="#38bdf8",
            thickness=10,
        )

    def _build_ui(self) -> None:
        container = ttk.Frame(self, style="App.TFrame", padding=20)
        container.pack(fill=tk.BOTH, expand=True)

        # Header
        ttk.Label(container, text="Advanced Encryption Tool", style="Title.TLabel").pack(
            anchor="w"
        )
        ttk.Label(
            container,
            text="AES-256-GCM Authenticated Encryption • PBKDF2-HMAC-SHA256 (600,000 iterations)",
            style="Subtitle.TLabel",
        ).pack(anchor="w", pady=(2, 14))

        # Main Card
        card = ttk.Frame(container, style="Card.TFrame", padding=18)
        card.pack(fill=tk.BOTH, expand=True)
        card.columnconfigure(1, weight=1)

        # Mode selection
        mode_frame = ttk.Frame(card, style="Card.TFrame")
        mode_frame.grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 14))
        ttk.Radiobutton(
            mode_frame,
            text="Encrypt File",
            value="encrypt",
            variable=self.mode_var,
            command=self._on_mode_change,
            style="Mode.TRadiobutton",
        ).pack(side=tk.LEFT, padx=(0, 20))
        ttk.Radiobutton(
            mode_frame,
            text="Decrypt File",
            value="decrypt",
            variable=self.mode_var,
            command=self._on_mode_change,
            style="Mode.TRadiobutton",
        ).pack(side=tk.LEFT)

        # Input file
        ttk.Label(card, text="Input File:", style="Field.TLabel").grid(
            row=1, column=0, sticky="w", pady=6
        )
        ttk.Entry(card, textvariable=self.input_var).grid(
            row=1, column=1, sticky="ew", padx=8, pady=6
        )
        ttk.Button(card, text="Browse...", command=self._browse_input).grid(
            row=1, column=2, pady=6
        )

        # Output file
        ttk.Label(card, text="Output File:", style="Field.TLabel").grid(
            row=2, column=0, sticky="w", pady=6
        )
        ttk.Entry(card, textvariable=self.output_var).grid(
            row=2, column=1, sticky="ew", padx=8, pady=6
        )
        ttk.Button(card, text="Save As...", command=self._browse_output).grid(
            row=2, column=2, pady=6
        )

        # Password
        ttk.Label(card, text="Password:", style="Field.TLabel").grid(
            row=3, column=0, sticky="w", pady=6
        )
        self.pw_entry = ttk.Entry(card, textvariable=self.password_var, show="•")
        self.pw_entry.grid(row=3, column=1, sticky="ew", padx=8, pady=6)

        ttk.Checkbutton(
            card,
            text="Show",
            variable=self.show_pw_var,
            command=self._toggle_password_visibility,
            style="Card.TCheckbutton",
        ).grid(row=3, column=2, sticky="w", pady=6)

        # Confirm Password
        self.confirm_label = ttk.Label(card, text="Confirm:", style="Field.TLabel")
        self.confirm_label.grid(row=4, column=0, sticky="w", pady=6)
        self.confirm_entry = ttk.Entry(card, textvariable=self.confirm_var, show="•")
        self.confirm_entry.grid(row=4, column=1, sticky="ew", padx=8, pady=6)

        # Password Strength label
        self.strength_label = tk.Label(
            card,
            text="Strength: Empty",
            bg="#1e293b",
            fg=STRENGTH_COLORS[0],
            font=("Segoe UI", 9),
            anchor="w",
        )
        self.strength_label.grid(row=5, column=1, sticky="w", padx=8, pady=(0, 8))

        # Delete source option
        ttk.Checkbutton(
            card,
            text="Delete original file after successful operation",
            variable=self.delete_src_var,
            style="Card.TCheckbutton",
        ).grid(row=6, column=1, columnspan=2, sticky="w", padx=8, pady=(4, 12))

        # Action button
        self.action_btn = ttk.Button(
            card,
            text="Encrypt File",
            command=self._start_operation,
            style="Primary.TButton",
        )
        self.action_btn.grid(row=7, column=0, columnspan=3, sticky="ew", pady=(6, 4))

        # Progress bar & status
        self.progress = ttk.Progressbar(
            container, mode="determinate", maximum=100, style="Horizontal.TProgressbar"
        )
        self.progress.pack(fill=tk.X, pady=(14, 4))
        ttk.Label(container, textvariable=self.status_var, style="Status.TLabel").pack(
            anchor="w"
        )

    def _on_mode_change(self) -> None:
        is_encrypt = self.mode_var.get() == "encrypt"
        self.action_btn.config(text="Encrypt File" if is_encrypt else "Decrypt File")
        if is_encrypt:
            self.confirm_label.grid()
            self.confirm_entry.grid()
            self.strength_label.grid()
        else:
            self.confirm_label.grid_remove()
            self.confirm_entry.grid_remove()
            self.strength_label.grid_remove()
        self._suggest_output_path()

    def _toggle_password_visibility(self) -> None:
        show_char = "" if self.show_pw_var.get() else "•"
        self.pw_entry.config(show=show_char)
        self.confirm_entry.config(show=show_char)

    def _update_strength(self) -> None:
        result = evaluate_password_strength(self.password_var.get())
        color = STRENGTH_COLORS.get(result.score, "#94a3b8")
        self.strength_label.config(
            text=f"Strength: {result.label} — {result.feedback}",
            fg=color,
        )

    def _browse_input(self) -> None:
        filetypes = (
            [("Encrypted Files", "*.enc"), ("All Files", "*.*")]
            if self.mode_var.get() == "decrypt"
            else [("All Files", "*.*")]
        )
        selected = filedialog.askopenfilename(title="Select Input File", filetypes=filetypes)
        if selected:
            self.input_var.set(selected)
            self._suggest_output_path()

    def _browse_output(self) -> None:
        selected = filedialog.asksaveasfilename(title="Select Output File")
        if selected:
            self.output_var.set(selected)

    def _suggest_output_path(self) -> None:
        inp = self.input_var.get().strip()
        if not inp:
            return
        src = Path(inp)
        if self.mode_var.get() == "encrypt":
            self.output_var.set(f"{src}.enc")
        else:
            try:
                orig_name = read_encrypted_metadata(src)
                self.output_var.set(str(src.parent / Path(orig_name).name))
            except Exception:
                if src.suffix == ".enc":
                    self.output_var.set(str(src.with_suffix("")))
                else:
                    self.output_var.set(str(src.parent / f"decrypted_{src.name}"))

    def _start_operation(self) -> None:
        if self._is_busy:
            return

        mode = self.mode_var.get()
        inp = self.input_var.get().strip()
        out = self.output_var.get().strip() or None
        password = self.password_var.get()

        if not inp or not Path(inp).is_file():
            messagebox.showerror("Invalid Input", "Please select a valid input file.")
            return
        if not password:
            messagebox.showerror("Missing Password", "Please enter a password.")
            return
        if mode == "encrypt" and password != self.confirm_var.get():
            messagebox.showerror("Password Mismatch", "Passwords do not match.")
            return

        if out and Path(out).exists():
            overwrite = messagebox.askyesno(
                "Overwrite File?",
                f"The output file already exists:\n{out}\n\nDo you want to overwrite it?",
            )
            if not overwrite:
                return

        self._set_busy(True)
        self.progress["value"] = 0
        self.status_var.set(
            "Deriving key and encrypting..." if mode == "encrypt" else "Deriving key and decrypting..."
        )

        worker = threading.Thread(
            target=self._run_worker,
            args=(mode, inp, out, password, self.delete_src_var.get()),
            daemon=True,
        )
        worker.start()

    def _run_worker(
        self,
        mode: str,
        inp: str,
        out: str | None,
        password: str,
        delete_src: bool,
    ) -> None:
        def on_progress(done: int, total: int) -> None:
            pct = 100.0 if total == 0 else (done / total) * 100.0
            self.after(0, self._update_progress, pct)

        try:
            if mode == "encrypt":
                result_path = encrypt_file(inp, out, password, progress_callback=on_progress)
            else:
                result_path = decrypt_file(inp, out, password, progress_callback=on_progress)

            if delete_src and Path(inp).resolve() != result_path.resolve():
                Path(inp).unlink(missing_ok=True)

            self.after(0, self._on_success, mode, result_path)
        except EncryptionToolError as exc:
            self.after(0, self._on_error, str(exc))
        except Exception as exc:
            self.after(0, self._on_error, f"Unexpected error: {exc}")

    def _update_progress(self, pct: float) -> None:
        self.progress["value"] = pct
        self.status_var.set(f"Processing... {pct:.1f}%")

    def _on_success(self, mode: str, result_path: Path) -> None:
        self._set_busy(False)
        self.progress["value"] = 100
        action = "Encrypted" if mode == "encrypt" else "Decrypted"
        self.status_var.set(f"{action} successfully -> {result_path}")
        self.password_var.set("")
        self.confirm_var.set("")
        messagebox.showinfo("Success", f"{action} file saved to:\n{result_path}")

    def _on_error(self, message: str) -> None:
        self._set_busy(False)
        self.progress["value"] = 0
        self.status_var.set(f"Error: {message}")
        messagebox.showerror("Operation Failed", message)

    def _set_busy(self, busy: bool) -> None:
        self._is_busy = busy
        state = tk.DISABLED if busy else tk.NORMAL
        self.action_btn.config(state=state)


def launch_gui() -> None:
    """Launch the Tkinter GUI application."""
    app = EncryptionApp()
    app.mainloop()
