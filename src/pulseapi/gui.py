"""Interface gráfica moderna (Slate/Aurora dark UI) com Tkinter nativo e suporte a cofre."""

from __future__ import annotations

import threading
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, simpledialog, ttk

from pulseapi.client import send_request
from pulseapi.security import ALLOWED_METHODS, DEFAULT_TIMEOUT_SEC, SecurityValidationError
from pulseapi.vault import SavedRequest, VaultError, load_collection, save_collection

# Paleta moderna inspirada em IDEs atuais (Slate + Indigo/Cyan)
BG_APP = "#0f172a"
BG_SURFACE = "#1e293b"
BG_INPUT = "#020617"
FG_PRIMARY = "#f8fafc"
FG_MUTED = "#94a3b8"
ACCENT = "#38bdf8"
ACCENT_TEXT = "#0f172a"
BORDER = "#334155"


class PulseApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("PulseAPI — REST Client")
        self.geometry("920x640")
        self.minsize(720, 480)
        self.configure(bg=BG_APP)

        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(
            "Pulse.TCombobox",
            fieldbackground=BG_INPUT,
            background=BG_SURFACE,
            foreground=FG_PRIMARY,
            bordercolor=BORDER,
            arrowcolor=ACCENT,
        )

        # Header moderno
        header = tk.Frame(self, bg=BG_SURFACE, padx=18, pady=12, highlightbackground=BORDER, highlightthickness=1)
        header.pack(fill=tk.X, padx=16, pady=(16, 10))
        tk.Label(
            header,
            text="PulseAPI",
            fg=FG_PRIMARY,
            bg=BG_SURFACE,
            font=("Segoe UI", 16, "bold"),
        ).pack(side=tk.LEFT)
        tk.Label(
            header,
            text="  Native REST Inspector · Zero Telemetry · AES-256-GCM Vault",
            fg=FG_MUTED,
            bg=BG_SURFACE,
            font=("Segoe UI", 10),
        ).pack(side=tk.LEFT, padx=(6, 0), pady=(4, 0))

        # Request bar
        bar = tk.Frame(self, bg=BG_APP, padx=16)
        bar.pack(fill=tk.X, pady=(0, 8))

        self.method_var = tk.StringVar(value="GET")
        self.method_box = ttk.Combobox(
            bar,
            textvariable=self.method_var,
            values=sorted(ALLOWED_METHODS),
            width=10,
            state="readonly",
            style="Pulse.TCombobox",
        )
        self.method_box.pack(side=tk.LEFT, padx=(0, 8), ipady=4)

        self.url_entry = tk.Entry(
            bar,
            bg=BG_INPUT,
            fg=FG_PRIMARY,
            insertbackground=ACCENT,
            relief=tk.FLAT,
            highlightbackground=BORDER,
            highlightthickness=1,
            font=("JetBrains Mono", 10),
        )
        self.url_entry.insert(0, "https://httpbin.org/get")
        self.url_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8), ipady=6)

        self.send_btn = tk.Button(
            bar,
            text="Enviar",
            bg=ACCENT,
            fg=ACCENT_TEXT,
            activebackground="#7dd3fc",
            activeforeground=ACCENT_TEXT,
            relief=tk.FLAT,
            font=("Segoe UI", 10, "bold"),
            padx=18,
            pady=6,
            cursor="hand2",
            command=self._on_send,
        )
        self.send_btn.pack(side=tk.LEFT)

        # Toolbar de opções e cofre
        opts = tk.Frame(self, bg=BG_APP, padx=16)
        opts.pack(fill=tk.X, pady=(0, 8))
        self.allow_private_var = tk.BooleanVar(value=False)
        tk.Checkbutton(
            opts,
            text="Permitir redes privadas / localhost (relaxa anti-SSRF)",
            variable=self.allow_private_var,
            bg=BG_APP,
            fg=FG_MUTED,
            selectcolor=BG_SURFACE,
            activebackground=BG_APP,
            activeforeground=FG_PRIMARY,
            font=("Segoe UI", 9),
        ).pack(side=tk.LEFT)

        tk.Button(
            opts,
            text="Salvar no Cofre",
            bg=BG_SURFACE,
            fg=FG_PRIMARY,
            relief=tk.FLAT,
            padx=12,
            pady=4,
            command=self._on_save_vault,
        ).pack(side=tk.RIGHT, padx=(6, 0))
        tk.Button(
            opts,
            text="Abrir Cofre",
            bg=BG_SURFACE,
            fg=FG_PRIMARY,
            relief=tk.FLAT,
            padx=12,
            pady=4,
            command=self._on_load_vault,
        ).pack(side=tk.RIGHT)

        # Métricas / Status
        self.status_label = tk.Label(
            self,
            text="Pronto para inspecionar endpoints.",
            bg=BG_APP,
            fg=ACCENT,
            anchor="w",
            padx=16,
            font=("JetBrains Mono", 9, "bold"),
        )
        self.status_label.pack(fill=tk.X, pady=(2, 4))

        # Painel de resposta
        self.output = scrolledtext.ScrolledText(
            self,
            bg=BG_INPUT,
            fg=FG_PRIMARY,
            insertbackground=ACCENT,
            relief=tk.FLAT,
            highlightbackground=BORDER,
            highlightthickness=1,
            font=("JetBrains Mono", 10),
            padx=12,
            pady=12,
        )
        self.output.pack(fill=tk.BOTH, expand=True, padx=16, pady=(0, 12))

        # Footer
        footer = tk.Label(
            self,
            text="PulseAPI v3.0 · Windows & Linux · Security & Privacy by Design",
            bg=BG_SURFACE,
            fg=FG_MUTED,
            anchor="w",
            padx=16,
            pady=6,
            font=("Segoe UI", 9),
        )
        footer.pack(fill=tk.X, side=tk.BOTTOM)

    def _on_save_vault(self) -> None:
        path = filedialog.asksaveasfilename(defaultextension=".pulse.enc", filetypes=[("PulseAPI Vault", "*.pulse.enc")])
        if not path:
            return
        passphrase = simpledialog.askstring("Cofre", "Defina a senha (mín. 8 caracteres):", show="*")
        if not passphrase:
            return
        name = simpledialog.askstring("Cofre", "Nome da requisição:", initialvalue="Minha API") or "Minha API"
        try:
            item = SavedRequest(
                name=name,
                method=self.method_var.get(),
                url=self.url_entry.get(),
                allow_private_networks=self.allow_private_var.get(),
            )
            save_collection(path, [item], passphrase)
            messagebox.showinfo("Cofre", f"Requisição salva com AES-256-GCM em:\n{path}")
        except (VaultError, SecurityValidationError) as exc:
            messagebox.showerror("Cofre — Erro", str(exc))

    def _on_load_vault(self) -> None:
        path = filedialog.askopenfilename(filetypes=[("PulseAPI Vault", "*.pulse.enc"), ("Todos", "*.*")])
        if not path:
            return
        passphrase = simpledialog.askstring("Cofre", "Senha do cofre:", show="*")
        if not passphrase:
            return
        try:
            items = load_collection(path, passphrase)
            if not items:
                messagebox.showinfo("Cofre", "Cofre vazio.")
                return
            first = items[0]
            self.method_var.set(first.method)
            self.url_entry.delete(0, tk.END)
            self.url_entry.insert(0, first.url)
            self.allow_private_var.set(first.allow_private_networks)
            self.status_label.config(text=f"Carregado do cofre: {first.name} ({len(items)} item(ns))")
        except (VaultError, SecurityValidationError) as exc:
            messagebox.showerror("Cofre — Erro", str(exc))

    def _on_send(self) -> None:
        self.send_btn.config(state=tk.DISABLED)
        self.status_label.config(text="Enviando requisição...")
        method = self.method_var.get()
        url = self.url_entry.get()
        allow_private = self.allow_private_var.get()

        def worker() -> None:
            try:
                res = send_request(
                    method,
                    url,
                    timeout=DEFAULT_TIMEOUT_SEC,
                    allow_private_networks=allow_private,
                )
                text = f"{res.status_code} {res.reason} ({res.elapsed_ms} ms | {res.body_bytes} bytes)\n\n"
                if res.error:
                    text += f"Erro: {res.error}\n"
                else:
                    text += "=== Overview de Cabeçalhos de Segurança ===\n"
                    for k, v in res.security_headers_overview.items():
                        text += f"{k}: {v}\n"
                    text += "\n=== Corpo ===\n" + res.body_preview
                self.after(0, lambda: self._render_result(f"{res.status_code} {res.reason} · {res.elapsed_ms} ms", text))
            except SecurityValidationError as exc:
                self.after(0, lambda: self._render_error(str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _render_result(self, status: str, content: str) -> None:
        self.status_label.config(text=status)
        self.output.delete("1.0", tk.END)
        self.output.insert("1.0", content)
        self.send_btn.config(state=tk.NORMAL)

    def _render_error(self, message: str) -> None:
        self.status_label.config(text="Bloqueado por segurança")
        messagebox.showerror("PulseAPI — Validação de Segurança", message)
        self.send_btn.config(state=tk.NORMAL)


def main() -> None:
    app = PulseApp()
    app.mainloop()


if __name__ == "__main__":
    main()
