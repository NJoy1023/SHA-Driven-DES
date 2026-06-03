import tkinter as tk
from tkinter import ttk, messagebox, font as tkfont
import threading
import time
import io
import sys
import secrets

try:
    from utils import hex_to_bits, bits_to_hex, permute, xor_bits
    from key_schedule import build_key_schedule, get_key_schedule_sha256_hex
    from sbox_generator import build_sboxes, get_sbox_master_seed_hex, get_row_nonlinearity_report
    from feistel import f_function
    from improved_des import encrypt, decrypt, IP_TABLE, FP_TABLE
except ImportError as e:
    import tkinter as tk
    from tkinter import messagebox
    root = tk.Tk()
    root.withdraw()
    messagebox.showerror(
        "Import Error",
        f"Could not import IDES modules:\n{e}\n\n"
        "Make sure ui.py is in the same folder as:\n"
        "feistel.py, improved_des.py, key_schedule.py,\nsbox_generator.py, utils.py"
    )
    sys.exit(1)


# ══════════════════════════════════════════════════════════════════════════════
#  COLOUR PALETTE  (dark theme)
# ══════════════════════════════════════════════════════════════════════════════
C = {
    "bg":          "#0F1117",   # main window background
    "panel":       "#181C27",   # card / panel background
    "border":      "#252B3B",   # subtle borders
    "accent":      "#4F8EF7",   # primary blue accent
    "accent2":     "#A78BFA",   # purple accent (decrypt)
    "success":     "#34D399",   # green — success / encrypt result
    "warning":     "#FBBF24",   # amber — warning
    "danger":      "#F87171",   # red — error
    "text":        "#E2E8F0",   # primary text
    "muted":       "#64748B",   # secondary / muted text
    "mono_bg":     "#0D1021",   # monospace log background
    "round_done":  "#1E3A2F",   # completed round cell bg
    "round_active":"#1E2D4A",   # active round cell bg
    "round_empty": "#141824",   # pending round cell bg
    "label_enc":   "#DBEAFE",   # encrypt label text (blue tint)
    "label_dec":   "#EDE9FE",   # decrypt label text (purple tint)
}

FONT_UI   = ("Segoe UI", 10)
FONT_MONO = ("Consolas", 9)
FONT_H1   = ("Segoe UI", 16, "bold")
FONT_H2   = ("Segoe UI", 11, "bold")
FONT_SM   = ("Segoe UI", 9)
FONT_MONO_SM = ("Consolas", 8)


# ══════════════════════════════════════════════════════════════════════════════
#  HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def _validate_hex(value: str, expected_len: int) -> str | None:
    """Return None if valid, else an error message."""
    value = value.strip().upper()
    if len(value) != expected_len:
        return f"Must be exactly {expected_len} hex characters (got {len(value)})"
    try:
        int(value, 16)
    except ValueError:
        return "Contains non-hex characters (0-9, A-F only)"
    return None


def _random_hex(n_chars: int) -> str:
    return secrets.token_hex(n_chars // 2).upper()


def _collect_round_data(data_hex: str, key_hex: str, mode: str):
    """
    Run encrypt/decrypt while capturing per-round L/R halves and sub-key hex.
    Returns (result_hex, rounds_info, key_info, sbox_nl) or raises.

    rounds_info  : list of dicts  {round, L_in, R_in, L_out, R_out, subkey_hex}
    key_info     : dict  {ks_sha256, sb_sha256}
    sbox_nl      : 8×4 int matrix of nonlinearity values
    """
    key_bits     = hex_to_bits(key_hex)
    data_bits    = hex_to_bits(data_hex)
    sub_key_list = build_key_schedule(key_bits)
    sbox_list    = build_sboxes(key_bits)

    ks_sha256 = get_key_schedule_sha256_hex(key_bits)
    sb_sha256 = get_sbox_master_seed_hex(key_bits)
    sbox_nl   = get_row_nonlinearity_report(sbox_list)

    if mode == "encrypt":
        active_keys = sub_key_list
    else:
        active_keys = list(reversed(sub_key_list))

    # IP
    after_ip   = permute(data_bits, IP_TABLE)
    left_half  = after_ip[:32]
    right_half = after_ip[32:]

    rounds_info = []
    for round_index in range(32):
        L_in = bits_to_hex(left_half)
        R_in = bits_to_hex(right_half)

        subkey_hex = bits_to_hex(active_keys[round_index])  # 48-bit → 12 hex chars

        feistel_out  = f_function(right_half, active_keys[round_index], sbox_list)
        new_right    = xor_bits(left_half, feistel_out)
        left_half    = right_half
        right_half   = new_right

        rounds_info.append({
            "round":      round_index + 1,
            "L_in":       L_in,
            "R_in":       R_in,
            "L_out":      bits_to_hex(left_half),
            "R_out":      bits_to_hex(right_half),
            "subkey_hex": subkey_hex,
        })

    # FP
    pre_fp      = right_half + left_half
    result_bits = permute(pre_fp, FP_TABLE)
    result_hex  = bits_to_hex(result_bits)

    return result_hex, rounds_info, {"ks_sha256": ks_sha256, "sb_sha256": sb_sha256}, sbox_nl


# ══════════════════════════════════════════════════════════════════════════════
#  MAIN APPLICATION CLASS
# ══════════════════════════════════════════════════════════════════════════════

class IDESApp(tk.Tk):
    def __init__(self):
        super().__init__()

        self.title("IDES — Improved DES Demonstration")
        self.geometry("1100x780")
        self.minsize(900, 680)
        self.configure(bg=C["bg"])

        self._mode = tk.StringVar(value="encrypt")
        self._running = False

        self._build_ui()

    # ── UI Construction ───────────────────────────────────────────────────────

    def _build_ui(self):
        # ── Title bar ────────────────────────────────────────────────────────
        title_bar = tk.Frame(self, bg=C["panel"], pady=14)
        title_bar.pack(fill="x")

        tk.Label(
            title_bar, text="IDES", font=("Segoe UI", 20, "bold"),
            fg=C["accent"], bg=C["panel"]
        ).pack(side="left", padx=(20, 6))

        tk.Label(
            title_bar, text="Improved DES  ·  128-bit key  ·  32 Feistel rounds  ·  Dynamic S-boxes",
            font=FONT_UI, fg=C["muted"], bg=C["panel"]
        ).pack(side="left", padx=(0, 20))

        # ── Main layout: left column + right column ───────────────────────────
        body = tk.Frame(self, bg=C["bg"])
        body.pack(fill="both", expand=True, padx=16, pady=12)

        left_col  = tk.Frame(body, bg=C["bg"])
        right_col = tk.Frame(body, bg=C["bg"])
        left_col.pack(side="left", fill="both", expand=False, padx=(0, 8))
        right_col.pack(side="left", fill="both", expand=True)

        left_col.config(width=380)
        left_col.pack_propagate(False)

        self._build_input_panel(left_col)
        self._build_stats_panel(left_col)
        self._build_right_panel(right_col)

    # ── Left: Inputs ─────────────────────────────────────────────────────────

    def _build_input_panel(self, parent):
        card = self._card(parent, "Cipher Parameters")

        # Mode toggle
        mode_row = tk.Frame(card, bg=C["panel"])
        mode_row.pack(fill="x", pady=(0, 12))

        self._enc_btn = self._toggle_btn(mode_row, "🔒  Encrypt", "encrypt")
        self._dec_btn = self._toggle_btn(mode_row, "🔓  Decrypt", "decrypt")
        self._enc_btn.pack(side="left", expand=True, fill="x", padx=(0, 4))
        self._dec_btn.pack(side="left", expand=True, fill="x", padx=(4, 0))
        self._update_mode_buttons()

        # Key input
        self._key_var   = tk.StringVar()
        self._data_var  = tk.StringVar()
        self._input_label_var = tk.StringVar(value="Plaintext  (16 hex chars — 64 bits)")

        self._build_hex_field(
            card,
            label_var=None,
            label_text="Master Key  (32 hex chars — 128 bits)",
            var=self._key_var,
            max_len=32,
            random_fn=lambda: _random_hex(32),
            demo_val="AABB09182736CCDD1683F84F8C1AD287",
        )

        self._input_lbl_widget = self._build_hex_field(
            card,
            label_var=self._input_label_var,
            label_text=None,
            var=self._data_var,
            max_len=16,
            random_fn=lambda: _random_hex(16),
            demo_val="0123456789ABCDEF",
        )

        # Run button
        self._run_btn = tk.Button(
            card, text="▶  Run Cipher",
            font=("Segoe UI", 11, "bold"),
            bg=C["accent"], fg="#FFFFFF",
            activebackground="#3A7AE0", activeforeground="#FFFFFF",
            relief="flat", cursor="hand2", pady=10,
            command=self._on_run,
        )
        self._run_btn.pack(fill="x", pady=(8, 0))

        # Result display
        result_card = self._card(parent, "Result")

        self._result_label_var = tk.StringVar(value="Ciphertext")
        tk.Label(result_card, textvariable=self._result_label_var,
                 font=FONT_SM, fg=C["muted"], bg=C["panel"]).pack(anchor="w")

        result_frame = tk.Frame(result_card, bg=C["mono_bg"],
                                highlightbackground=C["border"], highlightthickness=1)
        result_frame.pack(fill="x", pady=(4, 0))

        self._result_var = tk.StringVar(value="—")
        result_lbl = tk.Label(
            result_frame, textvariable=self._result_var,
            font=("Consolas", 13, "bold"), fg=C["success"],
            bg=C["mono_bg"], pady=10, padx=12, anchor="w",
        )
        result_lbl.pack(fill="x")

        copy_btn = tk.Button(
            result_frame, text="Copy",
            font=FONT_SM, fg=C["muted"], bg=C["mono_bg"],
            activebackground=C["border"], relief="flat",
            cursor="hand2", padx=8,
            command=self._copy_result,
        )
        copy_btn.place(relx=1.0, rely=0.5, anchor="e", x=-6)

        self._result_lbl_widget = result_lbl

    def _toggle_btn(self, parent, text, mode):
        btn = tk.Button(
            parent, text=text,
            font=FONT_UI, relief="flat", cursor="hand2", pady=7,
            command=lambda m=mode: self._set_mode(m),
        )
        return btn

    def _update_mode_buttons(self):
        m = self._mode.get()
        if m == "encrypt":
            self._enc_btn.config(bg=C["accent"],   fg="#FFFFFF")
            self._dec_btn.config(bg=C["border"],   fg=C["muted"])
        else:
            self._enc_btn.config(bg=C["border"],   fg=C["muted"])
            self._dec_btn.config(bg=C["accent2"],  fg="#FFFFFF")

    def _set_mode(self, mode):
        self._mode.set(mode)
        self._update_mode_buttons()
        if mode == "encrypt":
            self._input_label_var.set("Plaintext  (16 hex chars — 64 bits)")
            self._result_label_var.set("Ciphertext")
            self._result_lbl_widget.config(fg=C["success"])
        else:
            self._input_label_var.set("Ciphertext  (16 hex chars — 64 bits)")
            self._result_label_var.set("Recovered Plaintext")
            self._result_lbl_widget.config(fg=C["accent2"])
        self._result_var.set("—")

    def _build_hex_field(self, parent, label_var, label_text, var, max_len, random_fn, demo_val):
        """Build a labelled hex input with Random / Demo buttons. Returns the label widget."""
        if label_var:
            lbl = tk.Label(parent, textvariable=label_var,
                           font=FONT_SM, fg=C["muted"], bg=C["panel"])
        else:
            lbl = tk.Label(parent, text=label_text,
                           font=FONT_SM, fg=C["muted"], bg=C["panel"])
        lbl.pack(anchor="w", pady=(8, 2))

        entry = tk.Entry(
            parent, textvariable=var,
            font=("Consolas", 10), bg=C["mono_bg"],
            fg=C["text"], insertbackground=C["text"],
            relief="flat", bd=6,
            highlightbackground=C["border"], highlightthickness=1,
        )
        entry.pack(fill="x")

        btn_row = tk.Frame(parent, bg=C["panel"])
        btn_row.pack(fill="x", pady=(3, 0))

        for btn_text, cmd in [
            ("Random", lambda rf=random_fn, v=var: v.set(rf())),
            ("Demo",   lambda dv=demo_val,  v=var: v.set(dv)),
            ("Clear",  lambda v=var: v.set("")),
        ]:
            tk.Button(
                btn_row, text=btn_text, font=FONT_SM,
                bg=C["border"], fg=C["muted"], relief="flat",
                cursor="hand2", padx=8, pady=3,
                activebackground=C["accent"], activeforeground="#fff",
                command=cmd,
            ).pack(side="left", padx=(0, 4))

        return lbl

    # ── Left: Stats panel ─────────────────────────────────────────────────────

    def _build_stats_panel(self, parent):
        card = self._card(parent, "Algorithm Summary")

        rows = [
            ("Architecture",   "Feistel network"),
            ("Key size",       "128 bits  (32 hex chars)"),
            ("Block size",     "64 bits   (16 hex chars)"),
            ("Rounds",         "32"),
            ("Sub-key size",   "48 bits per round"),
            ("S-boxes",        "8 dynamic (key-derived)"),
            ("S-box dims",     "4 rows × 16 cols"),
            ("NL threshold",   "≥ 2 (Walsh-Hadamard verified)"),
            ("Key expansion",  "SHA-256 mixing + PC-1/PC-2"),
        ]
        for label, value in rows:
            row = tk.Frame(card, bg=C["panel"])
            row.pack(fill="x", pady=1)
            tk.Label(row, text=label, font=FONT_SM, fg=C["muted"],
                     bg=C["panel"], width=16, anchor="w").pack(side="left")
            tk.Label(row, text=value, font=("Consolas", 9), fg=C["text"],
                     bg=C["panel"], anchor="w").pack(side="left")

    # ── Right panel: tabs ─────────────────────────────────────────────────────

    def _build_right_panel(self, parent):
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("Dark.TNotebook",
                        background=C["bg"], borderwidth=0, tabmargins=0)
        style.configure("Dark.TNotebook.Tab",
                        background=C["border"], foreground=C["muted"],
                        padding=[14, 6], font=FONT_UI, borderwidth=0)
        style.map("Dark.TNotebook.Tab",
                  background=[("selected", C["panel"])],
                  foreground=[("selected", C["text"])])

        nb = ttk.Notebook(parent, style="Dark.TNotebook")
        nb.pack(fill="both", expand=True)

        # Tab 1 — Round progress
        round_tab = tk.Frame(nb, bg=C["panel"])
        nb.add(round_tab, text="  Round Progress  ")
        self._build_round_tab(round_tab)

        # Tab 2 — Round detail log
        log_tab = tk.Frame(nb, bg=C["panel"])
        nb.add(log_tab, text="  Round Detail  ")
        self._build_log_tab(log_tab)

        # Tab 3 — Key material
        key_tab = tk.Frame(nb, bg=C["panel"])
        nb.add(key_tab, text="  Key Material  ")
        self._build_key_tab(key_tab)

        # Tab 4 — S-box report
        sbox_tab = tk.Frame(nb, bg=C["panel"])
        nb.add(sbox_tab, text="  S-Box Report  ")
        self._build_sbox_tab(sbox_tab)

    # ── Tab 1: Round grid ─────────────────────────────────────────────────────

    def _build_round_tab(self, parent):
        header = tk.Frame(parent, bg=C["panel"], pady=8)
        header.pack(fill="x", padx=12)

        self._progress_label = tk.Label(
            header, text="Run the cipher to see round-by-round progress.",
            font=FONT_UI, fg=C["muted"], bg=C["panel"]
        )
        self._progress_label.pack(side="left")

        self._progress_bar_var = tk.DoubleVar(value=0)
        pb_frame = tk.Frame(parent, bg=C["border"], height=4)
        pb_frame.pack(fill="x", padx=12)
        self._progress_fill = tk.Frame(pb_frame, bg=C["accent"], height=4, width=0)
        self._progress_fill.place(x=0, y=0, relheight=1.0)

        # 32 round cells in an 8×4 grid
        grid_outer = tk.Frame(parent, bg=C["panel"])
        grid_outer.pack(fill="both", expand=True, padx=12, pady=10)

        self._round_cells  = []   # list of (frame, lbl_round, lbl_lr)
        self._round_frames = []

        COLS = 8
        for i in range(32):
            row_idx = i // COLS
            col_idx = i  % COLS

            cell = tk.Frame(
                grid_outer, bg=C["round_empty"],
                highlightbackground=C["border"], highlightthickness=1,
                padx=4, pady=4,
            )
            cell.grid(row=row_idx, column=col_idx, padx=3, pady=3, sticky="nsew")
            grid_outer.columnconfigure(col_idx, weight=1)
            grid_outer.rowconfigure(row_idx, weight=1)

            lbl_r = tk.Label(cell, text=f"R{i+1:02d}", font=("Consolas", 8, "bold"),
                             fg=C["muted"], bg=C["round_empty"])
            lbl_r.pack()

            lbl_lr = tk.Label(cell, text="", font=("Consolas", 7),
                              fg=C["muted"], bg=C["round_empty"],
                              wraplength=90, justify="center")
            lbl_lr.pack()

            self._round_cells.append((cell, lbl_r, lbl_lr))

        # Legend
        legend = tk.Frame(parent, bg=C["panel"], pady=6)
        legend.pack(padx=12, anchor="w")
        for color, label in [
            (C["round_empty"],  "Pending"),
            (C["round_active"], "Active"),
            (C["round_done"],   "Complete"),
        ]:
            f = tk.Frame(legend, bg=color, width=12, height=12,
                         highlightbackground=C["border"], highlightthickness=1)
            f.pack(side="left", padx=(0, 4))
            tk.Label(legend, text=label, font=FONT_SM,
                     fg=C["muted"], bg=C["panel"]).pack(side="left", padx=(0, 12))

    def _reset_round_cells(self):
        for cell, lbl_r, lbl_lr in self._round_cells:
            cell.config(bg=C["round_empty"], highlightbackground=C["border"])
            lbl_r.config(fg=C["muted"], bg=C["round_empty"])
            lbl_lr.config(text="", bg=C["round_empty"])

    def _activate_round_cell(self, idx, L_out, R_out, done=False):
        cell, lbl_r, lbl_lr = self._round_cells[idx]
        if done:
            bg = C["round_done"]
            fg = C["success"]
            border = C["success"]
        else:
            bg = C["round_active"]
            fg = C["accent"]
            border = C["accent"]
        cell.config(bg=bg, highlightbackground=border)
        lbl_r.config(fg=fg, bg=bg)
        lbl_lr.config(text=f"L:{L_out}\nR:{R_out}", fg=fg, bg=bg)

    # ── Tab 2: Round detail log ───────────────────────────────────────────────

    def _build_log_tab(self, parent):
        ctrl = tk.Frame(parent, bg=C["panel"], pady=6)
        ctrl.pack(fill="x", padx=12)

        tk.Label(ctrl, text="Per-round L/R halves and sub-key snapshot",
                 font=FONT_SM, fg=C["muted"], bg=C["panel"]).pack(side="left")

        tk.Button(ctrl, text="Clear", font=FONT_SM,
                  bg=C["border"], fg=C["muted"], relief="flat",
                  cursor="hand2", padx=8,
                  command=lambda: self._log_text.config(state="normal") or
                                  self._log_text.delete("1.0", "end") or
                                  self._log_text.config(state="disabled")
                  ).pack(side="right")

        frame = tk.Frame(parent, bg=C["mono_bg"])
        frame.pack(fill="both", expand=True, padx=12, pady=(0, 8))

        self._log_text = tk.Text(
            frame, font=FONT_MONO_SM, bg=C["mono_bg"], fg=C["text"],
            insertbackground=C["text"], relief="flat",
            padx=10, pady=8, state="disabled", wrap="none",
        )
        sb_y = tk.Scrollbar(frame, command=self._log_text.yview, bg=C["border"])
        sb_x = tk.Scrollbar(frame, orient="horizontal",
                            command=self._log_text.xview, bg=C["border"])
        self._log_text.config(yscrollcommand=sb_y.set, xscrollcommand=sb_x.set)
        sb_y.pack(side="right", fill="y")
        sb_x.pack(side="bottom", fill="x")
        self._log_text.pack(fill="both", expand=True)

        # Tag colours
        self._log_text.tag_config("header",  foreground=C["accent"],  font=("Consolas", 9, "bold"))
        self._log_text.tag_config("label",   foreground=C["muted"],   font=FONT_MONO_SM)
        self._log_text.tag_config("value",   foreground=C["text"],    font=FONT_MONO_SM)
        self._log_text.tag_config("ok",      foreground=C["success"], font=("Consolas", 9, "bold"))
        self._log_text.tag_config("divider", foreground=C["border"],  font=FONT_MONO_SM)

    def _log(self, text, tag="value"):
        self._log_text.config(state="normal")
        self._log_text.insert("end", text, tag)
        self._log_text.see("end")
        self._log_text.config(state="disabled")

    def _log_clear(self):
        self._log_text.config(state="normal")
        self._log_text.delete("1.0", "end")
        self._log_text.config(state="disabled")

    # ── Tab 3: Key material ───────────────────────────────────────────────────

    def _build_key_tab(self, parent):
        self._key_text = tk.Text(
            parent, font=FONT_MONO_SM, bg=C["mono_bg"], fg=C["text"],
            insertbackground=C["text"], relief="flat",
            padx=12, pady=10, state="disabled", wrap="word",
        )
        sb = tk.Scrollbar(parent, command=self._key_text.yview, bg=C["border"])
        self._key_text.config(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self._key_text.pack(fill="both", expand=True, padx=8, pady=8)

        self._key_text.tag_config("head",  foreground=C["accent"],  font=("Consolas", 9, "bold"))
        self._key_text.tag_config("label", foreground=C["muted"],   font=FONT_MONO_SM)
        self._key_text.tag_config("hash",  foreground=C["warning"], font=("Consolas", 8))
        self._key_text.tag_config("ok",    foreground=C["success"], font=("Consolas", 9, "bold"))
        self._key_text.tag_config("div",   foreground=C["border"],  font=FONT_MONO_SM)

    def _fill_key_tab(self, key_hex, key_info):
        t = self._key_text
        t.config(state="normal")
        t.delete("1.0", "end")

        ks  = key_info["ks_sha256"]
        sb  = key_info["sb_sha256"]

        t.insert("end", "KEY MATERIAL REPORT\n", "head")
        t.insert("end", "─" * 64 + "\n", "div")
        t.insert("end", "Master Key (128-bit)\n", "label")
        t.insert("end", f"  {key_hex.upper()}\n\n", "hash")

        t.insert("end", "Key-Schedule SHA-256\n", "label")
        t.insert("end", "  SHA-256( PC1(K_left) ‖ PC1(K_right) )\n", "label")
        t.insert("end", f"  {ks[:32]}\n  {ks[32:]}\n\n", "hash")

        t.insert("end", "S-Box Master Seed SHA-256\n", "label")
        t.insert("end", "  SHA-256( 128-bit key bytes )\n", "label")
        t.insert("end", f"  {sb[:32]}\n  {sb[32:]}\n\n", "hash")

        t.insert("end", "Operations performed during key setup:\n", "label")
        for step in [
            "  1. Split 128-bit key → K_left (64-bit) + K_right (64-bit)",
            "  2. Apply PC-1 permutation to each half → 56 bits each",
            "  3. SHA-256( PC-1(K_left) ‖ PC-1(K_right) ) → 256-bit material",
            "  4. Split 256-bit material → C register (128-bit) + D register (128-bit)",
            "  5. For each of 32 rounds:",
            "       a. Left-rotate C and D by SHIFT_SCHEDULE[i]",
            "       b. Take C[:28] ‖ D[:28] → 56-bit input",
            "       c. Apply PC-2 compression → 48-bit raw sub-key",
            "       d. XOR with RotL(SK_{i-1}, shift) → final SK_i",
        ]:
            t.insert("end", step + "\n", "label")

        t.insert("end", "\n✔  32 sub-keys (48-bit each) generated successfully\n", "ok")
        t.config(state="disabled")

    # ── Tab 4: S-box report ───────────────────────────────────────────────────

    def _build_sbox_tab(self, parent):
        self._sbox_text = tk.Text(
            parent, font=FONT_MONO_SM, bg=C["mono_bg"], fg=C["text"],
            insertbackground=C["text"], relief="flat",
            padx=12, pady=10, state="disabled", wrap="none",
        )
        sb = tk.Scrollbar(parent, command=self._sbox_text.yview, bg=C["border"])
        self._sbox_text.config(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self._sbox_text.pack(fill="both", expand=True, padx=8, pady=8)

        self._sbox_text.tag_config("head",  foreground=C["accent"],  font=("Consolas", 9, "bold"))
        self._sbox_text.tag_config("label", foreground=C["muted"],   font=FONT_MONO_SM)
        self._sbox_text.tag_config("ok",    foreground=C["success"], font=("Consolas", 9, "bold"))
        self._sbox_text.tag_config("warn",  foreground=C["warning"], font=FONT_MONO_SM)
        self._sbox_text.tag_config("div",   foreground=C["border"],  font=FONT_MONO_SM)

    def _fill_sbox_tab(self, key_hex, sbox_nl):
        t = self._sbox_text
        t.config(state="normal")
        t.delete("1.0", "end")

        t.insert("end", "DYNAMIC S-BOX NON-LINEARITY REPORT\n", "head")
        t.insert("end", "─" * 64 + "\n", "div")
        t.insert("end", "Each S-box is a 4×16 bijective mapping derived from the master key.\n", "label")
        t.insert("end", "Non-linearity (NL) is verified per row via Walsh-Hadamard Transform.\n", "label")
        t.insert("end", "Threshold: NL ≥ 2   |   Max possible for 4-bit function: 4\n\n", "label")

        t.insert("end", f"{'S-Box':<8}{'Row 0':>8}{'Row 1':>8}{'Row 2':>8}{'Row 3':>8}{'Status':>10}\n", "head")
        t.insert("end", "─" * 48 + "\n", "div")

        all_pass = True
        for i, row_nls in enumerate(sbox_nl):
            status = "✔ PASS" if all(nl >= 2 for nl in row_nls) else "✗ FAIL"
            tag = "ok" if "PASS" in status else "warn"
            if "FAIL" in status:
                all_pass = False
            line = f"S-Box {i+1:<2}  "
            for nl in row_nls:
                line += f"  NL={nl}  "
            line += f"  {status}\n"
            t.insert("end", line, tag)

        t.insert("end", "\n" + "─" * 48 + "\n", "div")

        if all_pass:
            t.insert("end", "✔  All 32 S-box rows pass the NL ≥ 2 threshold.\n\n", "ok")
        else:
            t.insert("end", "✗  One or more rows failed the NL threshold.\n\n", "warn")

        t.insert("end", "How S-boxes are generated:\n", "head")
        for step in [
            "  1. Compute master_seed = SHA-256(128-bit key bytes)",
            "  2. For each S-box (0–7) and each row (0–3):",
            "       a. row_hash = SHA-256(master_seed ‖ sbox_idx ‖ row_idx ‖ attempt)",
            "       b. Fisher-Yates shuffle [0..15] using row_hash bytes",
            "       c. WHT non-linearity check — retry if NL < 2",
            "  3. Result: 8 × 4 rows × 16 cols of bijective mappings",
        ]:
            t.insert("end", step + "\n", "label")

        t.config(state="disabled")

    # ── Card factory ──────────────────────────────────────────────────────────

    def _card(self, parent, title: str) -> tk.Frame:
        wrapper = tk.Frame(parent, bg=C["bg"], pady=4)
        wrapper.pack(fill="x")

        inner = tk.Frame(
            wrapper, bg=C["panel"],
            highlightbackground=C["border"], highlightthickness=1,
            padx=14, pady=10,
        )
        inner.pack(fill="x")

        tk.Label(inner, text=title.upper(), font=("Segoe UI", 8, "bold"),
                 fg=C["accent"], bg=C["panel"], pady=(0)).pack(anchor="w")

        sep = tk.Frame(inner, bg=C["border"], height=1)
        sep.pack(fill="x", pady=(4, 8))

        return inner

    # ── Run logic ─────────────────────────────────────────────────────────────

    def _on_run(self):
        if self._running:
            return

        key_hex  = self._key_var.get().strip().upper()
        data_hex = self._data_var.get().strip().upper()
        mode     = self._mode.get()

        err_key  = _validate_hex(key_hex, 32)
        err_data = _validate_hex(data_hex, 16)

        if err_key:
            messagebox.showerror("Invalid Key", f"Key error:\n{err_key}")
            return
        if err_data:
            label = "Plaintext" if mode == "encrypt" else "Ciphertext"
            messagebox.showerror(f"Invalid {label}", f"{label} error:\n{err_data}")
            return

        self._running = True
        self._run_btn.config(state="disabled", text="Running…")
        self._result_var.set("—")
        self._reset_round_cells()
        self._log_clear()
        self._progress_label.config(text="Initializing…", fg=C["muted"])
        self._progress_fill.config(width=0)

        threading.Thread(
            target=self._run_cipher_thread,
            args=(data_hex, key_hex, mode),
            daemon=True,
        ).start()

    def _run_cipher_thread(self, data_hex, key_hex, mode):
        try:
            label_prefix = "Encrypting" if mode == "encrypt" else "Decrypting"
            self._ui(lambda: self._progress_label.config(
                text=f"{label_prefix} — building key schedule & S-boxes…", fg=C["muted"]))

            result_hex, rounds_info, key_info, sbox_nl = _collect_round_data(data_hex, key_hex, mode)

            # Fill key tab and S-box tab (non-animated)
            self._ui(lambda: self._fill_key_tab(key_hex, key_info))
            self._ui(lambda: self._fill_sbox_tab(key_hex, sbox_nl))

            # Animate rounds
            total_rounds = len(rounds_info)
            tab_w = self.winfo_width() - 380 - 40   # approx right panel width

            self._ui(lambda: self._log(
                f"{'─'*64}\n"
                f"  MODE  : {mode.upper()}\n"
                f"  INPUT : {data_hex}\n"
                f"  KEY   : {key_hex}\n"
                f"{'─'*64}\n",
                "header"
            ))

            for i, rd in enumerate(rounds_info):
                rn = rd["round"]
                # Activate current cell
                self._ui(lambda i=i, rd=rd: self._activate_round_cell(
                    i, rd["L_out"], rd["R_out"], done=False))

                # Log entry
                key_num = rn if mode == "encrypt" else (33 - rn)
                self._ui(lambda rn=rn, rd=rd, kn=key_num: self._log(
                    f"\nRound {rn:>2d}  (SK{kn:>2d})\n", "header"))
                self._ui(lambda rd=rd: self._log(
                    f"  L_in  : {rd['L_in']}\n"
                    f"  R_in  : {rd['R_in']}\n"
                    f"  SubKey: {rd['subkey_hex']}\n"
                    f"  L_out : {rd['L_out']}\n"
                    f"  R_out : {rd['R_out']}\n",
                    "value"
                ))

                # Progress bar
                frac  = (i + 1) / total_rounds
                pw    = max(int(frac * (self.winfo_width() - 420)), 0)
                pct   = int(frac * 100)
                self._ui(lambda pw=pw, pct=pct, rn=rn: (
                    self._progress_fill.config(width=pw),
                    self._progress_label.config(
                        text=f"Round {rn} / 32 complete  ({pct}%)", fg=C["text"])
                ))

                time.sleep(0.04)   # animation pacing — 32 rounds ≈ 1.3 s

                # Mark done
                self._ui(lambda i=i, rd=rd: self._activate_round_cell(
                    i, rd["L_out"], rd["R_out"], done=True))

            # Final summary
            op_count = 32 * (1 + 8 + 1 + 1)   # E-expand + 8 S-lookups + P-perm + XOR per round
            self._ui(lambda: self._log(
                f"\n{'─'*64}\n"
                f"  ✔  All 32 Feistel rounds complete\n"
                f"  ✔  {32} sub-keys applied\n"
                f"  ✔  {32 * 8} S-box lookups performed\n"
                f"  ✔  {32} XOR operations (L ⊕ F-output)\n"
                f"  ✔  Initial + Final permutation applied\n"
                f"  RESULT : {result_hex}\n"
                f"{'─'*64}\n",
                "ok"
            ))

            out_label = "Ciphertext" if mode == "encrypt" else "Recovered Plaintext"
            self._ui(lambda: (
                self._result_var.set(result_hex),
                self._result_label_var.set(out_label),
                self._progress_label.config(
                    text=f"✔  All 32 rounds complete  ·  {out_label}: {result_hex}",
                    fg=C["success"]),
            ))

        except Exception as exc:
            self._ui(lambda: (
                messagebox.showerror("Cipher Error", str(exc)),
                self._progress_label.config(text=f"Error: {exc}", fg=C["danger"]),
            ))
        finally:
            self._ui(lambda: (
                setattr(self, "_running", False),
                self._run_btn.config(state="normal", text="▶  Run Cipher"),
            ))

    def _ui(self, fn):
        """Schedule fn on the main thread and wait for it."""
        self.after(0, fn)

    def _copy_result(self):
        val = self._result_var.get()
        if val and val != "—":
            self.clipboard_clear()
            self.clipboard_append(val)


# ══════════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    app = IDESApp()
    app.mainloop()