"""Palettes taken from the Ronin app (dark = 'RoninStyle' tokens.css; light = warm paper, Multi-Engine app.css)."""
import json, os
from .vault import put

PALETTES = {
    "dark": dict(bg="#0b0c0e", elev="#111317", card="#16181d", card2="#1d2026", hover="#242830", border="#232529",
                 ink="#f3f4f6", muted="#9ca3af", faint="#767e8c", acc="#2584ff", acc_d="#1665d8", acc_text="#ffffff",
                 link="#60a5fa", ok="#22c55e", warn="#f59e0b", bad="#ef4444", field="#111317", sel="#1d3a66"),
    "light": dict(bg="#efece5", elev="#f7f5f0", card="#fbfaf7", card2="#ebe8e0", hover="#e4e0d7", border="#e2dfd7",
                  ink="#1c1b18", muted="#5d5a52", faint="#8a867d", acc="#1c1b18", acc_d="#000000", acc_text="#ffffff",
                  link="#1665d8", ok="#2f8a4c", warn="#b7791f", bad="#b3261e", field="#ffffff", sel="#dcd8cc"),
}
FONT = "Segoe UI"
MONO = "Cascadia Mono"


class Theme:
    name = "dark"
    def __getattr__(self, k):
        try: return PALETTES[self.name][k]
        except KeyError: raise AttributeError(k)


T = Theme()


def apply(root, name):
    from tkinter import ttk
    T.name = name if name in PALETTES else "dark"
    root.configure(bg=T.bg)
    s = ttk.Style(root); s.theme_use("clam")
    s.configure(".", font=(FONT, 10), background=T.bg, foreground=T.ink, bordercolor=T.border, lightcolor=T.bg, darkcolor=T.bg,
                troughcolor=T.card2, focuscolor=T.acc)
    s.configure("TFrame", background=T.bg)
    s.configure("Card.TFrame", background=T.card)
    s.configure("TLabel", background=T.bg, foreground=T.ink)
    s.configure("Card.TLabel", background=T.card, foreground=T.ink)
    s.configure("Muted.TLabel", background=T.bg, foreground=T.muted)
    s.configure("CardMuted.TLabel", background=T.card, foreground=T.muted)
    s.configure("H1.TLabel", font=(FONT, 22, "bold")); s.configure("H2.TLabel", font=(FONT, 13, "bold"), background=T.card)
    s.configure("TButton", padding=(12, 7), borderwidth=0, background=T.card2, foreground=T.ink)
    s.map("TButton", background=[("active", T.hover), ("disabled", T.card)], foreground=[("disabled", T.faint)])
    s.configure("Accent.TButton", background=T.acc, foreground=T.acc_text, font=(FONT, 10, "bold"))
    s.map("Accent.TButton", background=[("active", T.acc_d), ("disabled", T.faint)])
    s.configure("Danger.TButton", background=T.card2, foreground=T.bad)
    s.map("Danger.TButton", background=[("active", T.hover)])
    s.configure("Small.TButton", padding=(8, 3), font=(FONT, 9))
    s.configure("Tool.TButton", padding=(14, 8))
    s.configure("Section.TLabel", font=(FONT, 11, "bold"), background=T.bg)
    s.configure("TEntry", fieldbackground=T.field, foreground=T.ink, insertcolor=T.ink, bordercolor=T.border, padding=5)
    s.configure("TCombobox", fieldbackground=T.field, background=T.card2, foreground=T.ink, arrowcolor=T.ink, padding=4)
    s.map("TCombobox", fieldbackground=[("readonly", T.field)], foreground=[("readonly", T.ink)], background=[("readonly", T.card2)])
    s.configure("TSpinbox", fieldbackground=T.field, foreground=T.ink, arrowcolor=T.ink)
    s.configure("TCheckbutton", background=T.bg, foreground=T.ink); s.configure("Card.TCheckbutton", background=T.card, foreground=T.ink)
    s.configure("TRadiobutton", background=T.card, foreground=T.ink)
    for st in ("TCheckbutton", "Card.TCheckbutton", "TRadiobutton"):
        s.map(st, indicatorcolor=[("selected", T.acc), ("!selected", T.field)], indicatorbackground=[("!selected", T.field), ("selected", T.field)],
              background=[("active", T.hover)] if st == "TCheckbutton" else [("active", T.card2)])
    s.configure("Treeview", rowheight=32, font=(FONT, 10), borderwidth=0, background=T.card, fieldbackground=T.card, foreground=T.ink)
    s.map("Treeview", background=[("selected", T.sel)], foreground=[("selected", T.ink)])
    s.configure("Treeview.Heading", font=(FONT, 9, "bold"), background=T.card2, foreground=T.muted, relief="flat")
    s.configure("TNotebook", background=T.bg, borderwidth=0)
    s.configure("TNotebook.Tab", padding=(18, 9), font=(FONT, 10), background=T.bg, foreground=T.muted)
    s.map("TNotebook.Tab", background=[("selected", T.card)], foreground=[("selected", T.ink)])
    s.configure("Vertical.TScrollbar", background=T.card2, troughcolor=T.bg, arrowcolor=T.muted)
    root.option_add("*TCombobox*Listbox.background", T.card); root.option_add("*TCombobox*Listbox.foreground", T.ink)
    root.option_add("*TCombobox*Listbox.selectBackground", T.sel); root.option_add("*Menu.background", T.card)
    root.option_add("*Menu.foreground", T.ink); root.option_add("*Menu.activeBackground", T.sel)


def load_settings(appdir):
    try:
        with open(os.path.join(appdir, "settings.json")) as f: st = json.load(f)
        return st if isinstance(st, dict) else {}
    except (OSError, ValueError): return {}


def save_settings(appdir, st):
    """Written in one step: this file also knows where the vault is, so it must never be left half written."""
    os.makedirs(appdir, exist_ok=True)
    file = os.path.join(appdir, "settings.json")
    with open(file + ".tmp", "w") as f: json.dump(st, f)
    put(file + ".tmp", file)
