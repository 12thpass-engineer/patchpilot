"""The window's texts are written for Windows. On macOS and Linux the few places that name Windows are exchanged while the files are handed to
the window, so app.js stays the same file on every system. tests/check_unix.py fails when a text here no longer exists there."""
import os, sys

MAC, NT = sys.platform == "darwin", os.name == "nt"

# (text in the file, on Linux, on macOS)
APP = [
    ("After a new Windows, on another PC, or when a folder moves or its drive gets another letter,",
     "After the system was installed anew, on another PC, or when a folder moves or its drive gets another name,", None),
    ("you need it after a new Windows, or to use", "you need it after the system was installed anew, or to use", None),
    ("After a new Windows, on another PC, or when that folder moves,", "After the system was installed anew, on another PC, or when that folder moves,", None),
    (r'"D:\\PatchPilot"', '"/media/usb/PatchPilot"', '"/Volumes/USB/PatchPilot"'),
    ("already runs under your Windows account", "already runs under your account on this PC", None),
    ("Everyone else gets no answer (Windows Firewall).", "Everyone else gets no answer at all.", None),
    ("<strong>The Windows Firewall rules are for an older list.</strong>", "<strong>The firewall rule is for an older list.</strong>", None),
    ("but a port scan can see an open port. Choose Edit to make it silent.", "but a port scan can see an open port. Choose Edit to make it silent.", "but a port scan can see an open port."),
    ("<li>If Windows asks about the firewall, allow private networks. If a device",
     "<li>If this PC has a firewall, such as ufw or firewalld, allow the port from the address above there. If a device",
     "<li>If macOS asks whether PatchPilot may accept incoming connections, choose Allow. If a device"),
    ('<label class="checkbox-label"><input id="nw_silent" type="checkbox" checked /><span>Give everyone else no answer at all, so a port scan finds nothing. '
     'This sets Windows Firewall rules; Windows asks for administrator approval.</span></label>',
     '<label class="checkbox-label"><input id="nw_silent" type="checkbox" checked /><span>Give everyone else no answer at all, so a port scan finds nothing. '
     "This adds a firewall rule; your system asks for an administrator's password.</span></label>",
     '<input id="nw_silent" type="checkbox" class="hidden" /><p class="row-sub" style="margin:0;">Everyone else is dropped without a word. A port scan can still see that a port is open.</p>'),
    ("Answer Windows…", "Answer the question…", None),
    ("to the trusted certificates of your Windows account.", "to the trusted certificates of this PC.", "to the trusted certificates in your keychain."),
    ("\\n\\nWindows then asks you to confirm. Its window can open behind this one.",
     "\\n\\nYour system then asks for an administrator's password. Its window can open behind this one.",
     "\\n\\nmacOS then asks for your password. Its window can open behind this one."),
    ("\\n\\nWindows asks you to confirm. Its window can open behind this one.",
     "\\n\\nYour system asks for an administrator's password. Its window can open behind this one.",
     "\\n\\nmacOS asks for your password. Its window can open behind this one."),
]
CSS = [('"Cascadia Mono", Consolas, ui-monospace, monospace', '"DejaVu Sans Mono", "Liberation Mono", monospace', '"SF Mono", Menlo, monospace'),
       ('"Cascadia Mono", Consolas, monospace', '"DejaVu Sans Mono", "Liberation Mono", monospace', '"SF Mono", Menlo, monospace')]
NAMES = [("this PC", "this Mac"), ("This PC", "This Mac"), ("another PC", "another computer"), ("other PC", "other computer"), ("drive or PC", "drive or computer"),
         ("the PC that runs PatchPilot", "the Mac that runs PatchPilot")]
KEYS = [("Ctrl+B", "Cmd+B"), ("Ctrl+L", "Cmd+L"), ("Ctrl+C", "Cmd+C")]
FILES = {"app.js": APP, "index.html": [], "style.css": CSS}


def say(text, mac=MAC):
    """One of PatchPilot's own sentences, as it is said on this system."""
    for old, new in NAMES if mac else (): text = text.replace(old, new)
    return text


def adapt(name, text, mac=MAC):
    """The content of one of the window's files, for macOS or Linux."""
    for old, linux, own in FILES.get(name, ()): text = text.replace(old, own if mac and own else linux)
    if mac and name != "style.css":
        for old, new in KEYS: text = text.replace(old, new)
        text = say(text, True)
    return text
