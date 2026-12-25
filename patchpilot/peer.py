"""Which program on this PC is at the other end of a connection. Windows knows, so nothing has to be believed that a program says about itself."""
import ctypes, itertools, os, socket
from ctypes import wintypes

SHELLS = {"cmd.exe", "conhost.exe", "openconsole.exe", "powershell.exe", "pwsh.exe", "bash.exe", "sh.exe"}      # they only start others


class _Row(ctypes.Structure):
    _fields_ = [(n, wintypes.DWORD) for n in ("state", "laddr", "lport", "raddr", "rport", "pid")]


class _Entry(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("usage", wintypes.DWORD), ("pid", wintypes.DWORD), ("heap", ctypes.c_size_t), ("module", wintypes.DWORD),
                ("threads", wintypes.DWORD), ("parent", wintypes.DWORD), ("priority", wintypes.LONG), ("flags", wintypes.DWORD), ("exe", wintypes.WCHAR * 260)]


def _owner(port, server):
    """Process id of the program whose connection goes from `port` to `server` on this PC."""
    ask, size = ctypes.WinDLL("iphlpapi").GetExtendedTcpTable, wintypes.DWORD(0)
    for _ in range(5):                                                           # the table can grow between two calls
        buf = ctypes.create_string_buffer(size.value + 1)
        rc = ask(buf, ctypes.byref(size), False, socket.AF_INET, 4, 0)            # 4: connections with their owner
        if rc == 0: break
        if rc != 122: raise OSError(rc, "GetExtendedTcpTable")                    # 122: the buffer is too small
    else: raise OSError("the connection table keeps growing")
    for i in range(wintypes.DWORD.from_buffer(buf).value):
        r = _Row.from_buffer(buf, 4 + i * ctypes.sizeof(_Row))
        if socket.ntohs(r.lport & 0xFFFF) == port and socket.ntohs(r.rport & 0xFFFF) == server: return r.pid
    return None


def _processes():
    """{process id: (name of its file, process id of the one that started it)}"""
    k = ctypes.WinDLL("kernel32"); k.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    snap = k.CreateToolhelp32Snapshot(2, 0)
    if snap in (None, ctypes.c_void_p(-1).value): raise OSError("CreateToolhelp32Snapshot")
    out, e = {}, _Entry(size=ctypes.sizeof(_Entry))
    try:
        ok = k.Process32FirstW(wintypes.HANDLE(snap), ctypes.byref(e))
        while ok:
            out[e.pid] = (e.exe, e.parent)
            ok = k.Process32NextW(wintypes.HANDLE(snap), ctypes.byref(e))
    finally: k.CloseHandle(wintypes.HANDLE(snap))
    return out


def chain(port, server):
    """The program at `port`, the one that started it, and so on."""
    pid, procs, out, seen = _owner(port, server), _processes(), [], set()
    while pid in procs and pid not in seen:
        seen.add(pid); name, parent = procs[pid]
        out.append(name.lower()); pid = parent
    return out


def program(port, server, link=False):
    """'claude.exe', or '' if this cannot be found out. link: the connection comes from PatchPilot's own bridge (link.py), so the app that
    started the bridge is meant."""
    try:
        if os.name == "nt": names = chain(port, server)
        else:
            from . import unix
            names = unix.chain(port, server); SHELLS.update(unix.SHELLS)
    except (OSError, ImportError): return ""
    if not names: return ""
    if not link: return names[0]
    above = list(itertools.dropwhile(lambda n: n == names[0], names))             # the bridge itself is two processes of one file
    return next((n for n in above if n not in SHELLS), above[0] if above else names[0])
