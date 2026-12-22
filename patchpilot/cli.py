import argparse, getpass, os, sys
from .vault import Vault
from . import engine

def main():
    a = argparse.ArgumentParser("patchpilot"); a.add_argument("--vault", default="vault.pp")
    s = a.add_subparsers(dest="c", required=True)
    s.add_parser("init"); s.add_parser("list"); s.add_parser("pending")
    h = s.add_parser("add-host")
    for x in ("name", "address", "kind", "user"): h.add_argument(x)
    h.add_argument("--port", type=int, default=22); h.add_argument("--key-file"); h.add_argument("--notes", default="")
    for n in ("scan", "approve"): s.add_parser(n).add_argument("target")
    s.add_parser("audit")
    A = a.parse_args(); v = Vault(A.vault)
    if A.c == "init":
        v.create(getpass.getpass("New master passphrase (12+ chars): ")); print("vault created"); return
    v.unlock(os.environ.get("PATCHPILOT_PASSPHRASE") or getpass.getpass("Passphrase: "))
    if A.c == "add-host":
        pw = None if A.key_file else getpass.getpass("SSH password: ")
        key = open(A.key_file).read() if A.key_file else None
        v.add_host(A.name, A.address, A.kind, A.user, A.port, pw, key, A.notes); print("added")
    elif A.c == "list":
        for n in v.data["hosts"]: print(v.public_host(n))
    elif A.c == "scan": print(engine.scan_host(v, A.target))
    elif A.c == "pending":
        for k, p in v.data["pending"].items(): print(k, p["host"], p["status"])
    elif A.c == "approve": print(engine.approve(v, A.target))
    elif A.c == "audit":
        for e in v.data["audit"][-30:]: print(e)

if __name__ == "__main__": main()
