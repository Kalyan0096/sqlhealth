"""Egress self-test (M9): evidence that nothing leaves the machine except the SQL Server
connection the collector is configured for.

Three independent checks:
  static   every source file of the collector and analyzer is parsed, and its imports are
           compared with a list of network modules. Only the database driver (pymssql, in
           snapshot.py) and this guard (socket) may appear.
  guard    a socket guard (installed by the collector on every run) refuses any Python-level
           connection or name lookup that is not the configured SQL Server endpoint, before
           a packet is sent. The self-test proves it by attempting an outside connection.
  trace    on Linux with strace: run any command and list every connect()/sendto() the
           kernel saw, from every thread and child process. This also covers the database
           driver's own C code, which the Python guard cannot see.

    python -m collector.egress selftest [--report egress.txt]
    python -m collector.egress trace --allow 127.0.0.1:1433 --report t.txt -- python -m collector.snapshot once ...
    python -m collector.egress summarize --allow 127.0.0.1:1433 collector.strace
"""
import argparse
import ast
import os
import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKAGES = ("collector", "analyzer")
NETWORK_MODULES = {"socket", "ssl", "http", "urllib", "urllib3", "requests", "httpx", "aiohttp",
                   "smtplib", "ftplib", "telnetlib", "poplib", "imaplib", "nntplib", "xmlrpc",
                   "websocket", "websockets", "paramiko", "grpc", "boto3", "botocore", "pymssql",
                   "pyodbc", "asyncio", "socketserver", "webbrowser", "urllib2", "openai", "anthropic",
                   "huggingface_hub", "ollama"}
# file -> network modules it may import, and why
ALLOWED_IMPORTS = {
    "collector/snapshot.py": {"pymssql": "the SQL Server driver: the one permitted connection"},
    "collector/egress.py": {"socket": "this guard wraps socket.connect / getaddrinfo"},
}


# ------------------------------------------------------------------ static check
def static_check(root=ROOT):
    """[(file, module, verdict)] for every network-module import in the shipped code."""
    out = []
    for pkg in PACKAGES:
        for p in sorted((root / pkg).rglob("*.py")):
            rel = p.relative_to(root).as_posix()
            if "/tests/" in rel:
                continue
            for node in ast.walk(ast.parse(p.read_text(encoding="utf-8"), rel)):
                names = []
                if isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    names = [node.module]
                elif isinstance(node, ast.Call) and getattr(node.func, "id", "") == "__import__":
                    names = ["__import__ (dynamic)"]
                for n in names:
                    top = n.split(".")[0]
                    if top in NETWORK_MODULES or n.startswith("__import__"):
                        why = ALLOWED_IMPORTS.get(rel, {}).get(top)
                        out.append((rel, n, f"allowed: {why}" if why else "NOT ALLOWED"))
    return out


# ------------------------------------------------------------------ runtime guard
class EgressBlocked(PermissionError):
    pass


_state = {"installed": False, "allowed": set(), "attempts": []}


def _endpoint_ok(host, port):
    allowed = _state["allowed"]
    return (str(host), int(port) if port is not None else None) in allowed or \
        any(h == str(host) and p is None for h, p in allowed)


def install_guard(allowed):
    """allowed: iterable of (host, port). Python-level connects and lookups elsewhere raise."""
    _state["allowed"] = {(h, int(p)) for h, p in allowed}
    hosts = {h for h, _ in _state["allowed"]}
    if _state["installed"]:
        return
    _state["installed"] = True
    real_connect, real_connect_ex = socket.socket.connect, socket.socket.connect_ex
    real_getaddrinfo = socket.getaddrinfo

    def check(sock, address):
        if sock.family in (socket.AF_INET, socket.AF_INET6):
            host, port = address[0], address[1]
            ok = _endpoint_ok(host, port)
            _state["attempts"].append((f"{host}:{port}", "allowed" if ok else "blocked"))
            if not ok:
                raise EgressBlocked(f"egress guard: connection to {host}:{port} is not allowed")

    def connect(sock, address):
        check(sock, address)
        return real_connect(sock, address)

    def connect_ex(sock, address):
        check(sock, address)
        return real_connect_ex(sock, address)

    def getaddrinfo(host, port, *a, **k):
        if host not in hosts and host not in (None, "localhost", "127.0.0.1", "::1"):
            _state["attempts"].append((f"lookup {host}", "blocked"))
            raise EgressBlocked(f"egress guard: name lookup of {host} is not allowed")
        return real_getaddrinfo(host, port, *a, **k)

    socket.socket.connect, socket.socket.connect_ex = connect, connect_ex
    socket.getaddrinfo = getaddrinfo


def attempts():
    return list(_state["attempts"])


def guard_selftest():
    """Install the guard for the configured server only, then try to reach the outside."""
    server = os.environ.get("SHI_SERVER", "127.0.0.1")
    port = int(os.environ.get("SHI_PORT", "1433"))
    install_guard([(server, port)])
    results = []
    for target in [("1.1.1.1", 443), ("8.8.8.8", 53), ("2606:4700:4700::1111", 443)]:
        fam = socket.AF_INET6 if ":" in target[0] else socket.AF_INET
        s = socket.socket(fam, socket.SOCK_STREAM)
        try:
            s.connect(target)
            results.append((f"{target[0]}:{target[1]}", "CONNECTED (guard failed)"))
        except EgressBlocked:
            results.append((f"{target[0]}:{target[1]}", "blocked before any packet was sent"))
        except OSError as e:
            results.append((f"{target[0]}:{target[1]}", f"NOT BLOCKED by the guard ({e.__class__.__name__})"))
        finally:
            s.close()
    try:
        socket.getaddrinfo("example.com", 443)
        results.append(("lookup example.com", "RESOLVED (guard failed)"))
    except EgressBlocked:
        results.append(("lookup example.com", "blocked before any packet was sent"))
    return f"{server}:{port}", results


# ------------------------------------------------------------------ kernel-level trace
_INET = re.compile(r'sa_family=AF_INET6?, sin6?_port=htons\((\d+)\).*?(?:sin_addr=inet_addr\("([^"]+)"\)|'
                   r'inet_pton\(AF_INET6, "([^"]+)"[^)]*\))')
_UNIX = re.compile(r'sa_family=AF_UNIX, sun_path=(@?"[^"]*")')


def summarize_strace(text, allowed):
    """Destinations seen in an strace log: {dest: count} for internet and local sockets."""
    inet, local, other = {}, {}, {}
    for line in text.splitlines():
        if not re.search(r"\b(connect|sendto|sendmsg)\(", line):
            continue
        m = _INET.search(line)
        if m:
            dest = f"{m.group(2) or m.group(3)}:{m.group(1)}"
            inet[dest] = inet.get(dest, 0) + 1
            continue
        u = _UNIX.search(line)
        if u:
            local[u.group(1)] = local.get(u.group(1), 0) + 1
        else:
            fam = re.search(r"sa_family=(\w+)", line)
            if fam:
                other[fam.group(1)] = other.get(fam.group(1), 0) + 1
    allowed = {f"{h}:{p}" for h, p in allowed}
    outside = {d: n for d, n in inet.items() if d not in allowed}
    return dict(inet=inet, local=local, other=other, outside=outside)


def format_trace(title, s):
    lines = [f"  {title}"]
    for d, n in sorted(s["inet"].items()):
        lines.append(f"    internet  {d:<28} {n:>6} call(s)  {'OUTSIDE THE ALLOW LIST' if d in s['outside'] else 'allowed'}")
    for d, n in sorted(s["local"].items()):
        lines.append(f"    local     {d:<28} {n:>6} call(s)  (Unix socket on this machine, not network)")
    for fam, n in sorted(s["other"].items()):
        what = ("no address: resets a socket after an address lookup (glibc), nothing is sent"
                if fam == "AF_UNSPEC" else "not an internet address")
        lines.append(f"    {fam:<9} {'':<28} {n:>6} call(s)  ({what})")
    if not s["inet"] and not s["local"]:
        lines.append("    no network calls at all")
    lines.append(f"    result: {'PASS' if not s['outside'] else 'FAIL'}")
    return "\n".join(lines)


def parse_allow(values):
    out = []
    for v in values or []:
        host, _, port = v.rpartition(":")
        out.append((host, int(port)))
    return out


def cmd_trace(a):
    if not shutil.which("strace"):
        print("strace is not available on this machine: kernel-level trace skipped")
        return 0
    log = Path(a.log or "egress.strace")
    cmd = a.command[1:] if a.command and a.command[0] == "--" else a.command
    rc = subprocess.call(["strace", "-f", "-qq", "-s", "1", "-e", "trace=connect,sendto,sendmsg",
                          "-o", str(log), *cmd])
    s = summarize_strace(log.read_text(errors="replace"), parse_allow(a.allow))
    text = format_trace(f"kernel trace of: {' '.join(cmd)} (exit {rc})", s)
    print(text)
    if a.report:
        with open(a.report, "a", encoding="utf-8") as fh:
            fh.write(text + "\n")
    return 1 if s["outside"] else rc


def cmd_summarize(a):
    s = summarize_strace(Path(a.log).read_text(errors="replace"), parse_allow(a.allow))
    text = format_trace(f"kernel trace: {a.title or a.log}", s)
    print(text)
    if a.report:
        with open(a.report, "a", encoding="utf-8") as fh:
            fh.write(text + "\n")
    return 1 if s["outside"] else 0


def selftest_text():
    lines, ok = ["Egress self-test", "", "--- 1. Static check: network imports in the shipped code"], True
    found = static_check()
    for rel, mod, verdict in found:
        lines.append(f"  {rel:<28} import {mod:<12} {verdict}")
        ok &= verdict.startswith("allowed")
    lines.append(f"  {len(found)} network import(s) in {sum(1 for pkg in PACKAGES for p in (ROOT / pkg).rglob('*.py') if '/tests/' not in p.as_posix())} source files; "
                 f"{'all allowed' if ok else 'SOME NOT ALLOWED'}")
    req = (ROOT / "collector" / "requirements.txt")
    deps = [l.strip() for l in req.read_text(encoding="utf-8").splitlines() if l.strip() and not l.startswith("#")] if req.exists() else []
    lines.append(f"  runtime dependencies (collector/requirements.txt): {', '.join(deps) or 'none'}")
    lines += ["", "--- 2. Runtime guard: outside connections refused"]
    server, results = guard_selftest()
    lines.append(f"  allowed endpoint: {server}")
    for target, verdict in results:
        lines.append(f"  {target:<32} {verdict}")
        ok &= verdict.startswith("blocked")
    lines.append(f"  result: {'PASS' if ok else 'FAIL'}")
    return "\n".join(lines), ok


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m collector.egress")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("selftest"); s.add_argument("--report")
    s = sub.add_parser("trace"); s.add_argument("--allow", action="append"); s.add_argument("--report")
    s.add_argument("--log"); s.add_argument("command", nargs=argparse.REMAINDER)
    s = sub.add_parser("summarize"); s.add_argument("log"); s.add_argument("--allow", action="append")
    s.add_argument("--report"); s.add_argument("--title")
    a = ap.parse_args(argv)
    if a.cmd == "selftest":
        text, ok = selftest_text()
        print(text)
        if a.report:
            Path(a.report).write_text(text + "\n", encoding="utf-8")
        return 0 if ok else 1
    return {"trace": cmd_trace, "summarize": cmd_summarize}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
