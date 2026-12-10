from __future__ import annotations

import os
import sys

CAP = 2048
HELP = (
    "Check one saved LDAP URL (fields, defaults, percent-decoding).\n"
    "usage: python3 -B -m ldap_url_check FILE\n"
)
USAGE = "usage: python3 -B -m ldap_url_check FILE\n"
DEFAULT_FILTER = b"(objectClass=*)"
ALLOWED = set(b"!%()*+,-./:=?_~")
ALLOWED.update(range(0x30, 0x3A))
ALLOWED.update(range(0x41, 0x5B))
ALLOWED.update(range(0x61, 0x7B))
HEX = set(b"0123456789abcdefABCDEF")


class Unreadable(Exception):
    pass


def read_file(path: str) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        raise Unreadable()
    try:
        try:
            return os.read(fd, CAP + 1)
        except OSError:
            raise Unreadable()
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def quote(data: bytes) -> str:
    parts = ['"']
    for b in data:
        if b in (0x22, 0x5C):
            parts.append("\\" + chr(b))
        elif 0x20 <= b <= 0x7E:
            parts.append(chr(b))
        else:
            parts.append("\\x%02x" % b)
    parts.append('"')
    return "".join(parts)


def pct(data: bytes):
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        b = data[i]
        if b == 0x25:
            if i + 2 >= n:
                return None
            hexpair = data[i + 1:i + 3]
            if hexpair[0] not in HEX or hexpair[1] not in HEX:
                return None
            try:
                out.append(int(hexpair, 16))
            except ValueError:
                return None
            i += 3
        else:
            out.append(b)
            i += 1
    return bytes(out)


def printable(data: bytes) -> bool:
    return all(0x20 <= b <= 0x7E for b in data)


def printable_or_nul(data: bytes) -> bool:
    return all(b == 0x00 or 0x20 <= b <= 0x7E for b in data)


def is_descr(data: bytes) -> bool:
    if not data:
        return False
    first = data[0]
    if not (65 <= first <= 90 or 97 <= first <= 122):
        return False
    prev_hyphen = False
    for ch in data:
        if 65 <= ch <= 90 or 97 <= ch <= 122 or 48 <= ch <= 57:
            prev_hyphen = False
            continue
        if ch == 45 and not prev_hyphen:
            prev_hyphen = True
            continue
        return False
    return not prev_hyphen


def is_numericoid(data: bytes) -> bool:
    parts = data.split(b".")
    if len(parts) < 2:
        return False
    for part in parts:
        if not part or not part.isdigit():
            return False
        if len(part) > 1 and part[0:1] == b"0":
            return False
    return True


def check_host(host: bytes):
    if not host or len(host) > 253:
        return "bad-host"
    if host.startswith(b".") or host.endswith(b".") or b".." in host:
        return "bad-host"
    for lab in host.split(b"."):
        if not lab or len(lab) > 63:
            return "bad-host"
        if lab[0:1] == b"-" or lab[-1:] == b"-":
            return "bad-host"
        for b in lab:
            if not (48 <= b <= 57 or 65 <= b <= 90 or 97 <= b <= 122 or b == 45):
                return "bad-host"
    return None


def check_port(port: bytes):
    if not port or len(port) > 5:
        return "bad-port"
    if any(b < 48 or b > 57 for b in port):
        return "bad-port"
    if len(port) > 1 and port[0:1] == b"0":
        return "bad-port"
    number = int(port)
    if number < 1 or number > 65535:
        return "bad-port"
    return None


def parse_authority(auth: bytes):
    if auth.count(b":") > 1:
        return "bad-host"
    if b":" in auth:
        host, port = auth.split(b":", 1)
        if host == b"":
            return "bad-host"
        err = check_host(host)
        if err:
            return err
        err = check_port(port)
        if err:
            return err
        return host, int(port)
    if auth == b"":
        return b"", 389
    err = check_host(auth)
    if err:
        return err
    return auth, 389


def parse_attrs(raw: bytes):
    if raw == b"":
        return b"*"
    decoded = []
    escape = False
    shape = False
    for part in raw.split(b","):
        if part == b"":
            shape = True
            continue
        got = pct(part)
        if got is None or not printable(got):
            escape = True
            continue
        decoded.append(got)
    if escape:
        return "bad-escape"
    if shape:
        return "bad-attribute"
    if any(item == b"*" for item in decoded):
        if decoded != [b"*"]:
            return "bad-attribute"
        return b"*"
    for item in decoded:
        if not is_descr(item):
            return "bad-attribute"
    return b",".join(decoded)


def parse_scope(raw: bytes):
    if raw == b"":
        return "base"
    got = pct(raw)
    if got is None:
        return "bad-escape"
    if not printable(got):
        return "bad-escape"
    if not got or any(not (65 <= b <= 90 or 97 <= b <= 122) for b in got):
        return "bad-scope"
    word = got.decode("ascii").lower()
    if word not in ("base", "one", "sub"):
        return "bad-scope"
    return word


def parse_text(raw: bytes, empty):
    if raw == b"":
        return empty
    got = pct(raw)
    if got is None or not printable(got):
        return "bad-escape"
    return got


def parse_ext(raw: bytes):
    if raw == b"":
        return "bad-extension"
    crit = False
    body = raw
    if body.startswith(b"!"):
        crit = True
        body = body[1:]
        if body == b"":
            return "bad-extension"
    if b"=" in body:
        typ, val = body.split(b"=", 1)
        has_val = True
    else:
        typ, val, has_val = body, b"", False
    if typ == b"":
        typ_d = b""
    else:
        typ_d = pct(typ)
        if typ_d is None or not printable(typ_d):
            return "bad-escape"
    if has_val and val != b"":
        val_d = pct(val)
        if val_d is None or not printable_or_nul(val_d):
            return "bad-escape"
    else:
        val_d = b""
    if has_val and val == b"":
        return "bad-extension"
    if typ_d == b"" or (not is_descr(typ_d) and not is_numericoid(typ_d)):
        return "bad-extension"
    rendered = (b"!" if crit else b"") + typ_d
    if has_val:
        rendered += b"=" + val_d
    return rendered


def parse_extensions(raw: bytes):
    if raw == b"":
        return b""
    pieces = []
    escape = False
    shape = False
    for part in raw.split(b","):
        got = parse_ext(part)
        if got == "bad-escape":
            escape = True
            continue
        if isinstance(got, str):
            shape = True
            continue
        pieces.append(got)
    if escape:
        return "bad-escape"
    if shape:
        return "bad-extension"
    return b",".join(pieces)


def success(host, port, dn, attrs, scope, filt, exts) -> str:
    return (
        "ldap-url-check scheme=ldap"
        " host=" + quote(host) +
        " port=" + str(port) +
        " dn=" + quote(dn) +
        " attributes=" + quote(attrs) +
        " scope=" + scope +
        " filter=" + quote(filt) +
        " extensions=" + quote(exts) +
        "\n"
    )


def classify(raw: bytes):
    if len(raw) > CAP:
        return "too-large"
    body = raw[:-1] if raw.endswith(b"\n") else raw
    if any(b not in ALLOWED for b in body):
        return "bad-char"
    if body[:7].lower() != b"ldap://":
        return "bad-scheme"
    rest = body[7:]
    slash = rest.find(b"/")
    quest = rest.find(b"?")
    if quest != -1 and (slash == -1 or quest < slash):
        return "bad-structure"
    if slash == -1:
        auth = rest
        parts = [b""]
    else:
        auth = rest[:slash]
        path = rest[slash + 1:]
        if path.count(b"?") > 4:
            return "bad-structure"
        parts = path.split(b"?")
    while len(parts) < 5:
        parts.append(b"")
    parsed = parse_authority(auth)
    if isinstance(parsed, str):
        return parsed
    host, port = parsed
    dn = parse_text(parts[0], b"")
    attrs = parse_attrs(parts[1])
    scope = parse_scope(parts[2])
    filt = parse_text(parts[3], DEFAULT_FILTER)
    exts = parse_extensions(parts[4])
    for got in (dn, attrs, scope, filt, exts):
        if got == "bad-escape":
            return "bad-escape"
    if isinstance(dn, str) or isinstance(filt, str):
        return "bad-escape"
    if isinstance(attrs, str):
        return attrs
    if scope == "bad-scope":
        return scope
    if isinstance(exts, str):
        return exts
    return success(host, port, dn, attrs, scope, filt, exts)


def parse_args(argv):
    if argv == ["-h"] or argv == ["--help"]:
        return ("help", None)
    positionals = []
    for arg in argv:
        if arg.startswith("-") and arg != "-":
            return ("usage", None)
        positionals.append(arg)
    if len(positionals) != 1:
        return ("usage", None)
    return ("file", positionals[0])


def main(argv=None, stdout=None, stderr=None, reader=read_file) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if stdout is None:
        stdout = sys.stdout
    if stderr is None:
        stderr = sys.stderr
    kind, path = parse_args(list(argv))
    if kind == "help":
        stdout.write(HELP)
        return 0
    if kind == "usage":
        stderr.write(USAGE)
        return 2
    try:
        raw = reader(path)
    except Unreadable:
        stderr.write("error unreadable\n")
        return 1
    got = classify(raw)
    if got.startswith("ldap-url-check "):
        stdout.write(got)
        return 0
    stderr.write("error " + got + "\n")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
