"""
px_codec.py — codec PX SDK build của HAR PASS (appId PXbf8PROpW, tag MV0BEHc4GGI1XQ==).
Verify byte-exact 7/7 request HAR (payload woven + pc): python px_codec.py

payload = weave(z, base64(xor50(iN(events))))   z = iQ(btoa(nR), 10), vị trí chèn theo cu (= uuid session)
pc      = HMAC-MD5(key "uuid:tag:ft", iN) -> digits + (ord%10 of letters) -> ký tự chẵn
ob      = base64(xor11(cmds)), split "~~~~"      (11 = xZ(tag) % 128)
"""
import base64
import hashlib
import hmac
import math
import random
import re
import time

APPID, TAG, FT, EN = "PXbf8PROpW", "MV0BEHc4GGI1XQ==", "420", "NTA"
NR0 = "1604064986000"          # nR của seq0 (chưa có o11o1o1o từ server) — hằng trong SDK
_JSON_XOR, _WEAVE_XOR = 50, 10


def _xZ(t):
    n = 0
    for ch in t:
        n = (31 * n + ord(ch)) % 2147483647
    return n % 900 + 100


OB_KEY = _xZ(TAG) % 128        # = 11


# ── iN: serializer JSON của SDK (json2 escapable set, giữ thứ tự key) ──
_ESC = re.compile('[\\\\"\u0000-\u001f\u007f-\u009f­؀-؄܏឴឵'
                  '‌-‏ - ⁠-⁯﻿￰-￿]')
_META = {'\b': '\\b', '\t': '\\t', '\n': '\\n', '\f': '\\f', '\r': '\\r', '\x0b': '\\v', '"': '\\"', '\\': '\\\\'}


def _str(s):
    return '"' + _ESC.sub(lambda m: _META.get(m.group(0)) or '\\u%04x' % ord(m.group(0)), s) + '"'


def iN(t):
    if t is None:
        return 'null'
    if isinstance(t, bool):
        return 'true' if t else 'false'
    if isinstance(t, int):
        return str(t)
    if isinstance(t, float):
        if t != t or t in (float('inf'), float('-inf')):
            return 'null'
        return str(int(t)) if t.is_integer() else repr(t)
    if isinstance(t, str):
        return _str(t)
    if isinstance(t, list):
        return '[' + ','.join(iN(x) for x in t) + ']'
    if isinstance(t, dict):
        return '{' + ','.join(_str(k) + ':' + iN(v) for k, v in t.items()) + '}'
    return 'null'


# ── weave ──
def _iQ(s, key):
    return ''.join(chr(ord(c) ^ key) for c in s)


def _vL(z, n_b64_len, cu):
    """Vị trí chèn z (1-indexed, sorted) — port vL() của SDK (Math.floor)."""
    r = [ord(c) for c in _iQ(base64.b64encode(cu.encode()).decode(), _WEAVE_XOR)]
    lr = len(r)
    vals = []
    for l in range(len(z)):
        s, h = l // lr + 1, l % lr
        vals.append(r[h] * r[s] if s < lr else 0)
    mx = max([v for v in vals if v > 0] or [1])
    f, used = [], set()
    for v in vals:
        if v >= n_b64_len:
            v = math.floor(v * (n_b64_len - 1) / mx)
        while v in used:
            v += 1
        used.add(v)
        f.append(v)
    return sorted(f)


def encode_payload(ser, nR, cu):
    """ser = iN(events) -> giá trị payload= (raw, browser KHÔNG url-encode)."""
    b64 = base64.b64encode(''.join(chr(ord(c) ^ _JSON_XOR) for c in ser).encode('utf-8')).decode()
    z = _iQ(base64.b64encode(nR.encode()).decode(), _WEAVE_XOR)
    out, cur = '', 0
    for o, pos in enumerate(_vL(z, len(b64), cu)):
        out += b64[cur:pos - o - 1] + z[o]
        cur = pos - o - 1
    return out + b64[cur:]


def decode_payload(blob, cu):
    """payload= (woven) -> (nR, ser). nR 13 chữ số -> z dài 20."""
    blob = blob.replace(' ', '+')
    out = set(p - 1 for p in _vL('x' * 20, len(blob) - 20, cu))
    z = ''.join(blob[i] for i in sorted(out))
    pure = ''.join(c for i, c in enumerate(blob) if i not in out)
    ser = ''.join(chr(ord(c) ^ _JSON_XOR) for c in base64.b64decode(pure).decode('utf-8'))
    return base64.b64decode(_iQ(z, _WEAVE_XOR)).decode(), ser


def decode_ob(ob):
    return [] if not ob else bytes(b ^ OB_KEY for b in base64.b64decode(ob)).decode('utf-8').split('~~~~')


def pc(ser, cu):
    h = hmac.new(("%s:%s:%s" % (cu, TAG, FT)).encode(), ser.encode('utf-8'), hashlib.md5).hexdigest()
    r = ''.join(c for c in h if c.isdigit()) + ''.join(str(ord(c) % 10) for c in h if not c.isdigit())
    return r[::2]


def uuid_v1():
    t = int(time.time() * 1000) * 10000 + 0x01b21dd213814000 + random.randint(0, 9998)
    return "%08x-%04x-%04x-%04x-%012x" % (t & 0xffffffff, (t >> 32) & 0xffff, ((t >> 48) & 0x0fff) | 0x1000,
                                          0x8000 | random.randint(0, 0x3fff), random.getrandbits(48))


def sid_suffix(pi):
    """sid seq>=1 = sid + pi của session viết bằng Variation Selectors Supplement ('1' -> U+E0131)."""
    return ''.join(chr(0xE0100 + ord(ch)) for ch in str(pi))


def demo():
    import json
    import os
    T = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "har_tpl.json"), encoding="utf-8"))
    assert OB_KEY == 11
    for i, r in T["req"].items():
        f = r["form"]
        ser = iN(r["events"])
        assert encode_payload(ser, r["nR"], f["uuid"]) == f["payload"], "payload #%s" % i
        assert pc(ser, f["uuid"]) == f["pc"], "pc #%s" % i
        assert f["tag"] == TAG and f["en"] == EN and f["ft"] == FT
        assert r["nR"] == NR0 if r["seq"] == 0 else r["nR"] != NR0
        if "sid" in f and r["seq"] >= 1:
            pi = next(c.split("|")[1] for q in T["req"].values() if q["cu"] == f["uuid"] and q["seq"] == 0
                      for c in q["ob"] if c.startswith("o11o1o1o|"))
            assert f["sid"].endswith(sid_suffix(pi)) and r["nR"] == pi, "sid/nR #%s" % i
        print("[OK] #%s seq%d payload+pc byte-exact" % (i, r["seq"]))
    print("All assertions passed.")


if __name__ == "__main__":
    demo()
