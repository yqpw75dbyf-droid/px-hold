"""PX captchav2 "Press & Hold" solver browserless (Roblox join-game, appId PXbf8PROpW) — dự án px_hold_rev.
Dựng lại đúng HAR PASS www.roblox.com_2026_09_29_00_37_40.har (app Roblox macOS) -> har_tpl.json (har_extract.py).

Luồng + mốc ms (so với A seq0) y HAR:
  join-game 403 captchav2 -> GET trang challenge -> A: ns + seq0 collector (0) -> /v2/captcha 403 block (+296)
  -> A seq1 collector (+2812) -> B: ns + seq0 bundle (+3687, nhận PoW + press challenge) -> B seq1 (+4736)
  -> A seq2 bundle (+11782) -> B seq2 PX561 (+19431) -> _px3 -> /v2/captcha 200 redemption_token
  -> /challenge/v1/continue -> join-game gọi lại kèm rblx-challenge-* . QUA = join-game hết captchav2.
Trạng thái như browser: sid/cts/vid/_px3/pxcts là của TRANG (chung A+B; B seq0 gửi sid+hid của A);
hid/pi(nR, đuôi sid)/cs/pg/pf/drc/ns là của TỪNG session. Field Dh4+VEt8OWU= = _px3 cookie mới nhất (bất kỳ session).
Giá trị sinh lại (replay nguyên = -1): new Date() string, cặp iQ(pg,pi%10+2)=iQ(pg,pi%10+1), PX561 Yj4TOCRUEA0= =
mốc giữ = xor10(đuôi hash_D của press challenge). Self-check: python px_codec.py ; python test_replay.py

    python solver.py                  # acc dòng PXH_ACC (0) của ../acc_gamecap_px.txt, proxy ngẫu nhiên ../proxies.txt (ép country-VN)
    python solver.py "<cookie>" <proxy>
Env: PXH_COUNTRY (VN), PXH_TLS (safari260), PXH_JITTER (1)
"""
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
_argv = list(sys.argv); sys.argv = ["x"]
import px_codec as C
from curl_cffi import requests as cf

for _s in (sys.stdout, sys.stderr):
    _s.reconfigure(encoding="utf-8", errors="replace")

T = json.load(open(os.path.join(HERE, "har_tpl.json"), encoding="utf-8"))
BI = T["req"]["15"]["form"]["bi"]
T0 = T["req"]["15"]["t"]                       # HAR: A seq0


def off(i):
    return T["req"][i]["t"] - T0


COLLECTOR = "https://collector-pxbf8propw.px-cloud.net/api/v2/collector"
BUNDLE = "https://collector-pxbf8propw.px-cloud.net/assets/js/bundle"
NS_URL = "https://ift.px-cloud.net/ns?c="
V2 = "https://apis.roblox.com/v2/captcha"
PLACE_ID = 2753915549
JOIN_URL = "https://gamejoin.roblox.com/v1/join-game"


def norm_cookie(raw):
    """'.ROBLOSECURITY=xxx; ...' hoặc 'xxx' -> xxx"""
    for part in str(raw or "").split(";"):
        if part.strip().startswith(".ROBLOSECURITY="):
            return part.strip().split("=", 1)[1]
    return str(raw or "").strip()


def norm_proxy(p):
    """http(s)/socks5://user:pass@host:port | user:pass@host:port | host:port:user:pass -> URL"""
    p = str(p or "").strip()
    if not p or p.startswith("#"):
        return ""
    if "://" in p:
        return p
    if "@" in p:
        return "http://" + p
    a = p.split(":")
    return "http://%s:%s@%s:%s" % (a[2], a[3], a[0], a[1]) if len(a) == 4 else "http://" + p


def acc_cookie(line):
    """user:pass:cookie | user:cookie | cookie"""
    return line.strip().split(":", 2)[-1].strip()

# ---- danh tính = app Roblox macOS (WKWebView), khớp fingerprint template ----
IMPERSONATE = os.environ.get("PXH_TLS", "safari260")
UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
      "Roblox/DarwinRobloxApp/0.740.0.7400927 (GlobalDist; RobloxDirectDownload)")
_BASE_H = {"origin": "https://www.roblox.com", "referer": "https://www.roblox.com/", "user-agent": UA,
           "accept-language": "en-GB,en;q=0.9", "sec-fetch-mode": "cors", "sec-fetch-dest": "empty",
           "priority": "u=3, i", "accept-encoding": "gzip, deflate, br, zstd"}
API_H = dict(_BASE_H, **{"accept": "application/json", "content-type": "application/json;charset=utf-8",
                         "sec-fetch-site": "same-site"})
PX_H = dict(_BASE_H, **{"accept": "*/*", "sec-fetch-site": "cross-site"})
FORM_H = dict(PX_H, **{"content-type": "application/x-www-form-urlencoded"})
NAV_H = {"user-agent": UA, "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
         "accept-language": "en-GB,en;q=0.9", "sec-fetch-site": "none", "sec-fetch-mode": "navigate",
         "sec-fetch-dest": "document", "priority": "u=0, i", "accept-encoding": "gzip, deflate, br, zstd"}


# ---------- PoW + proof WASM ----------
def solve_pow(prefix_hex, target_hex, c=16):
    """vi()/poi() captcha.js: w = prefix[:-1] + hex(e + (N >> 4i)) + zeropad(N & mask, i), sha256(w)==target."""
    c = int(c)
    i = c // 4
    mask = (1 << (4 * i)) - 1
    B, e = prefix_hex[:-1], int(prefix_hex[-1], 16)
    for N in range(1 << c):
        w = B + format(e + (N >> (4 * i)), "x") + ("%0*x" % (i, N & mask))
        if hashlib.sha256(w.encode()).hexdigest() == target_hex:
            return w
    return None


def gen_wasm_proofs(px_uuid, pow_sol):
    """WASM captcha.js qua node: a() -> YQFQByRtXzU= (đọc _pxUuid), b(pow) -> KVkYX2w2H20=."""
    cli = os.path.join(HERE, "ri_runner", "px_proof_cli.js")
    try:
        return json.loads(subprocess.check_output(["node", cli, px_uuid, pow_sol], timeout=60,
                                                  stderr=subprocess.STDOUT).decode())
    except Exception as e:
        print("[!] wasm proof err:", getattr(e, "output", b"") or e)
        return None


# ---------- template event (HAR) -> event live ----------
def _is_ts(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and 1.6e12 < v < 2.0e12


def _shift_ts(o, delta):
    """Dời MỌI timestamp bằng 1 delta chung (giữ nhịp tương đối A/B như HAR)."""
    items = o.items() if isinstance(o, dict) else enumerate(o) if isinstance(o, list) else ()
    for k, v in list(items):
        if k == "OSgJb39EDVw=":
            continue
        if _is_ts(v):
            o[k] = int(v + delta)
        else:
            _shift_ts(v, delta)


DATE_KEY = "TTk9cwtUPkE="   # new Date().toString(): "Tue Sep 29 2026 00:37:11 GMT+0700 (Indochina Time)"


def _shift_date(s, delta):
    from datetime import datetime, timedelta
    t = datetime.strptime(s[:24], "%a %b %d %Y %H:%M:%S") + timedelta(milliseconds=delta)
    return t.strftime("%a %b %d %Y %H:%M:%S") + s[24:]


def _sub(o, old, new):
    """Thay chuỗi == old (exact) ở mọi độ sâu."""
    items = o.items() if isinstance(o, dict) else enumerate(o) if isinstance(o, list) else ()
    for k, v in list(items):
        if v == old:
            o[k] = new
        else:
            _sub(v, old, new)


PATH_KEYS = ("Ah4zWERxPGI=", "cg4DSDdgBXM=")   # quỹ đạo chuột "x,y,t" (mảng 17 điểm ⊂ mảng 34 điểm)


def jitter_path(d):
    """Lệch ±3px các điểm trước khi tới nút (cùng điểm -> cùng giá trị ở 2 mảng); giữ t và điểm dừng."""
    if not all(k in d for k in PATH_KEYS):
        return
    stop = d[PATH_KEYS[1]][-1].split(",")[:2]
    moved = {}
    for k in PATH_KEYS:
        out = []
        for p in d[k]:
            x, y, t = p.split(",")
            if [x, y] != stop:
                p = moved.setdefault(p, "%d,%d,%s" % (int(x) + random.randint(-3, 3), int(y) + random.randint(-3, 3), t))
            out.append(p)
        d[k] = out


def build(i, st, g, px561=None):
    """Event template HAR #i -> live. Mọi giá trị session HAR (uuid, ns, ci, url, echo) thay bằng live."""
    r = T["req"][i]
    ev = json.loads(json.dumps(r["events"]))
    _sub(ev, r["cu"], st["uuid"])
    _sub(ev, T["ns"][r["cu"]], st["ns"])
    if st.get("ci"):
        _sub(ev, T["ci"], st["ci"])
    echo = {"Dh4+VEt8OWU=": g.get("px3"),                      # _px3 cookie hiện tại
            "ICxQJmZNVBU=": st.get("pi"), "Ln5edGgSUEU=": st.get("pi"),
            "HUltQ1sranA=": st.get("pg"), "UT0hdxRcI0E=": st.get("drc"), "BhY2XENyMGY=": st.get("pf"),
            "QlJyGAcydSs=": hashlib.md5(g["vid"].encode()).hexdigest() if g.get("vid") else None,
            "U0MjSRUgIH4=": g["url"]}
    for e in ev:
        d = e["d"]
        _shift_ts(d, g["delta"])
        if DATE_KEY in d:
            d[DATE_KEY] = _shift_date(d[DATE_KEY], g["delta"])
        old_pg, old_pi = d.get("HUltQ1sranA="), d.get("ICxQJmZNVBU=")
        for k, v in echo.items():
            if k not in d:
                continue
            if v is None:
                if k == "Dh4+VEt8OWU=":
                    d.pop(k)                                    # chưa có cookie _px3 -> SDK không có giá trị
                else:
                    print("[!] #%s thiếu echo %s -> giữ giá trị HAR" % (i, k))
                continue
            d[k] = int(v) if isinstance(d[k], int) else str(v)
        if old_pg and old_pi is not None:
            # SDK AO(): t[iQ(pg, pi%10+2)] = iQ(pg, pi%10+1) — challenge-response theo pg/pi session, giữ vị trí key
            ok = C._iQ(old_pg, int(old_pi) % 10 + 2)
            pg, pi = d["HUltQ1sranA="], int(d["ICxQJmZNVBU="])
            pair = (C._iQ(pg, pi % 10 + 2), C._iQ(pg, pi % 10 + 1))
            items = [pair if k == ok else (k, v) for k, v in d.items()]
            d.clear(); d.update(items)
        if os.environ.get("PXH_JITTER", "1") != "0":
            jitter_path(d)
        if e["t"] == "PX561" and px561:
            d.update(px561)
            d.pop("GCosLl1GKR0=", None)
    return ev


# ---------- giao thức collector/bundle ----------
def new_session(g):
    return {"uuid": C.uuid_v1(), "seq": 0, "pi": None, "hid": g.get("hid")}   # hid khởi tạo từ pxcts của trang


def absorb(cmds, st, g):
    """ob (nhãn của tag MV0BEHc4GGI1XQ==, lấy từ HAR) -> state."""
    lab = {"1o11o1": ("g", "sid"), "o11o1o1o": ("s", "pi"), "oo11oo": ("s", "pg"), "o1o111": ("s", "pf"),
           "o11o1oo1": ("s", "drc"), "ooooo1": ("s", "cs"), "o11oo111": ("s", "result")}
    for c in cmds:
        p = c.split("|")
        if p[0] in lab:
            where, k = lab[p[0]]
            (g if where == "g" else st)[k] = p[1]
        elif p[0] == "ooo111" and p[1] == "_px3":
            g["px3"] = p[3]
        elif p[0] == "o11oo1o1":
            g["cts"] = p[1]
        elif p[0] == "o11oooo1":
            st["hid"] = g["hid"] = p[1]
        elif len(p) >= 3 and p[2] == "31536000" and len(p[1]) == 36:     # set _pxvid (visitor mới)
            g["vid"] = p[1]
        elif p[0] == "1oo1o1":                                          # PoW |1|prefix|target|diff|false
            st["pow"] = (p[2], p[3], int(p[4]))
        elif p[0] == "o11ooo11":                                        # |27|57|1|4|sha_A
            st["sha_A"] = p[5]
        elif p[0] == "ooo1oo":                   # press |1|ci|size|<hash_D>_<xor10(mốc giữ ms)>|0|NA
            st["ci"], st["hash_D"] = p[2], p[4].split("_")[0]
            st["hold"] = int(C._iQ(p[4].split("_")[1], 10))              # HAR: '<><8' -> 6462 = PX561 Yj4TOCRUEA0=
        elif p[0] not in ("1oooo1", "oo1111", "o11111"):
            print("    [?] ob lạ:", c[:100])


def px_post(s, st, g, i, url, px561=None):
    """Gửi event template #i cho session st. Form đúng thứ tự + điều kiện field của HAR, body raw (không url-encode)."""
    ser = C.iN(build(i, st, g, px561))
    seq = st["seq"]
    f = [("payload", C.encode_payload(ser, st["pi"] or C.NR0, st["uuid"])), ("appId", C.APPID), ("tag", C.TAG),
         ("uuid", st["uuid"]), ("ft", C.FT), ("seq", str(seq)), ("en", C.EN), ("bi", BI)]
    if seq >= 1:
        f.append(("cs", st.get("cs") or ""))
    f.append(("pc", C.pc(ser, st["uuid"])))
    if g.get("sid"):
        f.append(("sid", g["sid"] + (C.sid_suffix(st["pi"]) if st["pi"] else "")))
    f.append(("vid", g.get("vid") or ""))
    if seq >= 1 and st.get("ci"):
        f.append(("ci", st["ci"]))
    if seq >= 1 and g.get("cts"):
        f.append(("cts", g["cts"]))
    if st.get("hid"):
        f.append(("hid", st["hid"]))
    f.append(("rsc", str(seq + 1)))
    r = s.post(url, data="&".join(k + "=" + v for k, v in f).encode("utf-8"), headers=FORM_H, timeout=30)
    try:
        cmds = C.decode_ob(r.json().get("ob"))
    except Exception:
        print("[!] #%s http %s: %s" % (i, r.status_code, r.text[:160]))
        cmds = []
    absorb(cmds, st, g)
    st["seq"] += 1
    return cmds


def set_page_cookies(s, g):
    """SDK ghi document.cookie của roblox.com sau mỗi response."""
    for name, v in (("_pxvid", g.get("vid")), ("_px3", g.get("px3")), ("pxcts", g.get("hid"))):
        if v:
            s.cookies.set(name, v, domain=".roblox.com")


def challenge_url(cid):
    import base64
    from urllib.parse import quote
    meta = {"challengeId": cid, "redemptionToken": "", "sharedParameters": {
        "shouldAnalyze": False, "genericChallengeId": cid, "useContinueMode": False,
        "renderNativeChallenge": False, "delayParameters": None, "eligibleMethods": []},
        "mode": "CAPTCHA_MODE_INVALID"}
    mb = base64.b64encode(json.dumps(meta, separators=(",", ":")).encode()).decode()
    return ("https://www.roblox.com/challenge/cdn/hybrid?generic-challenge-type=captchav2"
            "&app-type=osx&generic-challenge-id=%s&challenge-metadata-json=%s"
            "&challenge-type=generic&dark-mode=false" % (cid, quote(mb, safe="")))


# ---------- roblox ----------
def make_session(cookie, proxy):
    s = cf.Session(impersonate=IMPERSONATE)
    if proxy:
        s.proxies = {"http": proxy, "https": proxy}
    s.cookies.set(".ROBLOSECURITY", norm_cookie(cookie), domain=".roblox.com")
    return s


def csrf(s):
    for url in ("https://auth.roblox.com/v2/logout", "https://auth.roblox.com/v2/login"):
        try:
            r = s.post(url, headers=API_H, timeout=20)
        except Exception:
            continue
        if r.headers.get("x-csrf-token"):
            return r.headers["x-csrf-token"]
    return ""


def v2_captcha(s, tok, cid):
    h = dict(API_H, **{"x-csrf-token": tok})
    return s.post(V2, headers=h, json={"challenge_id": cid}, timeout=30)


def pick_session(cookie, proxy, prox):
    cc = os.environ.get("PXH_COUNTRY", "VN")    # geo IP khớp timezone template (Asia/Saigon)
    for _ in range(6):                           # residential hay chết lẻ tẻ -> thử con khác (trừ khi argv)
        if cc:
            proxy = re.sub(r"country-[A-Za-z]+", "country-" + cc, proxy)
        s = make_session(cookie, proxy)
        tok = csrf(s)
        if tok or not prox:
            return s, tok, proxy
        proxy = random.choice(prox)
    return s, tok, proxy


def main():
    prox = []
    if len(_argv) > 1:
        cookie, proxy = _argv[1], (norm_proxy(_argv[2]) if len(_argv) > 2 else "")
    else:
        line = [l.strip() for l in open(os.path.join(HERE, "..", "acc_gamecap_px.txt"), encoding="utf-8")
                if l.strip()][int(os.environ.get("PXH_ACC", "0"))]
        cookie = acc_cookie(line)
        prox = [p for p in (norm_proxy(x) for x in open(os.path.join(HERE, "..", "proxies.txt"), encoding="utf-8") if x.strip()) if p]
        proxy = random.choice(prox)
    s, tok, proxy = pick_session(cookie, proxy, prox)
    print("[i] proxy", proxy.split("@")[-1])
    if not tok:
        print("không lấy được csrf (cookie/proxy chết)"); return

    # 1. join-game -> captchav2 (app native)
    r = s.post(JOIN_URL, headers=dict(API_H, **{"x-csrf-token": tok}),
               json={"placeId": PLACE_ID, "isTeleport": False}, timeout=30)
    if r.headers.get("rblx-challenge-type") != "captchav2":
        print("join-game không ra captchav2: http %s type %s" % (r.status_code, r.headers.get("rblx-challenge-type"))); return
    cid = r.headers["rblx-challenge-id"]
    g = {"cid": cid, "url": challenge_url(cid)}

    # 2. mở trang challenge (HAR #0) -> SDK trang = session A
    s.get(g["url"], headers=NAV_H, timeout=30)
    A = new_session(g)
    A["ns"] = s.get(NS_URL + A["uuid"], headers=PX_H, timeout=20).text.strip()
    t0 = int(time.time() * 1000)
    g["delta"] = t0 - T0
    at = lambda ms: time.sleep(max(0.0, (t0 + ms) / 1000.0 - time.time()))
    px_post(s, A, g, "15", COLLECTOR)
    set_page_cookies(s, g)
    print("[i] A seq0: sid %s vid %s cts %s hid %s _px3 %s" % (g.get("sid"), g.get("vid"), g.get("cts"),
          bool(A.get("hid")), (g.get("px3") or "-")[:12]))

    # 3. /v2/captcha -> block (uuid B)
    at(T["t_block"] - T0)
    rb = v2_captcha(s, tok, cid)
    try:
        blk = rb.json()
    except Exception:
        blk = {}
    if "redemption_token" in blk:
        print("[RESULT] /v2/captcha %s -> QUA ✅ (chưa cần giải)" % rb.status_code); return
    if blk.get("appId") != C.APPID:
        print("block lạ: %s %s" % (rb.status_code, rb.text[:200])); return
    if blk.get("vid"):
        g["vid"] = blk["vid"]
    print("[i] block uuid %s vid %s | cookie roblox: %s" % (blk["uuid"], blk.get("vid"),
          sorted(c.name for c in s.cookies.jar if c.name.startswith(("_px", "px")))))

    # 4. A seq1
    at(off("29"))
    px_post(s, A, g, "29", COLLECTOR)
    set_page_cookies(s, g)

    # 5. B (captcha.js): ns + seq0 -> challenge
    B = new_session(g)
    B["uuid"] = blk["uuid"]
    at(off("32") - 7)
    B["ns"] = s.get(NS_URL + B["uuid"], headers=PX_H, timeout=20).text.strip()
    px_post(s, B, g, "32", BUNDLE)
    set_page_cookies(s, g)
    if not B.get("pow") or not B.get("ci"):
        print("[!] B seq0 không có PoW/press challenge"); return
    print("[i] B seq0: PoW diff %s | ci %s | mốc giữ %s ms (HAR 6462, template giữ 7887)" % (B["pow"][2], B["ci"], B["hold"]))
    if B["hold"] > 7887:
        # ponytail: template giữ cố định 7887ms; mốc > 7887 cần kéo dài quỹ đạo/thời điểm pointerup + seq2 (chưa làm)
        print("[!] mốc giữ %d > 7887ms của template -> có thể -1, chạy lại lấy challenge khác" % B["hold"])

    # 6. B seq1
    at(off("40"))
    px_post(s, B, g, "40", BUNDLE)
    set_page_cookies(s, g)

    # 7. PoW + proof WASM (còn ~7s tới A seq2)
    pow_sol = solve_pow(*B["pow"])
    if not pow_sol:
        print("[!] PoW không giải được"); return
    wasm = gen_wasm_proofs(B["uuid"], pow_sol)
    if not wasm:
        return
    px561 = {"JDxVOmJWUQ==": pow_sol, "In5TeGcVVU8=": B["hash_D"], "KVkYX2w2HW0=": B["sha_A"],
             "YQFQByRtXzU=": wasm["a"], "KVkYX2w2H20=": wasm["b"], "Yj4TOCRUEA0=": B["hold"]}

    # 8. A seq2 (bundle) — set _px3 mà PX561 của B echo
    at(off("57"))
    px_post(s, A, g, "57", BUNDLE)
    set_page_cookies(s, g)

    # 9. B seq2 PX561
    at(off("65"))
    cmds = px_post(s, B, g, "65", BUNDLE, px561)
    set_page_cookies(s, g)
    print("[=] B seq2: solve_result %s | _px3 %s" % (B.get("result"), (g.get("px3") or "-")[:20]))
    for c in cmds:
        print("    ", c[:110])

    # 10. /v2/captcha — QUA = KHÔNG 403
    at(T["t_redeem"] - T0)
    rc = v2_captcha(s, tok, cid)
    print("\n[i] /v2/captcha:", rc.status_code, rc.text[:120])
    if rc.status_code != 200 or "redemption_token" not in rc.text:
        print("[RESULT] 403 BLOCK ❌"); return

    # 11. continue (HAR #75): challengeType "" = challenge xong; "captcha" = bị nâng lên FunCaptcha
    meta = json.dumps({"redemptionToken": rc.json()["redemption_token"]}, separators=(",", ":"))
    h = dict(API_H, **{"x-csrf-token": tok, "accept": "application/json, text/plain, */*"})
    rn = s.post("https://apis.roblox.com/challenge/v1/continue", headers=h, timeout=30,
                json={"challengeId": cid, "challengeType": "captchav2", "challengeMetadata": meta})
    print("[i] continue:", rn.status_code, rn.text[:160])

    # 12. app native gọi lại join-game kèm rblx-challenge-* (HAR không bắt được)
    import base64
    hj = dict(API_H, **{"x-csrf-token": tok, "rblx-challenge-id": cid, "rblx-challenge-type": "captchav2",
                        "rblx-challenge-metadata": base64.b64encode(meta.encode()).decode()})
    rj = s.post(JOIN_URL, headers=hj, json={"placeId": PLACE_ID, "isTeleport": False}, timeout=30)
    left = rj.headers.get("rblx-challenge-type")
    ok = rj.status_code == 200 and not left
    print("[RESULT] join-game:", rj.status_code, "challenge=%s" % (left or "-"), "->", "QUA ✅" if ok else "CÒN CAPTCHA ❌")
    print("   ", rj.text[:220])


if __name__ == "__main__":
    main()
