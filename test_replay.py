"""Replay offline: chạy px_post/absorb/build của solver với 'server' trả đúng ob HAR, state khởi tạo = cookie HAR.
Body sinh ra phải TRÙNG BYTE body HAR (#15 #29 #32 #40 #57 #65) -> chứng minh chain state + form + codec đúng.
    python test_replay.py"""
import base64
import json
import os

os.environ["PXH_JITTER"] = "0"
import px_codec as C
import solver as S

T = S.T
HAR_VID = T["req"]["15"]["form"]["vid"]
HAR_URL = next(e["d"]["U0MjSRUgIH4="] for e in T["req"]["15"]["events"])
PX3_COOKIE0 = next(e["d"]["Dh4+VEt8OWU="] for e in T["req"]["15"]["events"])


class FakeHTTP:
    def __init__(self):
        self.sent = {}

    def post(self, url, data, headers, timeout):
        body = data.decode("utf-8")
        i = next(k for k, r in T["req"].items() if r["form"]["uuid"] in body and ("seq=%d&" % r["seq"]) in body)
        self.sent[i] = body
        ob = base64.b64encode(bytes(b ^ C.OB_KEY for b in "~~~~".join(T["req"][i]["ob"]).encode())).decode()
        return type("R", (), {"status_code": 200, "text": "", "json": lambda _s: {"ob": ob}})()


def main():
    s = FakeHTTP()
    g = {"url": HAR_URL, "delta": 0, "vid": HAR_VID, "px3": PX3_COOKIE0, "hid": T["req"]["15"]["form"]["hid"]}
    A = S.new_session(g); A.update(uuid=T["req"]["15"]["cu"], ns=T["ns"][T["req"]["15"]["cu"]])
    S.px_post(s, A, g, "15", S.COLLECTOR)
    S.px_post(s, A, g, "29", S.COLLECTOR)
    B = S.new_session(g); B.update(uuid=T["req"]["32"]["cu"], ns=T["ns"][T["req"]["32"]["cu"]])
    S.px_post(s, B, g, "32", S.BUNDLE)
    S.px_post(s, B, g, "40", S.BUNDLE)
    S.px_post(s, A, g, "57", S.BUNDLE)
    har561 = next(e["d"] for e in T["req"]["65"]["events"] if e["t"] == "PX561")
    px561 = {k: har561[k] for k in ("JDxVOmJWUQ==", "In5TeGcVVU8=", "KVkYX2w2HW0=", "YQFQByRtXzU=", "KVkYX2w2H20=")}
    assert har561["Yj4TOCRUEA0="] == B["hold"], "mốc giữ"
    px561["Yj4TOCRUEA0="] = B["hold"]
    assert px561["JDxVOmJWUQ=="] == S.solve_pow(*B["pow"]), "PoW"
    assert px561["In5TeGcVVU8="] == B["hash_D"] and px561["KVkYX2w2HW0="] == B["sha_A"], "echo challenge"
    S.px_post(s, B, g, "65", S.BUNDLE, px561)
    assert B["result"] == "0"
    bad = 0
    for i, body in s.sent.items():
        har = "&".join(k + "=" + v for k, v in T["req"][i]["form"].items())
        if body != har:
            bad += 1
            ours = dict(p.partition("=")[::2] for p in body.split("&"))
            print("[FAIL] #%s field khác:" % i, [k for k in T["req"][i]["form"] if ours.get(k) != T["req"][i]["form"][k]],
                  "| thừa:", [k for k in ours if k not in T["req"][i]["form"]])
            if ours.get("payload") != T["req"][i]["form"]["payload"]:
                a = json.loads(C.decode_payload(ours["payload"], ours["uuid"])[1])
                for ea, eh in zip(a, T["req"][i]["events"]):
                    print("     ", ea["t"], "key khác:", [k for k in eh["d"] if ea["d"].get(k) != eh["d"][k]])
        else:
            print("[OK] #%s body trùng byte HAR" % i)
    assert not bad
    print("All assertions passed.")


if __name__ == "__main__":
    main()
