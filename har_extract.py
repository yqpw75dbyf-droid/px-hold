"""HAR PASS (app Roblox macOS) -> har_tpl.json: event/nR/form raw/thời điểm của 7 request PX + ns + mốc block/redeem.
    python har_extract.py [path.har]
Session A = SDK trang (#15 seq0 collector, #29 seq1 collector, #57 seq2 bundle); B = captcha (#32/#40/#65/#67 bundle)."""
import base64
import json
import sys
from datetime import datetime

import px_codec as C

HAR = sys.argv[1] if len(sys.argv) > 1 else r"C:\Users\ADMIN\Downloads\www.roblox.com_2026_09_29_00_37_40.har"
PX = (15, 29, 32, 40, 57, 65, 67)


def ms(e):
    return int(datetime.fromisoformat(e["startedDateTime"].replace("Z", "+00:00")).timestamp() * 1000)


def main():
    E = json.load(open(HAR, encoding="utf-8"))["log"]["entries"]
    out = {"req": {}, "ns": {}}
    for i in PX:
        e = E[i]
        form = dict(p.partition("=")[::2] for p in e["request"]["postData"]["text"].split("&"))
        nR, ser = C.decode_payload(form["payload"], form["uuid"])
        ob = json.loads(e["response"]["content"]["text"]).get("ob", "")
        out["req"][str(i)] = {"t": ms(e), "url": e["request"]["url"], "cu": form["uuid"], "seq": int(form["seq"]),
                              "nR": nR, "form": form, "events": json.loads(ser), "ob": C.decode_ob(ob)}
    for i in (14, 31):  # ns?c=<uuid> -> blob echo ở Y1NTWSYzUm8=
        out["ns"][E[i]["request"]["url"].split("c=")[1]] = E[i]["response"]["content"]["text"].strip()
    out["t_block"] = ms(E[22])    # /v2/captcha 403 trả block (uuid B)
    out["t_redeem"] = ms(E[70])   # /v2/captcha 200 redemption_token
    out["ci"] = "359946b0-bb63-11f1-b613-8fe04c702b54"
    json.dump(out, open("har_tpl.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print("har_tpl.json:", {k: (v["seq"], v["cu"][:8], [x["t"] for x in v["events"]]) for k, v in out["req"].items()})


if __name__ == "__main__":
    main()
