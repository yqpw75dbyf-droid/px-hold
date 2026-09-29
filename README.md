# px-hold

Browserless solver for PerimeterX "Press & Hold" (captchav2) on Roblox join-game (appId `PXbf8PROpW`).
Rebuilt from one real passing capture (Roblox macOS app) — `har_tpl.json` is extracted from it by `har_extract.py`.

Flow: join-game 403 captchav2 → challenge page → PX session A (collector) + session B (captcha bundle) on the
HAR timeline → PoW + WASM proofs + PX561 → `_px3` → `/v2/captcha` 200 `redemption_token` →
`/challenge/v1/continue` → join-game retried with `rblx-challenge-*` → 200 (status 2).

```
pip install curl_cffi        # + node (WASM proofs)
python px_codec.py           # codec byte-exact vs 7/7 HAR requests
python test_replay.py        # full flow replay vs HAR ob -> bodies byte-identical
PXH_ACC=0 python solver.py   # line N of ../acc_gamecap_px.txt (user:pass:cookie), proxy from ../proxies.txt
python solver.py "<.ROBLOSECURITY>" <proxy>
```
Env: `PXH_ACC` (0), `PXH_COUNTRY` (VN — must match template timezone Asia/Saigon), `PXH_TLS` (safari260), `PXH_JITTER` (1).

Limit: template holds the button 7887 ms; a challenge whose hold target is higher fails (-1) — rerun.
