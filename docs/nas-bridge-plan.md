# NAS recording bridge — plan & scope

The project goal (README) is local, cloud-free recording to a NAS. The camera
exposes **no RTSP/ONVIF/HTTP** (confirmed by port scan — see
`docs/protocol.md`, "No standard interfaces"), so we cannot point a normal NVR
at it. Instead we build a small **bridge** that speaks the vendor's PPPP/HLP2P
protocol, pulls the cleartext MJPEG, and re-exposes it in a form a NAS can
record.

```
  camera (UDP PPPP only)                         our bridge (always-on box)                NAS
  ─────────────────────                          ──────────────────────────                ───
  1. session port  ◄───── cloud relay query ───  cloud_query.py                             
  2. P2P handshake ◄────────────────────────────  open session  ⚠ UNSOLVED                  
  3. ctrl channel  ◄─ encrypted check_user+stream ─ HLP2P cipher + session key              
  4. MJPEG frames  ──────── cleartext DRW ───────► reassemble 32-byte-header frames          
  5. output        ───────────────────────────────  (a) ffmpeg → MP4 segments ──► SMB/NFS mount
                                                     (b) republish local RTSP ──► NVR ingests it
  6. supervise: reconnect on drop, rotate segments, re-query port each session
```

## Stage-by-stage status

| Stage | What it is | Status |
|---|---|---|
| 1. Discovery | Learn the camera's current session port | ✅ **done** — `scripts/cloud_query.py` (cloud relay, no phone). LAN broadcast search is an alternative. |
| 2. Session handshake | PPPP `0x11` punch + token so the camera opens a session | ✅ **SOLVED 2026-12-05** by live capture. The handshake is **camera-initiated**: the client announces (broadcast `0x02`/`0x22` + relay `0x28`/`0x2c`), the camera sends the `0x11` punch with its token, the client echoes it, then `0b`/`0c` ack. Full annotated sequence in `docs/protocol.md` → "Session establishment". Not yet replayed from a PC (that's M2). |
| 3. Control channel | Send encrypted `check_user` (auth) then `stream` (start video) | ⚙️ cipher **solved & validated** (`e_init`/`e_c_e_b`, this PR). Needs the per-session key: today captured live via frida (`frida_capture.js`); offline derivation not yet done. |
| 4. Media receive | Read DRW frames, reassemble MJPEG (32-byte header, payloads >~1024 B split across packets) | 🟡 format **documented** (`docs/protocol.md` video frame format); receiver not yet written. |
| 5. Output | Write to NAS | 🟡 straightforward engineering once 2–4 work (see below). |
| 6. Supervision | 24/7 reconnect, segment rotation, port re-query | 🟡 standard glue. |

Known media params (from UART `get_parms`/`get_attribute`): **MJPEG**, **640×480**
(`res:"640*480"`, `vcodec`), modest bitrate — storage/bandwidth are not a
concern.

## Output options (stage 5)

- **(a) Direct to file (simplest):** pipe reassembled MJPEG into
  `ffmpeg -f mjpeg -i - -c copy -f segment -segment_time 600 out_%Y%m%d_%H%M%S.mp4`
  (or re-encode to H.264 to shrink) writing to an SMB/NFS-mounted NAS share.
  No NVR software needed.
- **(b) Local RTSP republish (nicer):** feed the MJPEG to a tiny RTSP server
  (e.g. `mediamtx` / `ffmpeg`) on `rtsp://bridge-host:8554/cam`. The NAS/NVR
  (Frigate, Synology Surveillance Station, Blue Iris) then ingests it like any
  ordinary camera and gives you motion detection, retention policy, and a UI
  for free. **We become the ONVIF/RTSP server the camera refuses to be.**

## The blocker — now solved by observation

Stage 2 (handshake) was the only thing between us and a working recorder. It is
now **solved** (M1 done): `scripts/frida_session.js` hooked
`sendto`/`recvfrom`/`send`/`recv` on the rooted phone and captured two full,
consistent sessions. Root finding: the handshake is **camera-initiated** — the
client announces, the camera punches first with its token, the client echoes.
Our earlier dead end (invent a token, send it, wait) had the direction wrong.
Full annotated sequence: `docs/protocol.md` → "Session establishment — SOLVED".

Remaining is replay + plumbing (M2 onward).

## Milestones

1. **M1 — Capture a real session. ✅ DONE 2026-12-05.** `scripts/frida_session.js`
   on the rooted phone captured two full sessions at the socket layer. Delivered
   the exact announce→punch→echo→ack→encrypted-`0x0d`→MJPEG sequence; the
   camera-initiated handshake is documented in `docs/protocol.md`.
2. **M2 — Replay handshake from PC. ⚠️ ATTEMPTED 2026-12-05 — blocked on the
   relay rendezvous.** Built `scripts/p2p_client.py` (announce → listen for the
   camera's `0x11` punch → echo → `0b`/`0c` ack). Tested live against the camera
   from a LAN PC (firewall opened for inbound UDP). Findings:
   - **The LAN broadcast (`0x02`/`0x22`) alone does NOT make the camera punch.**
     Even on the same LAN, the app relies on the **cloud relay** to coordinate
     the punch (the punch in the M1 capture arrived right after the `0x28` relay
     exchange, not from the broadcast).
   - **The relay ignores our `0x28` query** because it carries only a random
     client session nonce, not the camera's identity. The relay coordinates a
     punch only for a camera it can identify/associate (account + DID binding).
     The 16-byte blob is NOT the blanket-encrypted DID (tried PSKs
     camera/SHIX/SSD@cs2-network. — none yield `d6bf0500`/`IOTA`).
   - So a fully standalone client needs the **relay protocol reversed**
     (how the client proves which camera it wants: the encrypted `0x2c`
     registration fields + account/DID binding), which is a real sub-project.
   - **And even once a session opens, video needs the per-session key (M5).**
   Conclusion: the no-phone path is gated on BOTH relay-protocol RE and M5.
   A **phone-tethered bridge** (below) sidesteps both and works with today's
   tools — likely the better next step.

   **M2-alt — phone-tethered bridge. ✅ WORKING 2026-12-05.** The vendor app on
   the rooted phone establishes the session (relay + handshake + auth + key +
   `stream`); `scripts/frida_bridge.js` hooks inbound `recvfrom`, forwards the
   channel-1 video packets to the host `scripts/bridge_record.py`, which strips
   the 13-byte DRW header, carves `ffd8..ffd9`, and writes JPEGs or pipes them
   to ffmpeg → MP4. Verified end-to-end: captured clean 640×480 frames and a
   playable MP4, no cloud involved. This is "phone in the loop" (accepted until
   M5) and is the working path to NAS recording today. Packet-framing analysis
   tool: `scripts/frida_vidprobe.js`; framing + de-framer documented in
   `docs/protocol.md`.
3. **M3 — Minimal recorder. ✅ CORE DONE 2026-12-05 (phone-tethered).**
   `scripts/bridge_record.py` reassembles MJPEG and writes JPEGs or an MP4 via
   ffmpeg (`--mp4`). Proven end-to-end.

   **24/7 supervisor added 2026-12-05 (`--forever`).** Respawns the app on
   crash/detach, writes timestamped MP4 segments to a NAS mount
   (`--segment-time N --out-dir Z:/cam` or a UNC path), keeps the screen on,
   and re-drives live view on stall. The auto-drive is **state-aware**: it
   reads the focused activity (`dumpsys window | mCurrentFocus`) and, rather
   than firing fixed taps, brings the app forward if it fell to the home
   screen, taps "Enter App" only on `PermissionCheckActivity`, then taps play.
   (An earlier blind-tap version mis-navigated the app out to the launcher and
   captured no video — hence the state machine.) **Live re-test of the
   state-aware `--forever` run against the camera is still pending**; the
   quick-test (fixed-frame) path and the de-framer are proven.

   Remaining for a real deployment: confirm the NAS mount path with the user
   and validate a long segmenting run.
4. **M4 — RTSP republish + supervision.** `mediamtx` local RTSP for NVR
   integration; auto-reconnect, segment rotation, per-session port re-query →
   true 24/7.
5. **M5 — Offline key derivation (optional, to drop the phone).** Finish
   reversing how `hl_p2p_write` derives the `@WRITE` key from `@init` state +
   handshake so the bridge needs no live frida hook. Until M5, the session key
   must come from a frida tether to the phone each reconnect — so a genuinely
   **phone-free** 24/7 bridge requires M5.

## Caveats

- **Concurrent sessions: OK (tested 2026-12-05).** The camera serves at least
  **2 simultaneous live sessions** — the rooted phone and a second phone both
  showed live video at the same time. So a Path-A bridge holding a session does
  **not** block the owner's everyday phone (same account, or via the app's
  "share device"). Only "at least 2" was verified; the exact cap is unknown.
- **Key rotates per session.** M3/M4 need the key on every reconnect. Before
  M5 that means keeping the rooted phone in the loop as a key oracle — works,
  but not "headless".
- Legitimate use: this is the owner's own camera on the owner's own LAN.
- No secrets (keys, WiFi/device passwords) belong in the repo or in committed
  capture logs — see `.gitignore` and the redaction note in `docs/protocol.md`.
