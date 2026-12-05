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
| 2. Session handshake | PPPP `0x11` punch + token so the camera opens a session | ❌ **UNSOLVED — the long pole.** Camera ignores our self-generated token (see `docs/protocol.md` handshake + `0x2c` notes). |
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

## The blocker and how root now unblocks it

Stage 2 (handshake) is the only thing between us and a working recorder, and
the rooted phone + proven frida hooks make it tractable by **observation**
instead of guessing byte layouts:

- Capture a full real LAN session from the app: `PCAPdroid` (or a pcap on the
  AP) for the wire bytes **plus** a frida hook on the native send/recv path
  (`hl_p2p_write` and its read counterpart) to see the exact handshake packet
  sequence, the token value, and the timing the camera actually accepts.
- Diff that against our `cloud_query.py` + `0x2c`/`0x11` attempts to find what
  field or step we're getting wrong (suspected: the `0102000000020000` /
  `5a000000` / `5a000100` middle fields of the `0x2c` registration, or a
  missing ack step).

## Milestones

1. **M1 — Capture a real session (now feasible).** Rooted phone: simultaneous
   pcap + frida on `hl_p2p_write`/read. Deliverable: the exact
   handshake→`check_user`→`stream` byte sequence the camera accepts.
2. **M2 — Replay handshake from PC.** Reproduce M1's sequence standalone; prove
   the camera opens a session and MJPEG DRW frames arrive.
3. **M3 — Minimal recorder.** PC reassembles MJPEG → `ffmpeg` → MP4 segments on
   a NAS mount. End-to-end cloud-free recording.
4. **M4 — RTSP republish + supervision.** `mediamtx` local RTSP for NVR
   integration; auto-reconnect, segment rotation, per-session port re-query →
   true 24/7.
5. **M5 — Offline key derivation (optional, to drop the phone).** Finish
   reversing how `hl_p2p_write` derives the `@WRITE` key from `@init` state +
   handshake so the bridge needs no live frida hook. Until M5, the session key
   must come from a frida tether to the phone each reconnect — so a genuinely
   **phone-free** 24/7 bridge requires M5.

## Caveats

- **Key rotates per session.** M3/M4 need the key on every reconnect. Before
  M5 that means keeping the rooted phone in the loop as a key oracle — works,
  but not "headless".
- Legitimate use: this is the owner's own camera on the owner's own LAN.
- No secrets (keys, WiFi/device passwords) belong in the repo or in committed
  capture logs — see `.gitignore` and the redaction note in `docs/protocol.md`.
