# iot-camera — HK365/SHIX P2P camera, local access without the cloud

Goal: talk directly to a cheap WiFi IP camera (brand "HK365"/"SHIX", app
`com.shix.hk365`) over the LAN — live view, control, and eventually
NAS-side recording — without the vendor app or any cloud subscription.

**Status: blocked on one specific, well-understood thing.** Everything
about the wire protocol is mapped. The only missing piece is the live
session encryption key used by the device's native library, and the one
remaining way to get it needs a **rooted phone** (or a rooted/debuggable
build of the vendor app) to live-debug the real app process at the moment
it sends a command. See [`STATUS.md`](STATUS.md) for the exact next step.

If you're picking this back up: read `STATUS.md` first, then
`docs/protocol.md` for the full technical reference, then look at
`scripts/` for working, reusable code.

## What already works today, no root needed

- **Cloud-relay discovery** (`scripts/cloud_query.py`) — learns the
  camera's current session port directly from the vendor's cloud relay
  servers, from any machine on the internet, no phone or LAN access
  required.
- **Video channel is cleartext MJPEG** — no cipher needed at all once a
  session is open.
- **Control-channel cipher is solved** — the live HLP2P session key is
  captured and validated via frida on a rooted phone
  (`scripts/frida_capture.js` / `frida_validate.js`; see `STATUS.md`).
- **The `0x2c` cloud-registration packet's cipher is fully solved and
  validated** (`scripts/pppp_crypto.py`) — this is the one part of the
  documented public "PPPP" protocol family's blanket cipher that we proved
  this device actually uses, and it checks out byte-for-byte against the
  public reference implementation.

## What's blocked

- The actual control-channel (JSON command) cipher is a different,
  vendor-specific, **session-derived** key (`e_init`/`e_c_e_b`, branded
  internally as "HLP2P"). The key material is NOT hardcoded — it's
  generated at runtime inside the native library, and we were only able
  to extract it via `gdb` at one specific moment (library init), which did
  not match the key actually used when a real session sends a real
  command. Resolving this needs the real phone app, live, mid-command —
  see `STATUS.md`.
- ~~The LAN handshake acceptance rule~~ **SOLVED 2026-12-05** by live
  socket capture: the handshake is *camera-initiated* (the camera punches
  first with its token, the client echoes) — we previously had the
  direction backwards. See `docs/protocol.md` → "Session establishment".

The camera exposes **no RTSP/ONVIF/HTTP** (port-scan confirmed), so NAS
recording needs our own PPPP→media bridge. With the cipher and the
handshake both solved, what's left is replay + plumbing — see
[`docs/nas-bridge-plan.md`](docs/nas-bridge-plan.md).

## 24/7 NAS recording (running on the Rock 5A)

The recorder runs headless on the Rock 5A appliance (`192.168.4.29`) as the
`hk365-recorder` systemd service: it attaches (frida) to the keepalive-held
vendor app, taps the cleartext MJPEG, and writes **H.264** to the Pi NAS
(`//192.168.4.96/harddisk/hk365cam`). It auto-recovers across stalls and
reboots. Deploy files live in [`deploy/`](deploy/).

### Two recording modes — switch with `hk365-mode`

- **`continuous`** (default) — 24/7 recording in timestamped H.264 segments.
- **`motion`** — records one clip per motion event (`cam_*_motion.mp4`) with
  pre-roll (footage from *before* the trigger) and post-roll.

Switch modes on the Rock 5A (from Windows, over SSH):

```powershell
ssh deddy@192.168.4.29 "sudo hk365-mode status"
ssh deddy@192.168.4.29 "sudo hk365-mode motion"
ssh deddy@192.168.4.29 "sudo hk365-mode continuous"
```

(Or run `sudo hk365-mode {motion|continuous|status}` directly on the device.)

`hk365-mode` edits `/etc/hk365-recorder.conf` and restarts the service. That
config file also holds the tuning knobs:

- `REC_MODE` — `continuous` or `motion` (what `hk365-mode` flips).
- `REC_MOTION_ARGS` — motion-mode tuning: `--motion-preroll`/`--motion-postroll`
  (seconds), `--motion-threshold` (per-pixel sensitivity), `--motion-area`
  (fraction of pixels that must change to trigger).

The continuous **segment length** is the `--segment-time` value (seconds) in
the service unit `deploy/hk365-recorder.service` (`ExecStart`). After editing
the unit: `sudo systemctl daemon-reload && sudo systemctl restart hk365-recorder`.

**All-intra encoding (default).** The recorder re-encodes to H.264 with every
frame a keyframe (`--keyframe-sec 0`). The camera's wifi link occasionally
delivers a frame with a corrupt restart interval during poor reception — a thin
horizontal colored band. With a normal multi-frame GOP, H.264 prediction smears
that band forward for up to a second; all-intra confines it to the single
~100ms frame it arrived in (and lets every segment decode warm from frame 0, no
cold-start green). Cost: ~30–35% larger files. The bands are source glitches,
not a recorder bug — reconstruction is byte-perfect and clean reception records
clean; the real cure is better wifi reception. Set `--keyframe-sec N` (seconds)
to go back to a fixed multi-frame GOP if disk space matters more than flicker.

### Live view (no "Device occupied")

The recorder serves a **live MJPEG feed** on port 8088 (`--http-port`), fanned
out from the single camera session it already holds. Open it in any browser on
the LAN:

```
http://192.168.4.29:8088/
```

- `/` — live view (full-screen `<img>` of the stream, with a battery badge).
- `/stream` — raw `multipart/x-mixed-replace` MJPEG (works in VLC too).
- `/snapshot` — latest single JPEG.
- `/status` — JSON `{battery, status, charging, age_sec}` (battery percent, raw
  `batstatus`, a charging flag, and seconds since the last reading).

**Battery indicator.** The camera reports battery as an encrypted control-channel
push (`cmd 715`, `notify_bat` / `batvalue`). We can't read it off the wire (the
control cipher is unsolved), but the vendor app decrypts it, so `frida_bridge.js`
hooks the app's `DeviceRepository.handleBatteryReply(did, json)` and forwards the
plaintext percent to the recorder, which serves it on `/status` and overlays a
badge on the live page (polled every 10s). The value appears only when the camera
actually pushes `notify_bat` — it does so on its own cadence (frequently while
running on battery / as the level changes), so a USB-powered, fully-charged camera
may report nothing for long stretches; the badge simply stays hidden until a
reading arrives.

Because viewers watch *our* relayed stream, they don't open their own camera
P2P session — so the camera's small concurrent-session limit (which causes the
vendor app's "Device occupied by another user") is never hit, for any number
of viewers. The feed is unauthenticated and LAN-only.

### Viewing recordings from a phone

MX Player (or VLC) over SMB: host = bare IP `192.168.4.96` (no `//` prefix),
leave the shared-folder/path field **blank**, then browse into
`harddisk/hk365cam`.

## Repo layout

```
README.md          — this file
STATUS.md          — exact current blocker + the one next step
docs/
  protocol.md       — full wire protocol reference (frame formats, opcodes,
                       cloud relay, handshake, cipher analysis)
  investigation-log.md — chronological findings, every dead end and why,
                       so nobody repeats them
  nas-bridge-plan.md   — the end-goal recorder: architecture, stage status,
                       and milestones (handshake is the one long pole)
scripts/
  cloud_query.py     — query the cloud relay for the camera's live port
  frida_bridge.js    — phone-tethered NAS bridge: taps inbound cleartext MJPEG
  bridge_record.py   — host side: reassembles JPEG frames -> files or MP4 (ffmpeg);
                        --mode continuous (24/7 segments) or motion (per-event clips)
  pppp_crypto.py     — the validated PPPP "blanket cipher" (decrypt/encrypt)
  decrypt_oracle.c   — call the REAL vendor .so's cipher function directly
                        (dlopen-on-Linux oracle), bypassing reimplementation risk
  bionic_compat.c    — glibc shims so the oracle can dlopen() the Android .so
  liblog_stub.c      — Android liblog.so stub for the oracle
  patch_so.py        — strips Android ELF version requirements so the vendor
                        .so loads under glibc
deploy/
  hk365-recorder.service — systemd unit for the 24/7 recorder
  hk365-recorder.conf    — mode + motion tuning (EnvironmentFile)
  hk365-mode             — CLI to switch continuous <-> motion
```

## Credentials / privacy note

No real camera login password, WiFi password, or account credential is
stored in this repo. Device identifiers (DID) are not secrets (printed on
the physical device) and are included for reference; anything that WAS a
real secret observed during capture has been redacted or generalized.
