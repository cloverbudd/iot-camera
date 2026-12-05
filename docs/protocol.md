# Protocol reference — HK365/SHIX camera (device ID `HK-IOTA00376790BFJNP`)

App: `com.shix.hk365` (base package `com.shix.shomecam`)
Native lib: `libapTrans_jni.so` (from the `arm64-v8a` split APK)

This camera uses the **PPPP protocol family** (also called "CS2 Network" /
"iLnkP2P"), a white-labeled P2P transport SDK used by hundreds of cheap
Chinese IP camera brands. Confirmed via exact native symbol names
(`cs2p2p_PPPP_*`, `PPCS_*`) and a `"checkstr":"SHIX"` field in the device's
own JSON response matching the publicly documented pre-shared-key (PSK)
table for this vendor family exactly.

**Essential public background reading** (read these before anything else —
they cover ~80% of what a generic PPPP camera needs and will save re-deriving
things already documented elsewhere):

- https://palant.info/2025/11/05/an-overview-of-the-pppp-protocol-for-iot-cameras/
  — best overview: ports, device ID format, protocol variant table, PSK table.
- https://palant.info/2026/01/05/analysis-of-pppp-encryption/ — the exact
  public "blanket cipher" algorithm, with a full working Python
  implementation in the article's own comments.
- https://github.com/magicus/pppp-dissector — `PPPP.md` (message type list,
  frame formats) + a Wireshark Lua dissector you can run against any `.pcap`
  capture of this protocol family.
- https://github.com/pmarrapese/iot/tree/master/p2p — original dissector +
  a working Python LAN-search scanner for this protocol family.
- https://hacktricks.wiki/en/network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.html

## Channel separation

- **Video is cleartext MJPEG.** No cipher at all once a session is open.
  JPEG SOI markers (`ff d8 ff`) appear directly in the UDP payload.
- **Only the JSON control channel (channel 0, `MSG_DRW` opcode) is
  encrypted** — commands like `check_user`, `get_parms`, `stream`, etc.

## No standard interfaces (RTSP / ONVIF / HTTP) — confirmed by port scan

The camera is a **pure UDP P2P device**: it exposes no RTSP, ONVIF, or web
interface, so it **cannot** be recorded directly by a standard NVR/NAS
(Synology Surveillance Station, Frigate, Blue Iris, etc.). NAS recording
requires our own PPPP→media bridge — see `docs/nas-bridge-plan.md`.

Verified 2026-12-05 from a host on the same LAN (`192.168.4.0/22`): camera at
`192.168.4.44` (MAC `c8:55:70:0f:be:68`), ICMP up, but a full TCP scan of
`1–1024` plus all common camera/DVR high-ports (`554/8554/10554` RTSP,
`80/8080/8899/2020/3702` ONVIF/HTTP, `8000` Hikvision, `37777` Dahua,
`34567` XMeye, …) found **zero open TCP ports**. The camera's LAN IP is
DHCP-assigned and has changed over time (was `192.168.4.99`); find it by MAC
(`c8:55:70:0f:be:68`) in a neighbor/ARP table rather than assuming an IP.

## Wire framing (confirmed via live capture + disassembly)

LAN packets observed between app and camera use this literal, mostly
**unencrypted** custom framing (brute-forced against every known PSK — none
matched `0xf1`, confirming it's genuinely plaintext, not obfuscated):

| byte0 | meaning |
|---|---|
| `0x11` | LAN handshake / "punch" (app→cam and cam→app) |
| `0x0b` / `0x0c` | ack |
| `0x0d` | DRW (data read/write) frame — carries the encrypted JSON command or raw video/audio |
| `0x28` | cloud relay port-query request/reply (see below) |
| `0x2c` | cloud relay registration request (this one IS encrypted, see below) |

### Cloud relay rendezvous (fully solved, works today, no phone needed)

Three redundant relay servers, UDP port `65200`:
`47.242.56.11`, `125.122.23.54`, `120.78.4.128`.

**Request (37 bytes)**, type `0x28`:
```
28 <17-byte device-identity blob, constant for this camera> <6-byte constant
tail "22ff3401de0d"> <requester's own LAN IP, 4 raw bytes> <4-byte unknown
constant "286ae002"> 00 <4-byte nonce, any value works>
```

**Replies** (3 distinct packet types per relay, order not guaranteed):

1. 2 bytes: `28 <id>` — ack.
2. 24 bytes: `28 02 00000000 f5fd3401 31263501 2b86c4b6 109f4b45 1611` —
   **device-constant, not session-specific** (verified byte-identical
   across independent queries). Purpose unclear (maybe firmware/model
   metadata).
3. 8 bytes: `28 <id> <port:u16 LE> <wan_ip: 4 raw bytes>` — **this value
   changes between successive queries made just seconds apart.** Query
   immediately before use; never cache it. Working code:
   `scripts/cloud_query.py`.

### Cloud relay registration (`0x2c`) — cipher SOLVED

This specific message type IS encrypted with the public PPPP "blanket
cipher", using PSK `"camera"` (one of three well-known default PSKs tried
by the public dissector's heuristic: `"camera"` → magic `0x2c`, `"SHIX"` →
magic `0x9f`, `"SSD@cs2-network."` → magic `0xb1`).

Validated against a real captured packet — decrypts to exactly the
expected universal PPPP magic byte `0xF1`:
```
raw: 2c494f5441d6bf0500aad6dd3083972b9a26a98639000000000000000001020000000200005a0000005a000100c0a80463
dec: f1c35760acb2716159776b135baece9b9772d40e246adddddddddddddddcf777dddddf77dd87d9dddd87d9dcf51d120fa4
     magic=0xf1  opcode=0xc3 (not in the public opcode table — vendor extension)
```
See `scripts/pppp_crypto.py` for the full working decrypt/encrypt
implementation and the 256-byte table (extracted independently both from
the binary directly, and from the public reference — byte-identical).

The 49-byte request structure (confirmed, byte-exact from a real capture):
```
2c 49 4f 54 41 d6 bf 05 00 <4-byte client-generated session token>
<first 8 bytes of the SAME device-identity blob used in that session's
0x28 query> 00000000000000000102000000020000 5a000000 5a0001 00
<camera's LAN IP, 4 raw bytes>
```
`49 4f 54 41` is literally ASCII `"IOTA"` (matches this device's DID
prefix).

**CORRECTION (2026-12-05 live capture):** the earlier note here claimed the
4-byte token is "self-generated by the client" and that this packet might be a
required prerequisite. The live capture disproves both: there are **two**
tokens, and the critical one is **issued by the camera**, not the client. The
`0x2c` registration the app actually sends carries the camera's token (learned
from the camera's `0x11` punch — see the next section), e.g.
`2c 494f5441 d6bf0500 1aaca633 <client-session-blob[8]> 00…`, where
`1aaca633` is the camera's token. The middle fields previously guessed as
`0102000000020000 / 5a000000 / 5a000100` appear live as
`0102000000020000 / 41000000 / 410001` — they encode a length (`0x41`=65), not
magic constants. This is exactly why our standalone attempts (inventing a token
and sending it to the camera) got no reply: **the client must receive the
camera's token first.** See the next section.

## Session establishment — SOLVED 2026-12-05 by live capture

Captured the full session coming up by hooking `sendto`/`recvfrom`/`send`/`recv`
on the rooted phone (`scripts/frida_session.js`) and watching every UDP datagram
between the app, the camera, and the relays. Two back-to-back sessions were
captured and the sequence is **byte-consistent** across both.

**The key realisation (this was the long-standing blocker): the handshake is
CAMERA-initiated, not client-initiated.** Earlier standalone attempts invented a
session token and sent it to the camera — and got no reply. In reality the
client only *announces itself*; the **camera** then sends the first `0x11` punch
(carrying its own token), and the client **echoes it back**.

Full sequence (ports are per-session; camera port came back as 29292 then 26464):

```
1. CLIENT ANNOUNCE (LAN broadcast + relay query, in parallel)
   TX → 192.168.4.255:65530/65531  02 <client-session-blob[16]> 09 <clientTok[3..]>
   TX → 192.168.4.255:8600/8700    22 11 01 01                       (0x22 LAN probe)
   TX → relay:65200  (x3 servers)  28 <blob[16]> <seq> 22ff3401 <..> <clientLANip> <..> <nonce>
      — 0x28 = port query (scripts/cloud_query.py). <clientLANip> = c0a8042a = 192.168.4.42.

2. RELAY REPLIES (device-constant metadata; see the 0x28 section)
   RX ← relay:65200   28 <seq> 00000000 f5fd3401 51293501 2b86c4b6 109f4b45 1611

3. CAMERA PUNCHES FIRST  (0x11, camera → client, on the LAN)
   RX ← CAM:port   11 <camTok[4]> <cliTok[4]> <flag> 00 f5fd3401
   TX → CAM:port   11 <flag> <camTok[4]> <cliTok[4]> 22ff3401        (client ECHOES)
   e.g. session1  RX 11 1aaca633 095e7b05 ef 00 f5fd3401
                  TX 11 ef 1aaca633 095e7b05 22ff3401
        session2  RX 11 168e472f 81ab8303 ed 00 f5fd3401
                  TX 11 ed 168e472f 81ab8303 22ff3401

4. RELAY REGISTER with the camera's token (0x2c)
   TX → relay:65200  2c 494f5441 d6bf0500 <camTok[4]> <client-blob[8]> 00… <len> … <cliLANip>

5. ACK EXCHANGE → session open
   TX → CAM  0b 0000      RX ← CAM  0c
   RX ← CAM  0b 0000      TX → CAM  0c

6. ENCRYPTED CONTROL (0x0d DRW, channel 0) — HLP2P cipher, per-session key
   >>> hl_p2p_write → e_init @WRITE key=<rotates per session>
   TX → CAM  0d <chan=0000> <seq> <...> <u32 len> <ciphertext>       (check_user, stream, …)
   RX ← CAM  0d <seq> 08 <ack...>                                    (per-frame ack)

7. VIDEO (0x0d DRW, channel 01) — cleartext MJPEG
   RX ← CAM  0d 0008 01 … 55aa15a8 03 03 …   (55aa15a8 = video magic, 03 = MJPEG; docs below)
   then a steady stream of ~810/1113-byte 0d channel-01 frames, each 0b/0c-acked.
```

**Field meanings:**
- `camTok` (e.g. `1aaca633`) — the **camera's** session token; the client cannot
  know it in advance, it arrives in step 3. This is the piece we were missing.
- `cliTok` (e.g. `095e7b05`) — the client's session token = tail of the
  client-session-blob it broadcast in step 1.
- `flag` (`ef`/`ed`) — a per-session byte the camera sets; the client moves it to
  position 2 in its echo.
- `f5fd3401` = the **camera's** device signature; `22ff3401` = the **client's**
  device signature. Both stable across sessions (device-bound, not secret — like
  a DID).

**Implication for a standalone (no-app) client / the NAS bridge:** announce via
broadcast `0x02`/`0x22` + relay `0x28`/`0x2c`, then **listen** for the camera's
`0x11` punch and echo it (camTok + cliTok + `22ff3401`), ack with `0b`/`0c`, and
only then send encrypted `0x0d` control. Do **not** try to drive the handshake
from the client side. On the same LAN the camera will punch within a few hundred
ms of the broadcast. See `docs/nas-bridge-plan.md` (milestone M2).

Raw annotated capture lives in `session.log` (gitignored — it also contains the
per-session cipher keys).

## The control-channel (DRW/JSON) cipher — NOT the blanket cipher

Exhaustively proved (see `docs/investigation-log.md` for the full trace)
that the actual command channel does **not** use the public PPPP blanket
cipher at all. The real call chain is:

```
NativeCaller.AnPanStartPPPP(did, "", "")          [Java, smali-traced — only
                                                    the DID is passed, nothing
                                                    else, confirming ALL
                                                    discovery/session state
                                                    lives in native code]
  -> HLP2P_Connect (initMode:[5] observed in logcat)
  -> HLP2P_Write
  -> hl_p2p_write
       -> e_init(ctx, key_ptr[16], table_ptr[16])
       -> e_c_e_b(...)                             [the real cipher call]
```

This is a **different, vendor-specific, undocumented cipher** ("HLP2P"
internally), NOT `cs2p2p__P2P_Proprietary_Encrypt`. Key facts about it:

- Frame before encryption (CORRECTED 2026-12-05 from live `e_c_e_b` buffer
  dumps — the earlier `0x58` reading was wrong):
  ```
  fa 00 00 00 | <1 byte, varies per packet> | 06 0a a0 80 | u32LE(json_len) | json
  ```
  **zero-padded** (not PKCS#7) up to a 16-byte multiple (the padded length is
  what's passed to `e_c_e_b` as its length arg). The leading `fa 00 00 00` is a
  constant prefix; the byte before the `06 0a a0 80` magic VARIES per packet
  (observed `0x54`/`0x84`/`0x43`/`0x47`) — the old notes mistook it for a fixed
  `0x58`, which is why the `looksLikeFrame` magic check never matched v5.0.0.
  Example live plaintext buffer (cmd 101 `get_parms`):
  `fa000000 43 060aa080 3b000000 7b22636d64223a3130312c2270726f223a...` =
  `{"cmd":101,"pro":"get_parms","user":"admin","pwd":"..."}`.
- `e_c_e_b(ctx, buf, len, …)` encrypts `buf` **in place** under the key held in
  `ctx` (ctx's first 16 bytes == the key). Confirmed live: plaintext JSON in,
  wire ciphertext out, same buffer. Capture it with `scripts/frida_validate.js`.
- `e_init(ctx, key16, table16)` takes **two** 16-byte buffers (key AND
  table) — ruling out textbook AES-128, which takes only a key. This is an
  AES-*shaped* but custom cipher.
- The key/table are derived at runtime from a per-boot "init string" the
  native library logs verbatim and unprompted to `adb logcat` (tag `HL`):
  `p2p.initstr=DAS-<192 hex chars>`. This string is **device-bound and
  stable across days/sessions**, not session-rotated — get it with zero
  reversing via:
  ```
  adb logcat -c && adb shell am start -n com.shix.hk365/com.shix.shomecam.feature.splash.SplashActivity && sleep 12 && adb logcat -d | grep -i initstr
  ```
- `hl_p2p_init` strips the `DAS-` prefix, hex-decodes the remainder, and
  feeds slices through an undocumented mixer (`m_init`/`m_u`/`m_f`) to
  populate two `.bss` key slots that `e_init` consumes.
- **Live-extracted via gdb** (breakpoint on `e_init`, reading `x1`/`x2`
  register-pointed memory): the slots hold 16-byte **raw ASCII** strings
  (not hex-decoded):
  - p2p key slot: `099A150E83972A43`
  - shared table slot: `06E0828810773EB0`
  - control/`hl_encrypt` key slot: `3492A59C2FBE98E0`
- **This gdb-extracted key did NOT decrypt real captured ciphertext**,
  even in a tightly-synchronized (8ms-gap) fresh capture, and even after
  cross-validating that the reimplementation of `e_init`/`e_c_e_b` is
  byte-for-byte self-consistent with the vendor's own compiled code (via a
  native oracle calling `hl_p2p_init()` + `hl_encrypt()` end-to-end in one
  process). The cipher implementation is proven correct; the **key
  material captured at `hl_p2p_init()` time is not what's actually used
  by a live `hl_p2p_write()` call** during a real session.

- **✅ RESOLVED 2026-12-05 (rooted Pixel 3a + frida live hook).** Hooking
  `e_init` and tagging each call by whether it's inside a live `hl_p2p_write`
  shows two distinct keys:
  - `@init` (at `hl_p2p_init` time): the ASCII `099A150E83972A43` above — the
    decoy that never decrypted anything.
  - `@WRITE` (during a real `hl_p2p_write`): a DIFFERENT, 16 raw-byte binary
    key — **this is the real session key**, and it rotates every session.
  The `table16` is stable (`"06E0828810773EB0"`) across both. Validated by
  dumping `e_c_e_b`'s in-place buffers (plaintext JSON → wire ciphertext under
  the `@WRITE` key). Reproduce live with `scripts/frida_capture.js` (capture) /
  `scripts/frida_validate.js` (plaintext↔ciphertext proof). Full recipe:
  `STATUS.md` RESOLVED section + `scripts/README.md`.

## BLE pairing (WiFi provisioning)

Clearing app data (`pm clear com.shix.hk365`) forces a full re-pair, which
sends the camera's WiFi credentials over Bluetooth LE. **This is captured
in full by `adb bugreport`'s bundled Bluetooth HCI snoop log — no root
needed**:

```
adb shell settings put secure bluetooth_hci_log 1
adb shell svc bluetooth disable && adb shell svc bluetooth enable
# ... re-pair the camera through the app UI ...
adb bugreport out.zip
unzip out.zip "FS/data/misc/bluetooth/logs/btsnooz_hci.log*"
```

The resulting file is standard BTSnoop format (16-byte global header, then
per-record `orig_len/incl_len/flags/drops(4B each)+timestamp(8B)` + raw H4
bytes: `0x01`=HCI command, `0x02`=ACL data, `0x04`=event). ACL payload
unwraps as `[conn_handle_flags:2B LE][data_len:2B LE][l2cap_len:2B
LE][cid:2B LE][ATT opcode + value]`; GATT ATT traffic is on CID 4.

**Warning**: this pairing flow logs the camera's real WiFi password and a
factory device password to `adb logcat` in a `pairing network info:` JSON
line, in full plaintext. Never record or publish that value if you see it
— redact in place.

The app's own higher-level log line (`adb logcat`, search for `pairing
network info`) already gives you the fully decoded provisioning JSON —
decoding the raw BLE GATT chunking byte-by-byte is not necessary unless
you suspect the camera's BLE reply carries something the app's own log
doesn't show (not confirmed either way, started but not finished —
handles `0x0008`/`0x000a` carry the actual chunked payload, `0x0042`/
`0x0044` appear to be a separate ACK/flow-control layer).

## Hardware: mainboard UART header (new lead, untested)

Opening the physical camera shows the mainboard (marked `X8-V1.1-26811`,
revision v1.1 — see `docs/images/mainboard-uart-header.jpg`) has a 3-pin
header silkscreened `TXD RXD GND` — a serial debug console, not
referenced anywhere in the app/native-lib analysis above. This is a
**separate, hardware-side path** that could bypass the phone entirely: if
the console gives a boot log or shell, the session key could potentially
be read directly from the camera's own running process. Untested as of
this writing — see `STATUS.md` for how to try it safely (3.3V logic only).

## Video frame format (confirmed, from public PPPP docs — matches our capture)

32-byte header before each frame/frame-chunk:

| field | size | notes |
|---|---|---|
| magic | 4 | always `0x55aa15a8` |
| codec | 1 | `0x03` = MJPEG (confirmed on this device) |
| type | 1 | `0`=video, `1`=audio |
| millis | 2 | ms offset |
| timestamp | 4 | unix seconds, LE |
| index | 4 | frame index, LE |
| len | 4 | frame data length, LE |
| unknown | 12 | — |

Payloads over ~1024 bytes split into multiple consecutive packets; only
the first carries this header.

### DRW video chunking + a robust de-framer (confirmed 2026-12-05 live)

On the wire, video rides the `0x0d` DRW channel 1. Each UDP datagram is:
`0d | seq:2 | 01 | …per-packet DRW header… | payload`. The header is **13
bytes** on a continuation fragment and 14 on a frame's first fragment (one
extra leading byte before the JPEG `ff d8`). Fragments carry a `fragidx`
(`0000`,`0001`,… resetting each frame); a separate 46-byte DRW packet whose
payload begins `55aa15a8` is the per-frame metadata header above.

**De-framer that needs no exact header parsing** (used by
`scripts/bridge_record.py`): strip **13 bytes** from every channel-1 packet,
concatenate the payloads in arrival order, and carve out `ff d8 … ff d9`
(JPEG SOI→EOI) substrings. Every DRW header, the `55aa15a8` metadata, and the
stray first-fragment byte all fall **between** frames (outside any `ffd8…ffd9`
run) and are harmlessly ignored by the marker carver. This reliably yields
clean ~10 KB 640×480 JPEGs — verified by decoding them and muxing to MP4.
