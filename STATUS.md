# STATUS — resume here

## ✅ RESOLVED 2026-12-05 — the blocker is solved (live key captured + validated)

The session key was captured and **validated** on a rooted Pixel 3a by live-
hooking the real app with frida. The long-standing hypothesis was correct
**byte-for-byte**: the key `e_init` receives at `hl_p2p_init` time is a decoy;
the real session key is re-supplied to `e_init` during each live
`hl_p2p_write`, and it is session-specific (rotates every session).

How it was done (full recipe + tooling in `scripts/`, see `scripts/README.md`):

- **Rooted Pixel 3a** (arm64, Magisk) + **frida 16.7.19** (NOT 17 — 17 drops the
  `Java` bridge needed to defeat the app's anti-frida self-exit). frida-server
  runs under a renamed binary (`/data/local/tmp/fsx`) to dodge name detection.
- The app (`HK365 5.0.0`, Pangle-armor packed) calls `System.exit(0)` + native
  `exit/_exit/abort` ~2s after launch when it detects instrumentation. A
  **keepalive** (`scripts/frida_capture.js` / `frida_validate.js`) neutralizes
  all of those so the app survives and reaches a live session.
- `scripts/frida_capture.js` hooks `e_init(ctx,key16,table16)` and tags each
  call `@init` vs `@WRITE` by whether it's inside a `hl_p2p_write`. The `@WRITE`
  key differs from the `@init` key — that was the missing runtime input.
- `scripts/frida_validate.js` then **validated** it: it dumps `e_c_e_b`'s real
  buffers. `e_c_e_b(ctx, buf, len, …)` encrypts `buf` **in place** — readable
  control JSON goes IN, the exact wire ciphertext comes OUT, using the key held
  in `ctx` (ctx's first 16 bytes == the `@WRITE` key). Captured four live
  commands (`check_user` 100, `set_datetime` 126, `get_parms` 101,
  `get_attribute` 103), all under one session key + the stable table
  `"06E0828810773EB0"`. This is direct proof the `@WRITE` key is the operative
  cipher key — no reimplementation or guessing involved.

The key VALUE is session-specific (rotates), so it is not stored in the repo;
reproduce it live with `scripts/frida_capture.js`. Frame-format correction from
this capture is folded into `docs/protocol.md`.

**Remaining work is now just engineering, not a blocker:** to drive the camera
from a PC you either (a) capture the live `@WRITE` key per session via frida and
feed it to `e_c_e_b`, or (b) finish reversing how `hl_p2p_write` derives the
`@WRITE` key from the `@init` state + handshake so no live hook is needed.

---

## The one blocker (historical — see RESOLVED section above)

The control-channel JSON commands (`check_user`, `get_parms`, `stream`,
etc.) are encrypted with a cipher whose **session key is generated at
runtime** inside the camera app's native library (`libapTrans_jni.so`),
via the functions `hl_p2p_init` → `m_init`/`m_u`/`m_f` → `e_init` →
`e_c_e_b` (internally branded "HLP2P", distinct from the publicly
documented PPPP "blanket cipher" — see `docs/protocol.md` for why we're
sure of this).

We extracted a key/table via `gdb`, breaking at `e_init` while calling
`hl_p2p_init()` standalone (no real camera session). That key did **not**
decrypt real captured ciphertext. The most likely explanation: the real
session key depends on additional entropy from the actual P2P
handshake/punch exchange with the camera, which our standalone native
calls never performed. **(Confirmed exactly right — resolved above.)**

## UPDATE 2026-11-07: UART confirmed working — full findings in docs/uart-findings.md

The 3-pin `TXD RXD GND` header on the mainboard (`X8-V1.1-26811`) is a
**live, readable debug console at 921600 8N1** (not 115200 — that and
every other common rate gave garbage). Confirmed with an FTDI FT232RL set
to 3.3V, crossed wiring, bare jumper wire push-fit into the unsoldered
holes.

What we got: continuous firmware debug log (Wi-Fi stats, JPEG frame
sizes, P2P/relay state matching `libapTrans_jni.so` internals) and
**plaintext JSON** command/response blobs via `CZ_P2P_JsonSendBackEx`,
giving us real field names/values for cmd IDs 100/101/103/107/111/126/715
and hardware IDs (chip `TXW816`, sensor `GC0307`, factory `CYCZ`,
firmware `AP_TTWO_PONE-8`). Full detail, exact wiring, and the baud-sweep
method: **`docs/uart-findings.md`**.

## UPDATE 2026-11-07 (later same day): UART key hunt CONCLUSIVELY CLOSED

A clean full cold-boot capture succeeded (no corruption this time) and
covered the entire boot sequence including the P2P module's startup and
its full alive/relay state machine. **The control-channel session key
never appears anywhere in the log.** This device's firmware genuinely
does not print it over UART — confirmed, not a wiring/baud-reliability
issue (this capture was clean start to finish). Full detail:
`docs/uart-findings.md`, "second session" section.

**UART is done as a path to the session key. Rooting the phone (below)
is now the only remaining path.** UART remains useful for the plaintext
JSON protocol fields already documented, and as a possible route to dump
the `syscfg` flash partition directly later if needed (config data only,
not expected to contain the session key either).

## Original UART instructions (kept for reference — wiring/baud still correct if reusing this console for protocol/debug work)

1. Get a **3.3V-logic** USB-to-TTL/serial adapter (CP2102, CH340, FTDI —
   confirm it's 3.3V, NOT 5V; 5V on these pins can damage the board).
2. Wire only 3 wires, crossed: adapter `GND`↔board `GND`, adapter
   `RXD`↔board `TXD`, adapter `TXD`↔board `RXD`. **Do not connect the
   adapter's own 5V/VCC pin to the board** — the camera is powered
   separately via its own USB-C port.
3. Open a serial terminal at **921600 baud** (confirmed correct rate —
   see update above; the usual 115200 default does NOT work on this
   board).
4. Power-cycle the camera (unplug/replug its USB-C) while the terminal is
   open and watch for boot log output immediately.
5. If a login prompt appears, try common defaults for this device class:
   `root`/`root`, `root`/(blank), `admin`/`admin`, `root`/`12345`.

Record whatever appears (minus any credential it reveals — see the
redaction note in `docs/protocol.md`).

## The other next step: root the phone ✅ DONE — this is what resolved the blocker

**This path succeeded** — see the RESOLVED section at the top. We used a rooted
Pixel 3a + frida (not gdbserver) and hooked `e_init` live during a real
`hl_p2p_write`, exactly as step 2–5 below describe. The key it receives at
write time differs from init time and decrypts/produces real traffic. Original
plan kept below for reference.

If UART access doesn't pan out, or alongside it: **root the phone** (or
get a rooted/debuggable test device with the same app), then:

1. Install `gdbserver` on the phone (or use `frida` if you prefer — either
   works once you have root/`run-as`).
2. Launch `com.shix.hk365`, attach to the running process.
3. Set a breakpoint on `e_init` inside `libapTrans_jni.so` (same function,
   same approach as our earlier successful standalone gdb session — see
   `docs/investigation-log.md`, "session part 1" for the exact gdb
   commands that worked).
4. Trigger a real command from the app UI (e.g. open live view) while
   simultaneously capturing the wire traffic (PCAPdroid or similar).
5. Dump the actual key/table bytes `e_init` receives AT THAT MOMENT.
6. Test that key against the simultaneously-captured ciphertext using
   `scripts/decrypt_oracle.c`-style direct native calls (NOT a
   reimplementation — call the real `e_c_e_b` function with the extracted
   key, exactly like `scripts/decrypt_oracle.c` does for the other
   cipher).

If that key matches, the control channel is solved and the rest (sending
our own commands, requesting the video stream) is just replaying the
already-fully-understood wire framing in `docs/protocol.md`.

## Secondary unresolved thing ✅ SOLVED 2026-12-05 (live socket capture)

**Resolved.** The LAN handshake failed before because we had the direction
backwards: we sent a *self-generated* token to the camera and waited. In the
real app the **camera initiates** — it sends the first `0x11` punch carrying
its own token, and the client just **echoes** it (camera token + client token +
client device-id `22ff3401`). A standalone client can't invent the token; it
must announce itself (broadcast `0x02`/`0x22` + relay `0x28`/`0x2c`) and then
**listen** for the camera's punch. Captured live on the rooted phone with
`scripts/frida_session.js` (two consistent sessions). Full annotated sequence:
`docs/protocol.md` → "Session establishment — SOLVED". This was the one long
pole for NAS recording; next step is M2 in `docs/nas-bridge-plan.md` (replay the
handshake from a PC).

## What NOT to re-try (already exhausted, won't help)

- Brute-forcing PSK strings against the control channel — done
  exhaustively (documented PSK table, device-specific guesses, full
  0-255 single-byte sweep). The control channel does not use the
  documented PPPP "blanket cipher" at all; proved by direct disassembly
  of the real send path (`cs2p2p_PPPP_DRW_Send`/`SendMessage`) showing it
  is NOT the function actually called for this device's command channel.
- More static disassembly of `e_init`/`m_init`/`m_u`/`m_f`'s buffer
  layout — two independent full sweeps of slice/offset interpretations
  already failed; the problem is a missing *runtime input*, not a
  misread static structure.
- Replaying old captured handshake/session bytes against a freshly
  queried port — confirmed dead, the port and token are both
  session-specific and rotate.
- Trying to attach `gdb`/`run-as` to the *unrooted* phone's actual running
  app process — confirmed blocked ("package not debuggable", no root
  shell). This is why root is the prerequisite, not optional.
