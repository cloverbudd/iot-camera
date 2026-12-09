# scripts/

## `stop_camera_app.sh` / `start_camera_app.sh` / `restart_camera_app.sh`
Control the HK365 app in the redroid container from the Rock (over networked
adb). Recovery for a wedged app (black/frozen stream, stuck dialog) without
rebooting redroid.

These operate the **`hk365-keepalive` service**, not just the app process. The
app is spawned and held alive by `keepalive_daemon.py` under that service
(`Restart=always`): it frida-spawns the app and loads the shim that defeats the
app's ~2s anti-instrumentation self-exit, and respawns a fresh app ~10s after
the app dies. So force-stopping the app alone does nothing lasting — keepalive
brings it right back — and a plain `monkey` launch dies to the self-exit. Real
control means starting/stopping that service. **These need root for
`systemctl`** (the scripts use `sudo` when not already root).

- **`stop_camera_app.sh`** — stop `hk365-keepalive`, then force-stop the app
  (stopping the service detaches frida but leaves the running app up). Keeps the
  app down. Recording pauses while down.
- **`start_camera_app.sh`** — start `hk365-keepalive` (which frida-spawns the
  app), then drive to live view. Mirrors the recorder's own `drive_live_view()`
  state machine (polls the focused activity, taps "Enter App" / play only when
  that screen is actually up — no blind timed taps). `--no-drive` just starts
  the service. Idempotent if already running.
- **`restart_camera_app.sh`** — thin wrapper: stop, then start.

The recorder (`--attach`) re-attaches on its own after the app restarts, so you
need not stop `hk365-recorder` first.
```sh
sudo ./stop_camera_app.sh                     # or run as deddy; sudo prompts
sudo ./start_camera_app.sh                    # start service + drive to live view
sudo ./restart_camera_app.sh                  # stop + start
ADB_SERIAL=192.168.4.200:5555 sudo ./restart_camera_app.sh
sudo ./start_camera_app.sh --no-drive         # just start the service, no taps
```

## `cloud_query.py`
Run directly (`python3 cloud_query.py`) on any machine with internet
access. Queries the vendor's cloud relay servers and prints the camera's
current session port. No phone, no LAN access, no root needed. The
device-identity blob inside it is specific to the one camera this was
reverse-engineered against (`HK-IOTA00376790BFJNP`); for a different
device, capture one `0x28` request (see `docs/protocol.md`) and
substitute the device-identity blob bytes.

## `pppp_crypto.py`
Pure-Python implementation of the public PPPP "blanket cipher". Run
directly (`python3 pppp_crypto.py`) to self-test against a real captured
packet. Import `pppp_decrypt`/`pppp_encrypt` for your own use. This is
useful for ANY camera in the PPPP/CS2/iLnk protocol family, not just this
one device — try the three documented default PSKs first
(`KNOWN_DEFAULT_PSKS`).

## `decrypt_oracle.c` + `bionic_compat.c` + `liblog_stub.c` + `patch_so.py`
Together these let you run the camera app's REAL compiled native library
(`libapTrans_jni.so`, an Android/bionic ARM64 `.so`) directly on a Linux
ARM64 host via `dlopen()`, so you can call its actual cipher functions
instead of risking a subtly-wrong reimplementation. **The vendor's `.so`
file itself is not included here** (it's the camera vendor's copyrighted
binary) — pull it yourself from the phone:

```sh
adb shell pm path com.shix.hk365   # find the arm64 split path
adb pull /data/app/.../com.shix.hk365-xxxx/split_config.arm64_v8a.apk
unzip -j split_config.arm64_v8a.apk 'lib/arm64-v8a/libapTrans_jni.so'
```

Then, on a Linux **aarch64** host (NOT x86_64 — the vendor .so is ARM64):

```sh
python3 patch_so.py          # produces a loadable libapTrans_jni.so next to this script
gcc -o decrypt_oracle decrypt_oracle.c bionic_compat.c -ldl \
    -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -rdynamic
gcc -shared -o liblog.so liblog_stub.c          # Android liblog.so stub
mkdir -p lib
ln -s /lib/aarch64-linux-gnu/libc.so.6 lib/libc.so
ln -s /lib/aarch64-linux-gnu/libm.so.6 lib/libm.so
ln -s /lib/aarch64-linux-gnu/libdl.so.2 lib/libdl.so
cp liblog.so lib/
LD_LIBRARY_PATH=./lib ./decrypt_oracle <hex-encoded-ciphertext>
```

`patch_so.py` has a hardcoded `SRC`/`DST` path at the top — edit those to
point at your pulled `.so` and desired output location before running.

`decrypt_oracle.c` as shipped calls
`cs2p2p__P2P_Proprietary_Decrypt` with PSK `"SHIX"` — already proven NOT
to be this device's command-channel cipher (see `docs/protocol.md`), but
kept as a working, tested example of the dlopen-oracle technique. To
chase the REAL blocker (the `e_init`/`e_c_e_b` session key — see
`STATUS.md`), adapt this file to call `e_init`/`e_c_e_b` instead, or
better: attach `gdb` to the running oracle process and single-step the
real call live (this is how the key-structure facts in `docs/protocol.md`
were originally obtained).

## frida live-hook tooling (this is what resolved the blocker — see `STATUS.md`)

Live-hooks the real app on a **rooted phone** to capture the session key
`e_init` receives during a real `hl_p2p_write`, and to prove `e_c_e_b`'s
plaintext↔ciphertext transform. Requires `com.shix.hk365` installed on a
rooted arm64 device.

**Environment (critical):**
- Host: `pip install frida==16.7.19 frida-tools==13.7.1`. **NOT frida 17** —
  v17 removed the built-in `Java` bridge, so raw scripts can't hook
  `System.exit` and the app's anti-frida self-exit can't be defeated.
- Device: matching `frida-server` 16.7.19 arm64, pushed and run under a
  **non-"frida" name** (e.g. `/data/local/tmp/fsx`) to dodge name-based
  detection. Magisk must grant the ADB shell root (Superuser tab → "+").

### `run_hook.py`
Python driver. Spawns (default) or `--attach`es `com.shix.hk365`, loads a
frida script, streams its output for `--seconds`, writes to `--out`.
```sh
python scripts/run_hook.py --script scripts/frida_capture.js --seconds 90 --out capture.log
```
Note: it calls `script.set_log_handler(...)` — on frida 16 `console.log` is
NOT delivered via `on('message')`, so without this the logs come back empty.

### `frida_keepalive.js`
Standalone anti-anti-frida shim: neutralizes native `exit`/`_exit`/`abort`
and Java `System.exit`/`Runtime.exit`/`halt`/`Process.killProcess`. The app
(Pangle-armor packed) self-exits ~2s after launch under instrumentation;
this keeps it alive. Folded into the two capture scripts below.

### `frida_capture.js` — capture the live key
Keepalive + hooks `e_init(ctx,key16,table16)` / `e_c_e_b` / `hl_p2p_write` in
`libapTrans_jni.so`. Tags each `e_init` call `@init` vs `@WRITE`. The `@WRITE`
key is the real session key (differs from `@init`; rotates per session).
Symbols (exported in `.dynsym`): `e_init@0x596b8`, `e_c_e_b@0x597d4`,
`hl_p2p_write@0x4f620`, `hl_encrypt@0x509b0`, `hl_p2p_init@0x4a934`.

### `frida_validate.js` — prove the key is operative
Keepalive + dumps `e_c_e_b`'s real pointer args on entry and exit during live
writes (no reliance on frame magic). Shows the plaintext control JSON going IN
and the wire ciphertext coming OUT of the same buffer, under the captured
`@WRITE` key — direct proof the key is the one actually used.

### `frida_recon.js` / `frida_hl_hook.js`
Earlier helpers: `frida_recon.js` enumerates modules/exports and hooks
`dlopen`/`System.loadLibrary`; `frida_hl_hook.js` was the first-cut hook
(superseded by `frida_capture.js`).
