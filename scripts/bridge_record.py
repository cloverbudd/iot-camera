#!/usr/bin/env python3
"""
bridge_record.py — phone-tethered NAS bridge, host side (with 24/7 supervisor).

The vendor app on the rooted phone establishes the P2P session (relay +
handshake + auth + per-session key + stream). This host spawns it under frida
(scripts/frida_bridge.js), receives the inbound video DRW packets, reassembles
the cleartext MJPEG, and either writes JPEG frames or muxes to MP4 via ffmpeg.

Two modes:
  * Quick test (default): collect a fixed number of frames, then stop.
      python scripts/bridge_record.py --frames 20 --out-dir out_frames
  * 24/7 recorder: run forever, auto-drive the app into live view, write
      timestamped MP4 segments to a NAS mount, and recover from stalls/crashes.
      python scripts/bridge_record.py --forever --segment-time 600 \
          --out-dir "Z:/cam" --adb "C:/path/to/adb.exe"
  (--out-dir may be a mapped drive letter or a UNC path like \\\\nas\\cam.)

De-framer (from scripts/frida_vidprobe.js analysis): strip the 13-byte DRW
header from every channel-1 packet, concatenate, and carve ffd8..ffd9 (JPEG
SOI..EOI). All DRW headers / 55aa15a8 metadata / stray bytes fall BETWEEN
frames and are ignored — no exact header parsing needed. See docs/protocol.md.
"""
import argparse, os, subprocess, sys, threading, time

try:
    import frida
except ImportError:
    sys.exit("frida not installed on host (pip install frida==16.7.19)")

PKG = "com.shix.hk365"
HEADER = 13
SOI = b"\xff\xd8"
EOI = b"\xff\xd9"

# Pixel 3a (1080x2220) UI coordinates for auto-driving into live view.
# Override with --enter-xy / --play-xy if your device differs.
ENTER_APP_XY = (540, 1924)   # "Enter App" button on the permission screen
PLAY_XY = (540, 855)         # play ▶ on the device-list camera thumbnail


class Reassembler:
    def __init__(self):
        self.buf = bytearray()

    def feed(self, payload: bytes):
        self.buf += payload
        out = []
        while True:
            soi = self.buf.find(SOI)
            if soi < 0:
                if len(self.buf) > 4:
                    del self.buf[:-1]
                break
            eoi = self.buf.find(EOI, soi + 2)
            if eoi < 0:
                if soi > 0:
                    del self.buf[:soi]
                if len(self.buf) > 4_000_000:
                    del self.buf[: len(self.buf) - 1_000_000]
                break
            out.append(bytes(self.buf[soi:eoi + 2]))
            del self.buf[:eoi + 2]
        return out


class Recorder:
    """Owns the output sink (ffmpeg segmenter or JPEG files)."""
    def __init__(self, args):
        self.args = args
        self.ff = None
        self.n_frames = 0
        if args.segment_time:
            os.makedirs(args.out_dir, exist_ok=True)
            pattern = os.path.join(args.out_dir, "cam_%Y%m%d_%H%M%S.mp4")
            self.ff = subprocess.Popen(
                ["ffmpeg", "-loglevel", "error", "-y", "-f", "image2pipe",
                 "-framerate", str(args.fps), "-i", "-",
                 "-c:v", "libx264", "-pix_fmt", "yuv420p",
                 "-f", "segment", "-segment_time", str(args.segment_time),
                 "-reset_timestamps", "1", "-strftime", "1", pattern],
                stdin=subprocess.PIPE)
            print(f"[*] recording {args.segment_time}s MP4 segments -> {args.out_dir}")
        elif args.mp4:
            self.ff = subprocess.Popen(
                ["ffmpeg", "-loglevel", "error", "-y", "-f", "image2pipe",
                 "-framerate", str(args.fps), "-i", "-",
                 "-c:v", "libx264", "-pix_fmt", "yuv420p", args.mp4],
                stdin=subprocess.PIPE)
            print(f"[*] recording single MP4 -> {args.mp4}")
        else:
            os.makedirs(args.out_dir, exist_ok=True)
            print(f"[*] writing JPEG frames -> {args.out_dir}/")

    def write(self, jpeg: bytes):
        self.n_frames += 1
        if self.ff:
            try:
                self.ff.stdin.write(jpeg)
            except (BrokenPipeError, OSError):
                pass
        else:
            p = os.path.join(self.args.out_dir, f"frame_{self.n_frames:05d}.jpg")
            with open(p, "wb") as f:
                f.write(jpeg)

    def close(self):
        if self.ff:
            try:
                self.ff.stdin.close(); self.ff.wait(timeout=20)
            except Exception:
                self.ff.kill()


class Bridge:
    def __init__(self, args, recorder):
        self.args = args
        self.rec = recorder
        self.asm = Reassembler()
        self.last_frame = 0.0
        self.pkts = 0

    def _adb(self, *a):
        subprocess.run([self.args.adb, "-d", "shell", *a],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def _tap(self, xy):
        self._adb("input", "tap", str(xy[0]), str(xy[1]))

    def _focus(self):
        """Return the currently focused window line (contains the activity)."""
        try:
            r = subprocess.run([self.args.adb, "-d", "shell", "dumpsys", "window"],
                               capture_output=True, text=True, timeout=10)
            for line in r.stdout.splitlines():
                if "mCurrentFocus" in line:
                    return line.strip()
        except Exception:
            pass
        return ""

    def drive_live_view(self):
        """Get the app into live view, whatever screen it's on right now.

        State-aware (blind fixed taps proved unreliable — repeated mis-taps
        navigated the app out to the launcher/home screen, so no video).
        Reads the focused activity via dumpsys and acts on it:
          * app not in front (home screen / app drawer) -> bring it forward;
          * on PermissionCheckActivity (fresh spawn) -> tap "Enter App";
          * then tap play on the device list (harmless overlay-toggle if we're
            already in live view)."""
        foc = self._focus()
        if PKG not in foc:
            # app backgrounded to home/drawer — bring the existing task forward
            # (LAUNCHER intent fronts the running task; doesn't restart it)
            self._adb("monkey", "-p", PKG, "-c",
                      "android.intent.category.LAUNCHER", "1")
            time.sleep(2)
            foc = self._focus()
        if "PermissionCheckActivity" in foc:
            self._tap(self.args.enter_xy)   # "Enter App" (permission screen)
            time.sleep(3)
        self._tap(self.args.play_xy)        # play on device list / overlay toggle

    def on_message(self, message, data):
        if message.get("type") == "send" and data and message["payload"].get("t") == "v":
            self.pkts += 1
            for jpeg in self.asm.feed(data[HEADER:]):
                self.last_frame = time.time()
                self.rec.write(jpeg)
        elif message.get("type") == "error":
            print("[script error]", message.get("stack") or message.get("description"))

    def run_session(self, device, deadline):
        """One frida session lifecycle. Returns when it should be torn down."""
        print(f"[*] spawning {PKG} ...")
        pid = device.spawn([PKG])
        session = device.attach(pid)
        dead = threading.Event()
        session.on("detached", lambda *_: dead.set())
        with open(os.path.join(os.path.dirname(__file__), "frida_bridge.js"), "r", encoding="utf-8") as f:
            js = f.read()
        script = session.create_script(js)
        script.on("message", self.on_message)
        script.set_log_handler(lambda level, text: print(text))
        script.load()
        device.resume(pid)

        # drive into live view, with a couple of retries
        self.last_frame = time.time()
        for attempt in range(3):
            self.drive_live_view()
            t = time.time()
            while time.time() - t < 8:
                if self.last_frame > t:
                    break
                time.sleep(0.3)
            if self.last_frame > t:
                print("[*] live video flowing.")
                break
            print(f"[!] no video yet (attempt {attempt + 1}/3), re-driving...")

        # monitor loop
        last_redrive = 0.0
        while not dead.is_set():
            if deadline and time.time() > deadline:
                return "deadline"
            if self.args.frames and self.rec.n_frames >= self.args.frames:
                return "frames"
            idle = time.time() - self.last_frame
            if idle > self.args.stall_timeout:
                if idle > self.args.stall_timeout * 3:
                    print(f"[!] stalled {idle:.0f}s — respawning app.")
                    try: self._adb("am", "force-stop", PKG)
                    except Exception: pass
                    try: session.detach()
                    except Exception: pass
                    return "stall"
                if time.time() - last_redrive > self.args.stall_timeout:
                    print(f"[!] no video for {idle:.0f}s — re-driving live view.")
                    self.drive_live_view(); last_redrive = time.time()
            time.sleep(0.5)
        print("[!] frida session detached (app died?).")
        return "detached"


def main():
    default_adb = os.path.expandvars(r"%LOCALAPPDATA%\Android\Sdk\platform-tools\adb.exe")
    ap = argparse.ArgumentParser()
    ap.add_argument("--forever", action="store_true", help="run until Ctrl-C, with crash/stall recovery")
    ap.add_argument("--frames", type=int, default=20, help="quick-test: stop after N frames (ignored with --forever)")
    ap.add_argument("--seconds", type=float, default=90.0, help="max run time (0 = unlimited; implied by --forever)")
    ap.add_argument("--segment-time", type=int, default=0, help="MP4 segment length in seconds (enables NAS segmenting)")
    ap.add_argument("--out-dir", default="out_frames", help="output dir (NAS mount, drive letter, or UNC path)")
    ap.add_argument("--mp4", default=None, help="write ONE mp4 here (quick test)")
    ap.add_argument("--fps", type=int, default=10)
    ap.add_argument("--stall-timeout", type=float, default=8.0, help="seconds without a frame before re-driving live view")
    ap.add_argument("--adb", default=default_adb)
    ap.add_argument("--enter-xy", type=lambda s: tuple(map(int, s.split(","))), default=ENTER_APP_XY)
    ap.add_argument("--play-xy", type=lambda s: tuple(map(int, s.split(","))), default=PLAY_XY)
    args = ap.parse_args()
    if args.forever:
        args.frames = 0
        args.seconds = 0

    # keep the phone screen on while plugged in (video needs the UI foregrounded)
    try:
        subprocess.run([args.adb, "-d", "shell", "svc", "power", "stayon", "true"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass

    recorder = Recorder(args)
    bridge = Bridge(args, recorder)
    deadline = (time.time() + args.seconds) if args.seconds else 0
    print("[*] supervisor starting." + (" (24/7 mode — Ctrl-C to stop)" if args.forever else ""))
    try:
        while True:
            try:
                device = frida.get_usb_device(timeout=10)
                reason = bridge.run_session(device, deadline)
            except frida.ServerNotRunningError:
                print("[!] frida-server not reachable; retrying in 3s."); time.sleep(3); continue
            except Exception as e:
                print(f"[!] session error: {e}; retrying in 3s."); time.sleep(3); continue
            if reason in ("deadline", "frames"):
                break
            if not args.forever:
                break
            print("[*] reconnecting in 2s..."); time.sleep(2)
    except KeyboardInterrupt:
        print("\n[*] stopping (Ctrl-C).")
    finally:
        recorder.close()
        print(f"=== DONE === video pkts={bridge.pkts}  frames written={recorder.n_frames}")
    sys.exit(0 if recorder.n_frames > 0 else 1)


if __name__ == "__main__":
    main()
