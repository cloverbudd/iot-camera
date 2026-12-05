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
      timestamped MP4 segments to a NAS mount, prune old footage, and recover
      from stalls/crashes.
      python scripts/bridge_record.py --forever --segment-time 300 \
          --retention-days 7 --out-dir "\\\\192.168.4.96\\harddisk\\hk365cam"
  (--out-dir may be a mapped drive letter or a UNC path like \\\\nas\\cam.)
  NOTE: run from PowerShell, not Git Bash — Git Bash collapses one backslash of
  a \\\\host\\share UNC path, silently writing to a local dir instead. The
  recorder logs the RESOLVED output path at startup so you can confirm.
  Sizing: ~13.5 GB/day of MJPEG (3d ~= 40 GB, 7d ~= 95 GB); --h264 is ~5-8x
  smaller but less tolerant of packet loss.

De-framer (from scripts/frida_vidprobe.js analysis): strip the 13-byte DRW
header from every channel-1 packet, concatenate, and carve ffd8..ffd9 (JPEG
SOI..EOI). All DRW headers / 55aa15a8 metadata / stray bytes fall BETWEEN
frames and are ignored — no exact header parsing needed. See docs/protocol.md.
"""
import argparse, glob, os, subprocess, sys, threading, time

try:
    import frida
except ImportError:
    sys.exit("frida not installed on host (pip install frida==16.7.19)")

PKG = "com.shix.hk365"
HEADER = 13
SOI = b"\xff\xd8"
EOI = b"\xff\xd9"


def prune_old_segments(out_dir, days):
    """Delete cam_*.mp4 segments older than `days` (rolling retention).
    Sized for a NAS disk: ~13.5 GB/day of MJPEG, so e.g. 7 days ~= 95 GB.
    No-op when days <= 0 (keep everything)."""
    if not days or days <= 0:
        return
    cutoff = time.time() - days * 86400
    removed = 0
    for f in glob.glob(os.path.join(out_dir, "cam_*.mp4")):
        try:
            if os.path.getmtime(f) < cutoff:
                os.remove(f); removed += 1
        except OSError:
            pass
    if removed:
        print(f"[*] retention: removed {removed} segment(s) older than {days}d.")

# Pixel 3a (1080x2220) UI coordinates for auto-driving into live view.
# Override with --enter-xy / --play-xy if your device differs.
ENTER_APP_XY = (540, 1945)   # "Enter App" button on the permission screen
PLAY_XY = (540, 858)         # play ▶ on the device-list camera thumbnail

# The app's screens, identified by focused-activity name (dumpsys mCurrentFocus).
# The auto-drive is a state machine over these — see drive_live_view().
PERM_ACT = "PermissionCheckActivity"   # permission gate (fresh launch)
LIST_ACT = "NUIMainActivity"           # device list (tap play here)
LIVE_ACT = "CameraLiveActivity"        # live view (video flowing) — the goal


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
        self.closed = False
        # Source is already MJPEG. By default we COPY it into the container
        # (-c:v copy) rather than re-encode to H.264: re-encoding makes ffmpeg
        # DECODE every JPEG, and frames with minor packet-loss corruption make
        # the mjpeg decoder error out ("Invalid data"), so too few frames
        # decode to ever finalize a segment — zero output. Copy passes frames
        # through untouched; every JPEG is a keyframe, so segment cuts are
        # clean at any frame. 640x480 modest-bitrate MJPEG, so size is fine.
        # --h264 re-encodes instead (smaller files, but less robust to loss).
        if args.h264:
            venc = ["-c:v", "libx264", "-pix_fmt", "yuv420p"]
        else:
            venc = ["-c:v", "copy"]
        # Timestamp each frame by its real ARRIVAL time, not a fixed cadence.
        # The camera delivers variable, bursty fps (~6-8, not a steady 10) and
        # ~2% of frames drop to packet loss. If we assumed "-framerate 10" (CFR)
        # ffmpeg would stamp every frame 0.1s apart regardless of when it really
        # arrived, so playback ran fast/jerky and segment lengths were wrong.
        # -use_wallclock_as_timestamps stamps frames as they're read; passthrough
        # keeps those PTS, so the video plays at true real-time speed (VFR) and
        # --segment-time N means N real seconds. --fps is the fallback cadence
        # only (still used for JPEG-file mode / if wallclock yields nothing).
        in_args = ["-f", "image2pipe", "-use_wallclock_as_timestamps", "1",
                   "-c:v", "mjpeg", "-i", "-"]
        tmode = ["-fps_mode", "passthrough"]
        if args.segment_time:
            os.makedirs(args.out_dir, exist_ok=True)
            pattern = os.path.join(args.out_dir, "cam_%Y%m%d_%H%M%S.mp4")
            self.ff = subprocess.Popen(
                ["ffmpeg", "-loglevel", "error", "-y", *in_args, *venc, *tmode,
                 "-f", "segment", "-segment_time", str(args.segment_time),
                 "-reset_timestamps", "1", "-strftime", "1", pattern],
                stdin=subprocess.PIPE)
            # Show the RESOLVED absolute dir — a half-escaped UNC path (e.g.
            # a single-backslash "\host\share" from a shell that ate the other
            # backslash) silently resolves to a local drive-relative dir, not
            # the NAS. Printing abspath makes that obvious immediately.
            print(f"[*] recording {args.segment_time}s MP4 segments "
                  f"({'h264' if args.h264 else 'mjpeg copy'}) -> "
                  f"{os.path.abspath(args.out_dir)}")
        elif args.mp4:
            self.ff = subprocess.Popen(
                ["ffmpeg", "-loglevel", "error", "-y", *in_args, *venc, *tmode, args.mp4],
                stdin=subprocess.PIPE)
            print(f"[*] recording single MP4 -> {args.mp4}")
        else:
            os.makedirs(args.out_dir, exist_ok=True)
            print(f"[*] writing JPEG frames -> {args.out_dir}/")

    def write(self, jpeg: bytes):
        if self.closed:
            return
        self.n_frames += 1
        if self.ff:
            try:
                self.ff.stdin.write(jpeg)
            except (BrokenPipeError, OSError, ValueError):
                pass
        else:
            p = os.path.join(self.args.out_dir, f"frame_{self.n_frames:05d}.jpg")
            with open(p, "wb") as f:
                f.write(jpeg)

    def close(self):
        self.closed = True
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

    def drive_live_view(self, timeout=30.0):
        """Advance the app to live view from whatever screen it's on, and
        return True once CameraLiveActivity is focused.

        A polling state machine, NOT fixed-schedule taps: on a fresh frida
        spawn the screens appear on their own timeline, so blind taps on a
        timer mis-fired (tapping before the screen was up, which navigated the
        app out to the launcher — then no video). Each pass reads the focused
        activity and takes the one correct action, waiting for the result:
          * live view        -> done;
          * app not in front  -> re-foreground (LAUNCHER fronts the task);
          * permission gate   -> tap "Enter App";
          * device list       -> tap play;
          * unknown (splash/dialog) -> wait.
        A short cooldown after each tap lets the next screen settle before the
        next decision."""
        deadline = time.time() + timeout
        last_tap = 0.0
        while time.time() < deadline:
            foc = self._focus()
            if LIVE_ACT in foc:
                return True
            if time.time() - last_tap < 2.5:
                time.sleep(0.5)           # let the screen settle after a tap
                continue
            if PKG not in foc:
                self._adb("monkey", "-p", PKG, "-c",
                          "android.intent.category.LAUNCHER", "1")
                last_tap = time.time()
            elif PERM_ACT in foc:
                self._tap(self.args.enter_xy)   # "Enter App"
                last_tap = time.time()
            elif LIST_ACT in foc:
                self._tap(self.args.play_xy)    # play on the device list
                last_tap = time.time()
            # else: unknown in-app screen (splash/dialog) — just wait
            time.sleep(0.8)
        return LIVE_ACT in self._focus()

    def on_message(self, message, data):
        if message.get("type") == "send" and data and message["payload"].get("t") == "v":
            self.pkts += 1
            for jpeg in self.asm.feed(data[HEADER:]):
                self.last_frame = time.time()
                self.rec.write(jpeg)
        elif message.get("type") == "error":
            print("[script error]", message.get("stack") or message.get("description"))

    def run_session(self, device, deadline):
        """One frida session lifecycle. Always detaches before returning so no
        video packets arrive after the recorder's ffmpeg pipe is closed."""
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
        try:
            # drive into live view (polling state machine, confirms the
            # CameraLiveActivity), then confirm actual frames start flowing
            self.last_frame = time.time()
            for attempt in range(3):
                reached = self.drive_live_view()
                print(f"[*] live view {'reached' if reached else 'NOT reached'} (attempt {attempt + 1}).")
                t = time.time()
                while time.time() - t < 8:
                    if self.last_frame > t:
                        break
                    time.sleep(0.3)
                if self.last_frame > t:
                    print("[*] live video flowing.")
                    break
                print(f"[!] no frames yet (attempt {attempt + 1}/3), re-driving...")

            # monitor loop
            last_redrive = 0.0
            last_prune = time.time()
            while not dead.is_set():
                if deadline and time.time() > deadline:
                    return "deadline"
                if self.args.frames and self.rec.n_frames >= self.args.frames:
                    return "frames"
                # rolling retention: prune old segments ~hourly
                if self.args.retention_days and time.time() - last_prune > 3600:
                    prune_old_segments(self.args.out_dir, self.args.retention_days)
                    last_prune = time.time()
                idle = time.time() - self.last_frame
                if idle > self.args.stall_timeout:
                    if idle > self.args.stall_timeout * 3:
                        print(f"[!] stalled {idle:.0f}s — respawning app.")
                        try: self._adb("am", "force-stop", PKG)
                        except Exception: pass
                        return "stall"
                    if time.time() - last_redrive > self.args.stall_timeout:
                        print(f"[!] no video for {idle:.0f}s — re-driving live view.")
                        self.drive_live_view(); last_redrive = time.time()
                time.sleep(0.5)
            print("[!] frida session detached (app died?).")
            return "detached"
        finally:
            # stop video delivery BEFORE the caller closes the recorder
            try: script.unload()
            except Exception: pass
            try: session.detach()
            except Exception: pass


def main():
    default_adb = os.path.expandvars(r"%LOCALAPPDATA%\Android\Sdk\platform-tools\adb.exe")
    ap = argparse.ArgumentParser()
    ap.add_argument("--forever", action="store_true", help="run until Ctrl-C, with crash/stall recovery")
    ap.add_argument("--frames", type=int, default=20, help="quick-test: stop after N frames (ignored with --forever)")
    ap.add_argument("--seconds", type=float, default=90.0, help="max run time (0 = unlimited; implied by --forever)")
    ap.add_argument("--segment-time", type=int, default=0, help="MP4 segment length in seconds (enables NAS segmenting)")
    ap.add_argument("--out-dir", default="out_frames", help="output dir (NAS mount, drive letter, or UNC path)")
    ap.add_argument("--mp4", default=None, help="write ONE mp4 here (quick test)")
    ap.add_argument("--fps", type=int, default=10, help="fallback cadence only; real timing comes from frame arrival (wallclock timestamps)")
    ap.add_argument("--h264", action="store_true", help="re-encode to H.264 (smaller, but less robust to packet loss; default copies MJPEG)")
    ap.add_argument("--retention-days", type=int, default=0, help="rolling retention: delete segments older than N days (0 = keep all). ~13.5 GB/day MJPEG, so 7d ~= 95 GB")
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
    if args.retention_days and args.segment_time:
        prune_old_segments(args.out_dir, args.retention_days)
        print(f"[*] retention: keeping ~{args.retention_days} days "
              f"(~{13.5 * args.retention_days:.0f} GB of MJPEG) in {args.out_dir}")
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
