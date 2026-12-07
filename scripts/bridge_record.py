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

De-framer: the camera's UDP stream reorders ~8% of packets and loses <1% (so a
naive arrival-order concatenate corrupts ~20% of multi-packet frames — green
bottoms). We use the DRW sequence number (bytes 1..2, shared by control ch0 +
video ch1) to REORDER packets back into sequence (Reorderer), then carve
ffd8..ffd9 and drop any frame that spans a genuine loss or lost its own EOI
(Deframer). This recovers the reordered frames; only true-loss frames are
dropped (~2%). Strip the 13-byte DRW header per packet. See docs/protocol.md.
"""
import argparse, glob, http.server, io, json, os, signal, subprocess, sys, threading, time
from collections import deque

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


class FrameHub:
    """Holds the latest live JPEG and notifies waiting HTTP clients.

    The recorder taps ONE camera session; this fans those frames out to any
    number of browser/phone viewers over HTTP, so viewers never open their own
    camera session (which is what triggers the camera's "Device occupied"
    limit). publish() is called from the frida callback thread (fast: store +
    notify); each client thread blocks in wait_next() until a newer frame.
    """
    def __init__(self):
        self.cond = threading.Condition()
        self.frame = None
        self.seq = 0
        # Latest battery reading, tapped from the app's decrypted control-channel
        # notify_bat (cmd 715). None until the first push arrives.
        self.battery = None       # percent (int)
        self.bat_status = None    # raw batstatus field (0 = discharging)
        self.battery_ts = 0.0     # wallclock of last update

    def publish(self, jpeg):
        with self.cond:
            self.frame = jpeg
            self.seq += 1
            self.cond.notify_all()

    def set_battery(self, value, status):
        with self.cond:
            if value is not None:
                self.battery = value
            self.bat_status = status
            self.battery_ts = time.time()

    def wait_next(self, last_seq, timeout=5.0):
        with self.cond:
            if self.seq == last_seq:
                self.cond.wait(timeout)
            return self.seq, self.frame


_INDEX_HTML = (
    b"<!doctype html><html><head><meta charset=utf-8>"
    b"<meta name=viewport content='width=device-width,initial-scale=1'>"
    b"<title>HK365 live</title>"
    b"<style>html,body{margin:0;background:#000;height:100%}"
    b"img{width:100%;height:100%;object-fit:contain;display:block}"
    b"#bat{position:fixed;top:10px;right:12px;font:600 15px/1.4 system-ui,sans-serif;"
    b"color:#fff;background:rgba(0,0,0,.55);padding:4px 10px;border-radius:14px;"
    b"display:none}</style>"
    b"</head><body><img src='/stream' alt='live'>"
    b"<div id=bat></div>"
    b"<script>"
    b"async function u(){try{let r=await fetch('/status',{cache:'no-store'});"
    b"let s=await r.json();let e=document.getElementById('bat');"
    b"if(s.battery==null){e.style.display='none';return;}"
    b"let ch=s.charging?' \\u26a1':'';"
    b"e.textContent='\\uD83D\\uDD0B '+s.battery+'%'+ch;e.style.display='block';"
    b"}catch(x){}}u();setInterval(u,10000);"
    b"</script></body></html>"
)

# Stream-only viewer: no /status fetch, no battery badge — safe to expose to a
# guest (e.g. behind Cloudflare Access / basic auth) without leaking telemetry.
_VIEW_HTML = (
    b"<!doctype html><html><head><meta charset=utf-8>"
    b"<meta name=viewport content='width=device-width,initial-scale=1'>"
    b"<title>Live camera</title>"
    b"<style>html,body{margin:0;background:#000;height:100%}"
    b"img{width:100%;height:100%;object-fit:contain;display:block}</style>"
    b"</head><body><img src='/stream' alt='live'></body></html>"
)


def _make_http_handler(hub):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, *a):
            pass  # keep the journal quiet

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(_INDEX_HTML)))
                self.end_headers()
                self.wfile.write(_INDEX_HTML)
                return
            if path in ("/view", "/view.html"):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(_VIEW_HTML)))
                self.end_headers()
                self.wfile.write(_VIEW_HTML)
                return
            if path == "/status":
                with hub.cond:
                    bat, st, ts = hub.battery, hub.bat_status, hub.battery_ts
                body = json.dumps({
                    "battery": bat,
                    "status": st,
                    # batstatus != 0 means charging/charged on this firmware
                    "charging": (st is not None and st != 0),
                    "age_sec": round(time.time() - ts, 1) if ts else None,
                }).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                self.wfile.write(body)
                return
            if path == "/snapshot":
                _seq, frame = hub.wait_next(0, timeout=5.0)
                if not frame:
                    self.send_error(503, "no frame yet")
                    return
                self.send_response(200)
                self.send_header("Content-Type", "image/jpeg")
                self.send_header("Content-Length", str(len(frame)))
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                self.wfile.write(frame)
                return
            if path == "/stream":
                self.send_response(200)
                self.send_header("Cache-Control", "no-cache, private")
                self.send_header("Pragma", "no-cache")
                self.send_header("Content-Type",
                                 "multipart/x-mixed-replace; boundary=frame")
                self.end_headers()
                last = 0
                try:
                    while True:
                        last, frame = hub.wait_next(last)
                        if not frame:
                            continue
                        self.wfile.write(b"--frame\r\nContent-Type: image/jpeg\r\n")
                        self.wfile.write(
                            ("Content-Length: %d\r\n\r\n" % len(frame)).encode())
                        self.wfile.write(frame)
                        self.wfile.write(b"\r\n")
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return  # client went away
            else:
                self.send_error(404)

    return Handler


def start_http_server(hub, port):
    httpd = http.server.ThreadingHTTPServer(("0.0.0.0", port), _make_http_handler(hub))
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


class Reorderer:
    """Put the camera's UDP packets back into sequence order.

    The camera reorders ~8% of packets and loses <1% (measured live). Each DRW
    packet carries a 2-byte sequence number shared by the control (0) and video
    (1) channels. We buffer packets and release them strictly in seq order, so a
    frame's bytes are reassembled correctly even when they arrived scrambled.

    Emits a list of events in order:
      * ('data', pkt)  — a video packet's raw bytes, now in sequence;
      * ('loss',)      — the expected seq never arrived within `window` packets,
                         i.e. a genuine drop; the de-framer taints the frame
                         currently spanning it.
    Control packets occupy a seq but produce no event (they just keep the
    counter continuous so a control packet isn't mistaken for a lost video one).
    """
    def __init__(self, window=96):
        self.store = {}          # seq -> ('v', pkt) | ('c', None)
        self.expected = None     # next seq to release (u16)
        self.window = window

    def push(self, seq, kind, pkt):
        if self.expected is not None:
            # drop stale packets already behind the release point (late dup/reorder)
            if ((seq - self.expected) & 0xFFFF) >= 0x8000:
                return []
        else:
            self.expected = seq
        self.store[seq] = (kind, pkt)
        out = []
        while True:
            if self.expected in self.store:
                k, p = self.store.pop(self.expected)
                if k == 'v':
                    out.append(('data', p))
                self.expected = (self.expected + 1) & 0xFFFF
            elif len(self.store) > self.window:
                # the gap at `expected` is too old to still be in flight — a real
                # loss. Skip it (taint the current frame) and keep draining.
                out.append(('loss',))
                self.expected = (self.expected + 1) & 0xFFFF
            else:
                break
        return out


class Deframer:
    """Carve JPEG frames (ffd8..ffd9) from the in-order payload stream, dropping
    any frame that spans a loss or whose own EOI went missing.

    Fed per-packet payloads (DRW header already stripped) and loss markers:
      * on_data(payload) -> list of complete, clean JPEG frames;
      * on_loss()        -> taints the in-progress frame so it's dropped.
    A frame is dropped if (a) a loss occurred between its SOI and EOI, or (b) a
    new SOI appears before this frame's EOI (its tail was lost, so it ran into
    the next frame) — in which case we restart cleanly at the inner SOI.
    """
    MAXFRAME = 300_000

    def __init__(self):
        self.frame = bytearray()
        self.inframe = False
        self.dirty = False
        self.scan = 2            # where to resume the EOI search within frame

    def reset(self):
        self.frame = bytearray(); self.inframe = False
        self.dirty = False; self.scan = 2

    def on_loss(self):
        if self.inframe:
            self.dirty = True
        return []

    def _start(self, data, i):
        self.frame = bytearray(data[i:]); self.inframe = True
        self.dirty = False; self.scan = 2

    def on_data(self, payload):
        out = []
        if not self.inframe:
            i = payload.find(SOI)
            if i < 0:
                return out
            self._start(payload, i)
        else:
            self.frame += payload
        while True:
            if len(self.frame) > self.MAXFRAME:
                self.reset(); break
            eoi = self.frame.find(EOI, max(self.scan, 2))
            if eoi < 0:
                self.scan = max(len(self.frame) - 1, 2)
                break
            inner = self.frame.find(SOI, 2)
            if 0 <= inner < eoi:
                # this frame's EOI was lost; it ran into the next frame's SOI.
                del self.frame[:inner]
                self.dirty = False; self.scan = 2
                continue
            if not self.dirty:
                out.append(bytes(self.frame[:eoi + 2]))
            rest = bytes(self.frame[eoi + 2:])
            self.reset()
            j = rest.find(SOI)
            if j >= 0:
                self._start(rest, j)
                continue
            break
        return out


class Recorder:
    """Owns the output sink (ffmpeg segmenter or JPEG files)."""
    def __init__(self, args):
        self.args = args
        self.ff = None
        self.ff_cmd = None       # built here, spawned lazily on first frame
        self.n_frames = 0
        self.closed = False
        # Source is already MJPEG. By default we COPY it into the container
        # (-c:v copy) rather than re-encode to H.264: re-encoding makes ffmpeg
        # DECODE every JPEG, and frames with minor packet-loss corruption make
        # the mjpeg decoder error out ("Invalid data"), so too few frames
        # decode to ever finalize a segment — zero output. Copy passes frames
        # through untouched; every JPEG is a keyframe, so segment cuts are
        # THIS CAMERA'S MJPEG NEEDS CONTINUOUS DECODER CONTEXT. A frame decoded
        # cold renders GREEN until the mjpeg decoder warms up over the stream —
        # even though every frame carries its own DQT/SOF/DHT (confirmed: known-
        # good frames decode 100% green in isolation, fine in-stream). With
        # -c:v copy each .mp4 segment is an INDEPENDENT mjpeg stream, so a player
        # cold-decodes each segment and its first ~0.3-2s render green. So for
        # segmented recording we RE-ENCODE to H.264: ffmpeg decodes the continuous
        # (warm) stream and writes H.264 with real IDR keyframes, so every segment
        # decodes cleanly from frame 0. We drop loss/reorder-corrupted frames
        # upstream (Reorderer/Deframer), so the stream fed to the encoder is
        # already clean — the old "h264 is fragile to packet loss" caveat no longer
        # applies. --no-h264 falls back to raw MJPEG copy (less CPU, but
        # reintroduces the per-segment cold-decode green). Single-file --mp4 mode
        # can safely copy: it's one continuous stream, no cold segment starts.
        if args.h264:
            # FIXED GOP so a corrupt source frame can't propagate: this camera's
            # stream has occasional single-frame entropy glitches (small
            # horizontal bands) during poor wifi reception, inherent to its link
            # and NOT something we introduce (reconstruction is byte-perfect;
            # clean reception records clean). With x264's default ~250-frame GOP
            # such a glitch is pulled into the reference and SMEARS forward for
            # many seconds. --keyframe-sec sets the interval; the DEFAULT (0) is
            # ALL-INTRA (every frame a keyframe), so an isolated glitch is a
            # single ~100ms flash instead of a lingering band. All-intra also
            # means each segment decodes warm from frame 0 (no cold-start green).
            # Cost: ~30-35% larger files than a 1s GOP.
            kf = 1 if args.keyframe_sec <= 0 else max(1, int(round(args.keyframe_sec * args.fps)))
            venc = ["-c:v", "libx264", "-preset", "veryfast", "-pix_fmt", "yuv420p",
                    "-crf", "23", "-g", str(kf), "-keyint_min", str(kf),
                    "-sc_threshold", "0"]
        else:
            venc = ["-c:v", "copy"]
        # Real-time VFR via wallclock timestamps (so --segment-time N == N real
        # seconds). The reorder buffer releases frames in BURSTS, which can share a
        # wallclock timestamp; -fps_mode vfr drops frames whose PTS is <= the
        # previous one, keeping timestamps strictly monotonic into the muxer.
        in_args = ["-f", "image2pipe", "-use_wallclock_as_timestamps", "1",
                   "-c:v", "mjpeg", "-i", "-"]
        tmode = ["-fps_mode", "vfr"]
        if args.segment_time:
            os.makedirs(args.out_dir, exist_ok=True)
            pattern = os.path.join(args.out_dir, "cam_%Y%m%d_%H%M%S.mp4")
            seg_opts = ["-f", "segment", "-segment_time", str(args.segment_time),
                        "-reset_timestamps", "1", "-strftime", "1"]
            if args.h264:
                # force an IDR keyframe exactly at each segment boundary so every
                # segment starts self-decodable AND is the requested length
                seg_opts = ["-force_key_frames",
                            f"expr:gte(t,n_forced*{args.segment_time})"] + seg_opts
            self.ff_cmd = ["ffmpeg", "-loglevel", "error", "-y", *in_args, *venc,
                           *tmode, *seg_opts, pattern]
            # Show the RESOLVED absolute dir — a half-escaped UNC path (e.g.
            # a single-backslash "\host\share" from a shell that ate the other
            # backslash) silently resolves to a local drive-relative dir, not
            # the NAS. Printing abspath makes that obvious immediately.
            print(f"[*] recording {args.segment_time}s MP4 segments "
                  f"({'h264' if args.h264 else 'mjpeg copy'}) -> "
                  f"{os.path.abspath(args.out_dir)}")
        elif args.mp4:
            self.ff_cmd = ["ffmpeg", "-loglevel", "error", "-y", *in_args, *venc,
                           *tmode, args.mp4]
            print(f"[*] recording single MP4 -> {args.mp4}")
        else:
            os.makedirs(args.out_dir, exist_ok=True)
            print(f"[*] writing JPEG frames -> {args.out_dir}/")

    def _spawn(self):
        self.ff = subprocess.Popen(self.ff_cmd, stdin=subprocess.PIPE)

    def write(self, jpeg: bytes):
        if self.closed:
            return
        self.n_frames += 1
        if self.ff_cmd:
            # Spawn ffmpeg lazily on the first real frame, and RESPAWN if it has
            # died. This is what keeps a camera outage calm: with no frames,
            # ffmpeg is never running, so it can't error out with "Output file
            # does not contain any stream" and take the process down with it.
            # When the camera returns, the next frame starts a fresh ffmpeg
            # (new timestamped segment).
            if self.ff is None or self.ff.poll() is not None:
                self._spawn()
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


def _make_gray_decoder(width, height):
    """Return (decode(jpeg_bytes)->2D uint8 gray array | None, numpy_module).

    Prefers OpenCV (fast C decode), falls back to Pillow. Both only needed in
    --mode motion; continuous recording imports neither.
    """
    try:
        import cv2
        import numpy as np

        def dec(buf):
            arr = np.frombuffer(buf, np.uint8)
            img = cv2.imdecode(arr, cv2.IMREAD_GRAYSCALE)
            if img is None:
                return None
            return cv2.resize(img, (width, height), interpolation=cv2.INTER_AREA)

        return dec, np
    except ImportError:
        pass
    try:
        from PIL import Image
        import numpy as np

        def dec(buf):
            try:
                im = Image.open(io.BytesIO(buf)).convert("L").resize((width, height))
            except Exception:
                return None
            return np.asarray(im)

        return dec, np
    except ImportError:
        sys.exit("motion mode needs numpy + (opencv-python-headless OR Pillow): "
                 "pip3 install numpy pillow")


class MotionGate:
    """Frame-difference motion detector over downscaled grayscale frames.

    Each frame is decoded, shrunk (default 160x120) and compared to the
    previous one; pixels whose |delta| exceeds `threshold` are 'changed'. If
    the changed fraction of the frame is >= `area`, it's motion. Downscaling
    both speeds this up and suppresses sensor noise / the tiny OSD timestamp
    (too few pixels to cross `area`). `prev` updates every frame, so slow
    global drift (gradual lighting, IR day/night fade) does not trigger.
    """
    def __init__(self, decode, np, threshold=25, area=0.02):
        self.decode = decode
        self.np = np
        self.threshold = threshold
        self.area = area
        self.prev = None

    def is_motion(self, jpeg: bytes) -> bool:
        g = self.decode(jpeg)
        if g is None:
            return False
        if self.prev is None or self.prev.shape != g.shape:
            self.prev = g
            return False
        d = self.np.abs(g.astype(self.np.int16) - self.prev.astype(self.np.int16))
        self.prev = g
        changed = int((d > self.threshold).sum())
        return (changed / g.size) >= self.area


class MotionRecorder:
    """Motion-gated sink: writes one MP4 clip per motion event, with pre-roll
    (frames from just BEFORE the trigger) and post-roll (keep rolling a few
    seconds after motion stops so brief pauses don't split one event).

    Same interface as Recorder (.write(jpeg) / .close()), so Bridge is unaware
    of the mode. Each clip is an independent H.264 re-encode fed at a fixed
    input framerate (not wallclock): the pre-roll is flushed in a burst at clip
    start, so wallclock timestamps would collapse to one PTS — a constant input
    rate gives correct sequential timing instead. NOTE: because each clip
    restarts ffmpeg's mjpeg decoder cold, this camera's frames render green for
    ~1-2s at the very start (same context quirk as continuous mode); the
    pre-roll buffer absorbs it, so size --motion-preroll a bit longer than the
    lead-in you actually want to keep.
    """
    def __init__(self, args):
        self.args = args
        decode, np = _make_gray_decoder(args.motion_w, args.motion_h)
        self.gate = MotionGate(decode, np, args.motion_threshold, args.motion_area)
        self.preroll = deque()        # (ts, jpeg) within the last preroll seconds
        self.ff = None
        self.clip_path = None
        self.rec_until = 0.0
        self.n_frames = 0             # frames seen (supervisor uses this)
        self.n_clips = 0
        self.closed = False
        os.makedirs(args.out_dir, exist_ok=True)
        print(f"[*] MOTION mode -> {os.path.abspath(args.out_dir)} "
              f"(preroll {args.motion_preroll:g}s, postroll {args.motion_postroll:g}s, "
              f"thr {args.motion_threshold}, area {args.motion_area:g})")

    def _raw_write(self, jpeg):
        if self.ff:
            try:
                self.ff.stdin.write(jpeg)
            except (BrokenPipeError, OSError, ValueError):
                pass

    def _open_clip(self, now):
        name = time.strftime("cam_%Y%m%d_%H%M%S_motion.mp4", time.localtime(now))
        self.clip_path = os.path.join(self.args.out_dir, name)
        in_args = ["-f", "image2pipe", "-framerate", str(self.args.fps),
                   "-c:v", "mjpeg", "-i", "-"]
        kf = 1 if self.args.keyframe_sec <= 0 else max(1, int(round(self.args.keyframe_sec * self.args.fps)))
        venc = ["-c:v", "libx264", "-preset", "veryfast", "-pix_fmt", "yuv420p",
                "-crf", "23", "-g", str(kf), "-keyint_min", str(kf), "-sc_threshold", "0"]
        self.ff = subprocess.Popen(
            ["ffmpeg", "-loglevel", "error", "-y", *in_args, *venc, self.clip_path],
            stdin=subprocess.PIPE)
        self.n_clips += 1
        print(f"[*] motion START -> {name}")
        for _ts, jp in self.preroll:   # pre-roll (includes the triggering frame)
            self._raw_write(jp)

    def _close_clip(self):
        if self.ff:
            try:
                self.ff.stdin.close(); self.ff.wait(timeout=20)
            except Exception:
                self.ff.kill()
            print(f"[*] motion STOP  -> {os.path.basename(self.clip_path)}")
        self.ff = None
        self.clip_path = None

    def write(self, jpeg: bytes):
        if self.closed:
            return
        self.n_frames += 1
        now = time.time()
        self.preroll.append((now, jpeg))
        cutoff = now - self.args.motion_preroll
        while self.preroll and self.preroll[0][0] < cutoff:
            self.preroll.popleft()
        moving = self.gate.is_motion(jpeg)
        if moving:
            self.rec_until = now + self.args.motion_postroll
            if self.ff is None:
                self._open_clip(now)    # flushes pre-roll (incl. this frame)
                return
        if self.ff is not None:
            if moving or now <= self.rec_until:
                self._raw_write(jpeg)   # active motion or within post-roll
            else:
                self._close_clip()

    def close(self):
        self.closed = True
        self._close_clip()


class Bridge:
    def __init__(self, args, recorder):
        self.args = args
        self.rec = recorder
        self.reorder = Reorderer()
        self.deframer = Deframer()
        self.last_frame = 0.0
        self.pkts = 0
        self.hub = None          # optional FrameHub for the live HTTP feed

    def _target(self):
        # -s <serial> for a networked device (e.g. redroid 192.168.4.200:5555),
        # else -d for the single local USB device (the old phone setup).
        return ["-s", self.args.adb_serial] if self.args.adb_serial else ["-d"]

    def _adb(self, *a):
        subprocess.run([self.args.adb, *self._target(), "shell", *a],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def _tap(self, xy):
        self._adb("input", "tap", str(xy[0]), str(xy[1]))

    def _focus(self):
        """Return the currently focused window line (contains the activity)."""
        try:
            r = subprocess.run([self.args.adb, *self._target(), "shell", "dumpsys", "window"],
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

    def _emit(self, events):
        for ev in events:
            if ev[0] == 'data':
                for jpeg in self.deframer.on_data(self._payload(ev[1])):
                    self.last_frame = time.time()
                    self.rec.write(jpeg)
                    if self.hub is not None:
                        self.hub.publish(jpeg)   # fan out to live HTTP viewers
            else:  # ('loss',)
                self.deframer.on_loss()

    @staticmethod
    def _payload(pkt):
        """Strip the DRW header and return just the JPEG-stream bytes.

        The camera splits each frame into sub-blocks of up to 4 fragments;
        byte[10] is the fragment index within the sub-block. The FIRST fragment
        of every sub-block (index 0) carries an extra 0x00 pad byte after the
        13-byte header, before its payload (for the frame's very first fragment
        that pad sits right before the SOI). If we don't skip it on every
        sub-block, that stray 0x00 lands in the middle of the JPEG entropy
        stream and desyncs it until the next restart marker — a horizontal band.
        So skip 14 bytes when byte[10] == 0, else 13.
        """
        if len(pkt) > HEADER and pkt[10] == 0:
            return pkt[HEADER + 1:]
        return pkt[HEADER:]

    def on_message(self, message, data):
        if message.get("type") == "send":
            p = message["payload"]
            t = p.get("t")
            if t == "v" and data is not None:
                self.pkts += 1
                self._emit(self.reorder.push(p["seq"], 'v', data))
            elif t == "c":
                self._emit(self.reorder.push(p["seq"], 'c', None))
            elif t == "bat":
                # battery notify (cmd 715) tapped from the app's decrypted
                # control channel by frida_bridge.js; surface on the live page.
                if self.hub is not None:
                    self.hub.set_battery(p.get("value"), p.get("status"))
        elif message.get("type") == "error":
            print("[script error]", message.get("stack") or message.get("description"))

    def _pidof(self):
        try:
            r = subprocess.run([self.args.adb, *self._target(), "shell", "pidof", PKG],
                               capture_output=True, text=True, timeout=10)
            s = r.stdout.strip()
            return int(s.split()[0]) if s else None
        except Exception:
            return None

    def run_session(self, device, deadline):
        """One frida session lifecycle. Always detaches before returning so no
        video packets arrive after the recorder's ffmpeg pipe is closed.

        Two acquisition modes:
          * spawn (default): frida spawns the app and keeps it alive itself.
          * --attach: attach to the already-running app (held alive by a
            separate keepalive process/service). This is the robust path for the
            redroid appliance — a freshly spawned app can land in a stale 'device
            offline' state, whereas the keepalive-held app reliably streams.
        """
        # fresh sequence state per session (a reconnect restarts the seq counter)
        self.reorder = Reorderer()
        self.deframer = Deframer()
        if self.args.attach:
            pid = self._pidof()
            if not pid:
                print("[!] app not running yet (waiting for keepalive to spawn it).")
                time.sleep(3)
                return "stall"
            print(f"[*] attaching to running {PKG} pid {pid} ...")
            session = device.attach(pid)
        else:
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
        if not self.args.attach:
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
    ap.add_argument("--keyframe-sec", type=float, default=0.0, help="H.264 keyframe interval in seconds; 0 (default) = all-intra (every frame a keyframe) so a source glitch can't smear forward and segments decode warm from frame 0")
    ap.add_argument("--http-port", type=int, default=0,
                    help="serve a live MJPEG feed on this port (0 = off); view at http://<host>:<port>/ — lets phones watch without opening their own camera session")
    ap.add_argument("--mode", choices=["continuous", "motion"], default="continuous",
                    help="continuous = 24/7 segmented recording (default); motion = record one clip per motion event (pre/post-roll)")
    ap.add_argument("--motion-threshold", type=int, default=25, help="motion: per-pixel gray delta that counts as 'changed' (0-255; higher = less sensitive)")
    ap.add_argument("--motion-area", type=float, default=0.02, help="motion: fraction of changed pixels needed to trigger (0-1; higher = less sensitive)")
    ap.add_argument("--motion-preroll", type=float, default=4.0, help="motion: seconds of footage kept from BEFORE the trigger")
    ap.add_argument("--motion-postroll", type=float, default=6.0, help="motion: seconds to keep recording AFTER motion stops")
    ap.add_argument("--motion-w", type=int, default=160, help="motion: detector downscale width")
    ap.add_argument("--motion-h", type=int, default=120, help="motion: detector downscale height")
    ap.add_argument("--retention-days", type=int, default=0, help="rolling retention: delete segments older than N days (0 = keep all). ~13.5 GB/day MJPEG, so 7d ~= 95 GB")
    ap.add_argument("--stall-timeout", type=float, default=8.0, help="seconds without a frame before re-driving live view")
    ap.add_argument("--adb", default=default_adb)
    ap.add_argument("--frida-dev", default=None, help="frida device id (e.g. 192.168.4.200:5555 for a networked adb device); default uses the USB device")
    ap.add_argument("--adb-serial", default=None, help="adb -s serial (e.g. 192.168.4.200:5555); default uses -d (single USB device)")
    ap.add_argument("--attach", action="store_true", help="attach to the already-running app (held alive by a separate keepalive) instead of spawning it; the robust path on the redroid appliance")
    ap.add_argument("--enter-xy", type=lambda s: tuple(map(int, s.split(","))), default=ENTER_APP_XY)
    ap.add_argument("--play-xy", type=lambda s: tuple(map(int, s.split(","))), default=PLAY_XY)
    args = ap.parse_args()
    if args.forever:
        args.frames = 0
        args.seconds = 0

    # keep the screen on while plugged in (video needs the UI foregrounded)
    _sel = ["-s", args.adb_serial] if args.adb_serial else ["-d"]
    try:
        subprocess.run([args.adb, *_sel, "shell", "svc", "power", "stayon", "true"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass

    recorder = MotionRecorder(args) if args.mode == "motion" else Recorder(args)
    bridge = Bridge(args, recorder)
    if args.http_port:
        bridge.hub = FrameHub()
        try:
            start_http_server(bridge.hub, args.http_port)
            print(f"[*] live MJPEG feed on http://0.0.0.0:{args.http_port}/ "
                  f"(stream: /stream, snapshot: /snapshot)")
        except OSError as e:
            print(f"[!] could not start HTTP feed on :{args.http_port}: {e}")
            bridge.hub = None
    if args.retention_days and (args.segment_time or args.mode == "motion"):
        prune_old_segments(args.out_dir, args.retention_days)
        print(f"[*] retention: keeping ~{args.retention_days} days "
              f"(~{13.5 * args.retention_days:.0f} GB of MJPEG) in {args.out_dir}")
    deadline = (time.time() + args.seconds) if args.seconds else 0

    # systemd sends SIGTERM on stop/restart. Turn it into KeyboardInterrupt so
    # the shutdown path below runs recorder.close() — flushing ffmpeg's stdin
    # and writing the MP4 trailer. Without this, a restart SIGKILLs ffmpeg
    # mid-write: continuous segments lose their trailer ("Immediate exit
    # requested") and an in-progress motion clip is lost entirely (never
    # committed to the NAS).
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))

    print("[*] supervisor starting." + (" (24/7 mode — Ctrl-C to stop)" if args.forever else ""))
    try:
        while True:
            try:
                if args.frida_dev:
                    device = frida.get_device(args.frida_dev, timeout=10)
                else:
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
    # In --forever mode a session with no frames just means the camera was
    # offline — not a failure. Exit 0 so systemd doesn't flag FAILURE (and trip
    # the start-limit) on every reconnect attempt during an outage.
    sys.exit(0 if (args.forever or recorder.n_frames > 0) else 1)


if __name__ == "__main__":
    main()
