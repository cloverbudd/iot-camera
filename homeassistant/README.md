# Home Assistant integration

Surfaces the camera in Home Assistant as a live view plus battery/charging
sensors. HA talks to the **Rock 5A bridge** (`192.168.4.29:8088`), not the
camera — the camera has no RTSP/ONVIF/HTTP of its own, and a direct P2P session
would collide with the recorder. See the repo `README.md` "Live view" section
for the endpoints (`/stream`, `/snapshot`, `/status`).

## What you get

- **`sensor.hk365_camera_battery`** — battery percent (`unknown` until the
  camera pushes `notify_bat`), via the package YAML below.
- **`binary_sensor.hk365_camera_charging`** — charging flag, same source.
- **live camera** — added via the UI (see below); MJPEG 640x480 ~10fps.

## Install — sensors (YAML package)

Recommended, as a package. In `configuration.yaml`:

```yaml
homeassistant:
  packages: !include_dir_named packages
```

Then copy `hk365.yaml` to `<config>/packages/hk365.yaml` and restart HA (or
**Developer Tools -> YAML -> Restart**). `<config>` is the directory bind-mounted
into the HA container as `/config` (e.g. `docker inspect` the container, look at
the mount whose Destination is `/config`).

Alternatively, paste the `rest:` block from `hk365.yaml` directly into
`configuration.yaml` (watch for an existing top-level `sensor:`/`rest:` key —
packages avoid that collision).

## Install — camera (UI)

As of HA 2024.x+ the MJPEG IP Camera is a UI integration (YAML `platform: mjpeg`
is removed). Add it in **Settings -> Devices & Services -> + Add Integration ->
"MJPEG IP Camera"**:

- Stream URL (MJPEG): `http://192.168.4.29:8088/stream`
- Still Image URL: `http://192.168.4.29:8088/snapshot`
- leave username/password blank

This is a pure proxy (no ffmpeg / HLS transcode) — the lightest option. If you'd
rather keep it in YAML, use `camera: - platform: ffmpeg` with
`input: http://192.168.4.29:8088/stream` (works, but live view transcodes).

## Load on the Pi

Light. The MJPEG integration **proxies** the stream — it does not invoke HA's
`stream:` component, so there is no ffmpeg transcoding / HLS (the part that
actually loads a Pi). HA only opens the proxy connection while the camera is
being viewed; idle cost is near zero. The still-image thumbnail polls
`/snapshot` occasionally (one small JPEG). All heavy work — the P2P session,
frida tap, H.264 re-encode, 24/7 recording — stays on the Rock 5A.

The one steady (but still modest) cost is leaving the stream on an always-on
wall dashboard, which holds one proxy connection open plus client-side decode.

## Requirements

- The `hk365-recorder` service must be running on the Rock 5A (it serves 8088).
- HA and the Rock on the same trusted LAN — the feed is unauthenticated.
