#!/bin/sh
# Close the HK365 camera app and keep it down.
#
# The app is spawned and held alive by keepalive_daemon.py under the
# hk365-keepalive systemd service (Restart=always). If you only force-stop the
# app, the daemon's frida session detaches, the daemon exits, and systemd
# respawns a fresh app within ~10s — so a real stop must stop that service.
#
# Stopping the service tears down frida but does NOT kill the already-running
# app (it's past its anti-instrumentation self-exit), so we also force-stop the
# app process afterwards. Order matters: stop the service first, so the
# force-stop can't trigger a respawn.
#
# While stopped, the recorder has no video source — recording pauses until
# start_camera_app.sh.
#
# Needs root for systemctl: uses sudo when not already root (prompts for a
# password if run interactively as a non-root user).
#
# Usage:
#   ./stop_camera_app.sh
#   ADB_SERIAL=192.168.4.200:5555 ./stop_camera_app.sh
set -u

ADB="${ADB:-/usr/bin/adb}"
ADB_SERIAL="${ADB_SERIAL:-192.168.4.200:5555}"
SERVICE="${KEEPALIVE_SERVICE:-hk365-keepalive}"
PKG="com.shix.hk365"

SUDO=""
[ "$(id -u)" -ne 0 ] && SUDO="sudo"

echo "==> Stopping $SERVICE (so it won't respawn the app)"
$SUDO systemctl stop "$SERVICE"

echo "==> Connecting adb ($ADB_SERIAL)"
"$ADB" connect "$ADB_SERIAL" >/dev/null 2>&1 || true

echo "==> Force-stopping $PKG"
"$ADB" -s "$ADB_SERIAL" shell am force-stop "$PKG"
echo "==> Stopped (keepalive disabled; app closed)."
