#!/bin/sh
# Close (force-stop) the HK365 camera app in the redroid container.
#
# Runs on the Rock 5A against the container over networked adb. This only stops
# the app — it does NOT stop the recorder. The recorder runs with --attach, so
# its frida session drops when the app goes away and its resilience loop keeps
# retrying until the app is back (e.g. via start_camera_app.sh). If you want it
# to stop retrying while the app is down, `sudo systemctl stop hk365-recorder`.
#
# Usage:
#   ./stop_camera_app.sh
#   ADB_SERIAL=192.168.4.200:5555 ./stop_camera_app.sh
set -u

ADB="${ADB:-/usr/bin/adb}"
ADB_SERIAL="${ADB_SERIAL:-192.168.4.200:5555}"
PKG="com.shix.hk365"

echo "==> Connecting adb ($ADB_SERIAL)"
"$ADB" connect "$ADB_SERIAL" >/dev/null 2>&1 || true

echo "==> Force-stopping $PKG"
"$ADB" -s "$ADB_SERIAL" shell am force-stop "$PKG"
echo "==> Stopped."
