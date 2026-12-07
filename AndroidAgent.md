# Redteam Agent for Android

Native Android check-in agent for `redteam-lab`. It collects bounded device
posture, app inventory and network details, turns risky signals into findings,
queues everything offline, and posts to the lab's authenticated FastAPI
endpoints. No AndroidX, no third-party networking stack, no Google Play
services dependency.

## APKs

Built and copied to:

- `/sdcard/Download/redteam-agent-release.apk` — signed with the local release
  key `android-agent/release.jks`, non-debuggable. Install this one.
- `/sdcard/Download/redteam-agent-debug.apk` — debug-signed, for development.

Rebuild with:

```sh
cd ~/redteam-lab
make agent-apk
```

The build uses Gradle 8.7, AGP 8.2.2 and Android SDK 34 in `/root/android-sdk`.
Because this box is aarch64 while Google's AAPT2 binary is x86_64, the cached
AAPT2 artifact is wrapped through `qemu-x86_64` with a small Debian x86_64
sysroot in `/root/android-sdk/qemu-x86_64-root`. That wrapper lives in the local
Gradle cache and was patched into the cached AAPT2 jar so it survives
re-extraction.

## Starting the lab for a phone

The backend must be reachable from the phone. On a trusted network:

```sh
cd ~/redteam-lab
make token                 # copy this value into the app
make serve-lan             # binds 0.0.0.0:7080, still bearer-token protected
```

Find the address the phone is reachable on with `ip -4 addr show wlan0`; on the
current network it is `10.10.10.119`, so the endpoint is
`http://10.10.10.119:7080`. The backend is currently running on that address.

Prefer an SSH tunnel or HTTPS reverse proxy over exposing plaintext HTTP. The
app refuses plain HTTP to non-loopback hosts unless you tick **Allow plain HTTP
to a non-local host**.

## App setup

1. Install the release APK from Downloads.
2. Open **Redteam Agent**.
3. Set:
   - **Lab endpoint**, e.g. `http://192.168.1.10:7080` (include the scheme).
   - **Bearer token** from `make token`.
   - **Device id** (generated automatically; regenerate if you want a new identity).
   - **Interval** in minutes. Android JobScheduler enforces a 15-minute floor.
   - **Engagement id** if findings should attach to an active engagement.
4. Grant permissions when asked:
   - Location: read Wi-Fi SSID/BSSID.
   - Phone: optional cellular operator/SIM details.
   - Notifications (Android 13+): check-in status.
5. Tap **Test** to check `/health`, then **Sync now**.

Buttons:

- **Save** — persist configuration only.
- **Test** — unauthenticated `/health` reachability check.
- **Sync now** — collect, queue, and attempt delivery immediately.
- **Start checks** — enable scheduled periodic check-ins and run one now. It
  deliberately does not start a foreground service; Android 14 background-start
  rules made that unreliable.
- **Stop** — cancel the job.
- **Export last payload** — copy the last check-in JSON to app-private Documents.

## What it collects

`POST /android/checkin` receives:

- `device_id`, `meta`, `apps`, `root`, `emulator`.
- **meta**: build fingerprint, brand/model/product, SDK, security patch and
  age, locale/timezone, uptime, battery, storage, memory, network transports,
  local IPs, Wi-Fi SSID/BSSID/RSSI, cellular operator, screen-lock state, ADB /
  developer options / unknown sources, active device admins, hardware features,
  debugger state.
- **apps**: package, label, version, installer, system flag, debuggable flag,
  target SDK, install/update times and requested permissions. Capped at 300.
- **root**: known `su` paths, `su`/`busybox` in PATH, known root-management
  packages, `ro.debuggable`, `ro.secure`, SELinux state, test-key builds,
  Magisk mounts, Frida server path.
- **emulator**: AVD fingerprints, goldfish/ranchu hardware, QEMU property and
  common Android-emulator vendor strings.

`POST /android/result` receives generated findings:

- `root-signal`
- `exposed-debug-port`
- `insecure-settings`
- `missing-screen-lock`
- `drift` (old patch or test-key build)
- `emulator-signal`

Each finding has `severity`, `kind`, `target`, `evidence` and `raw`, and is
ingested by `androidplug` into the same SQLite store as scanner findings.

## Reliability

- Payloads are written to an app-private outbox **before** any network call.
- Failed posts are retried with bounded attempts (max 20) and the queue is
  capped at 100 items.
- `SyncJobService` runs periodic work; `BootReceiver` re-arms the schedule.
- Scheduled work runs through `JobScheduler`; the app does not rely on a
  foreground service staying alive.
- Version 0.1.3 installs an uncaught-exception handler. If the app dies, it
  writes `redteam-crash-<time>.txt` into **Downloads** (and app-private
  Documents), then posts a notification. Share that file if it still crashes.

## Check that it worked

```sh
cd ~/redteam-lab
TOKEN=$(make token)
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7080/android/devices
make export-json
```

The device should appear with populated `meta`, `root_signals`,
`emulator_signals` and `app_list`. Its findings appear in exports and in the
OWL topology map when an engagement id is set.

## Limits / field notes

- This is an authorized-lab agent, not spyware. No accessibility service,
  screenshots, keylogging, microphone/camera capture, SMS/contacts reading,
  account tokens or covert persistence.
- App inventory may be incomplete without `QUERY_ALL_PACKAGES`; sideloading
  grants it, Play publishing would require a justification declaration.
- Root checks are heuristic and can produce false positives on custom ROMs.
- Plain HTTP exposes the bearer token. Use HTTPS/tunnel for real field work.
- The release key is local to this phone. If you reinstall or lose
  `release.jks`, Android will treat the APK as a different app.
- JobScheduler intervals are approximate and cannot reliably go below 15
  minutes on modern Android.
