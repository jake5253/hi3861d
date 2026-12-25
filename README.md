# netlink-util: Hi3861L Netlink Control & Keepalive Daemon (`hi3861d` & `hi3861ctl`)

This directory contains the userspace utilities for the ANRAN C2 (Ingenic T31 + Hi3861L):
- **`hi3861d`**: The background daemon that communicates with the Hi3861L over Netlink (protocol 28 via `pps_devlink.ko` or the in-tree driver) to satisfy the 180 s hardware inactivity timeout, monitor connection state, and handle device events.
- **`hi3861ctl`**: The companion CLI control tool that communicates with the running `hi3861d` daemon via a UNIX domain socket (`/var/run/hi3861d.sock` or `/tmp/hi3861d.sock`) to push new Wi-Fi credentials, trigger configuration reloads, or query status on-the-fly **without restarting the daemon**.

---

## Why Avoid Restarting the Daemon?

1. **Watchdog Inactivity Reset (180 s):** The Hi3861L cuts power / resets the T31 if both the 1 Hz heartbeat and 3 s status poll stop. Keeping `hi3861d` running continuously guarantees the keepalive stream is never interrupted.
2. **Netlink Port Exclusivity (`EADDRINUSE`):** Netlink port ID `1100` (`nl_pid=1100`) can only be bound by a single process at any time. The kernel driver registers the caller's PID for device event routing.
3. **No Process Churn:** Dynamic Wi-Fi provisioning without stopping the daemon eliminates race conditions and ensures smooth network reconfiguration.

---

## Dynamic Wi-Fi Updates: Two Complementary Methods

### Method 1: CLI Control Utility (`hi3861ctl`) — *Recommended*

The companion CLI client `hi3861ctl` connects to `hi3861d`'s control socket and pushes commands:

```bash
# Push new Wi-Fi credentials directly; they are also saved to
# /home/cfg/wifi.conf (mode 0600), which S07hi3861d hands to hi3861d -c at boot:
hi3861ctl set-wifi "MyHomeSSID" "MySecretPassword"

# Apply for this boot only, without touching /home/cfg/wifi.conf:
hi3861ctl set-wifi -n "MyHomeSSID" "MySecretPassword"   # or --no-save
# (use "--" before an SSID that itself starts with "-")

# Or parse credentials from a config file (wpa_supplicant.conf) and apply:
hi3861ctl load-config /etc/wpa_supplicant.conf

# Tell daemon to reload its configured credentials file:
hi3861ctl reload

# Query current link state, IP address, and RSSI:
hi3861ctl status

# Test daemon responsiveness:
hi3861ctl ping

# Start the chip's open softAP (command 0x07, SSID 1..31 bytes); used by the
# setup portal (hi3861-portal in Thingino's wifi-hi3861l package):
hi3861ctl ap-start THINGINO-a1b2

# Stop it (command 0x09, the disconnect, which also stops the softAP):
hi3861ctl ap-stop

# Scan for networks (0x3e, then 0x3f per result); prints wpa_cli
# scan_results format, which the setup portal's api.cgi parses:
hi3861ctl scan
```

After `ap-start`, the chip reports its AP MAC (station MAC + 1) and AP address (`192.168.0.1/24`); they go to the status file as `MAC=` and `IP=`, with `MODE=AP`. The chip runs DHCP for AP clients itself. New credentials (`set-wifi`, `load-config`, `reload`) or a CONNECTED poll set `MODE=STA` again.

`scan` sends 0x3e and waits for its reply (about 0.5 s on hardware), then reads results with 0x3f, one index at a time, until a read fails or returns an empty record (at most 32). Each 48-byte record holds the SSID (+0x00), BSSID (+0x21), channel (+0x27), auth (+0x28, u32) and RSSI in dBm (+0x2c, i32); layout from stock ppsapp's reader. It works in station mode and while the softAP runs: the AP stays up (both CONFIRMED 2026-12-24). Auth 2 is WPA2-PSK (CONFIRMED); the other values are mapped by the usual HiSilicon enum order (INFERENCE), and the raw value is kept in the flags as `[HI-AUTH-n]`. While a scan runs, the heartbeat and poll pause for up to a few seconds, far inside the chip's 180 s limit.

### Method 2: SIGHUP Signal Reload

If your scripts update `/etc/wpa_supplicant.conf` (or the file passed via `hi3861d -c <file>`), you can trigger an in-place reload with `SIGHUP`:

```bash
killall -HUP hi3861d
# or using the PID file:
kill -HUP $(cat /var/run/hi3861d.pid)
```

The daemon catches `SIGHUP`, re-reads the configuration file, and transmits the `0x0815` command to the Hi3861L without dropping any heartbeats.

---

## Daemon Architecture & Responsibilities

### 1. Startup Sequence
1. **Hello** (`MT_HELLO`, type 0, id `0xa5`): Handshakes with MCU.
2. **Get MAC** (`MT_GET_MAC`, type 3, id 0): Obtains hardware MAC address.
3. **Get IP** (`MT_GET_IP`, type 5, id 0): Obtains DHCP IP, subnet mask, gateway, and DNS.
4. *(Optional)* **Preamble** (`-P`): Stock sequence `0x1623`, `0x1541`, `0x1d29`.
5. *(Optional)* **Device ID** (`-I <id>`): Sends ASCII ID via `0x2f20`.
6. *(Optional)* **Wi-Fi Credentials** (`-s <ssid> -k <key>` or `-c <conf>`): Provisions Wi-Fi network via `0x0815`.

### 2. Main Keepalive & Polling Loop
- **1 Hz Heartbeat:** Sends `MT_HEARTBEAT` (type 4) every 1000 ms.
- **~3 s Status Poll:** Sends `CMD_STATUS` (`0x020a`) every 3000 ms. Request IDs count from `0xa6` to `0xff` and wrap back to `0xa6`.
- **Event Handling:** Device-originated events (type 1, e.g. `0x0af5` and `0x0af6`) are immediately acknowledged with `MT_CMD_ACK` (type 2, sequence 1).
- **Control Socket Polling:** The main `poll()` loop monitors both the Netlink socket and the UNIX domain control socket simultaneously.

### 3. Status Export (`/tmp/hi3861_status`)
Maintains an atomic, shell-sourceable status file updated on state transitions:
```ini
STATE=CONNECTED
STATE_ID=2
MODE=STA
RSSI=-38
MAC=00:11:22:33:44:55
IP=192.168.1.150
NETMASK=255.255.255.0
GATEWAY=192.168.1.1
DNS=192.168.1.1
HB_SENT=124
HB_RECV=124
POLL_SENT=41
POLL_RECV=41
EVENTS_RECV=2
EVENTS_ACKED=2
UPTIME_S=124
LAST_SEEN_S=0
```

---

## Battery camera: wake sources, keepalive server, standby

The Hi3861L firmware is built for a battery camera. It stays on Wi-Fi while the T31 is off, and it powers the T31 back on for a PIR trigger, the button, the tamper switch, a wake packet from its keepalive server, or a timer. These commands give `hi3861d` the controls stock ppsapp uses for that. Layouts come from ppsapp in Ghidra; confidence labels are in the workspace notes (`2026-12-23_command_map`, `2026-12-25_pir_settings`, `2026-12-25_remote-wake`).

| `hi3861ctl` | Chip command | What it does |
|---|---|---|
| `bootinfo [refresh]` | hello payload / 0x24 | Chip firmware, **wake reason** (byte 6: key, pir, keepalive, tamper, net), battery state and %, RSSI, chip RTC |
| `keepalive <host> <port> <interval_s> [id]` | 0x14 + 0x31 | Gives the chip the server it holds a keepalive with while the T31 is off. 0x14 is a 0x164-byte block (host at +0, u16 port at +0x140, 32-byte device string at +0x142), sent as two messages (u32 offset + up to 0x100 bytes) |
| `server-get`, `server-set <host> <port>` | 0x28, 0x29 | Read and set the stored server (host[32], u16 port) |
| `online` | 0x2b | "Device online" |
| `pir-enable 0\|1\|3`, `pir-sens <sens> <pulse>` | 0x16, 0x15 (outer type 6) | PIR on/off and sensitivity. Stock sent sens 20, pulse 1 |
| `alarm-interval <s>` | 0x1a | Minimum seconds between PIR alarms (stock levels: 60, 120, 180, 300, 600) |
| `tamper 0\|1` | 0x1d | Tamper alarm |
| `pir-config` | 0x64 → event 0x65 | Reads the chip's PIR config (byte 1 pulse, byte 2 blind time) |
| `standby <plan_diff_s>` | 0x03 | **Battery build only** (`make STANDBY=1`). Powers the T31 off until a wake event. Without `STANDBY=1` the daemon answers with an error |

**Events:** key (0x04), PIR (0x05), tamper (0x1c), keepalive wake packet (0x25) and the chip-side reset key (0x01) are counted in the status file (`EV_KEY`, `EV_PIR`, `EV_TAMPER`, `EV_KEEPALIVE`, `EV_RESET_KEY`, `LAST_EVENT`, `LAST_EVENT_S`). Each one also runs `<hook> <event>` in the background, with the event name as the only argument. The hook is `/usr/sbin/hi3861-event` by default (`-e` changes it; `-e ""` turns it off), and it is skipped if missing. Event data is never logged: event 0x19 carries Wi-Fi credentials.

The status file also gets `WAKE_REASON`, `WAKE`, `CHIP_FW`, `BATTERY_STATE` and `BATTERY_PCT` from the boot info.

---

## Building

Thingino builds both tools with its toolchain (package `hi3861d` in the
`thingino-firmware` tree of this workspace). For a manual cross-build:

```bash
make CROSS_COMPILE=mipsel-linux-
```

Self-test of the message framing on the host:

```bash
make test        # or: ./hi3861d -T
```

---

## Running

On Thingino, init supervises the daemon: `/etc/inittab` respawns
`/usr/sbin/hi3861d-run` (package `wifi-hi3861l`), which runs `hi3861d -f`
with the credentials from `/etc/wpa_supplicant.conf` and logs to syslog.
`touch /run/hi3861d.hold` pauses the respawn, for example to unload the driver.

## License

MIT; see `LICENSE`.
