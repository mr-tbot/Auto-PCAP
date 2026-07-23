# Auto-PCAP — one-tap WPA handshake harvesting on Flipper Zero

**Auto-PCAP** is a Flipper Zero app that turns a Flipper + an **ESP32 Marauder**
Wi-Fi board into a hands-free, whitelist-aware deauth-and-capture rig. Open it,
name the run, hit **Start** — and it repeatedly scans, deauthenticates every
access point that isn't on your protected list, and captures the resulting WPA
handshakes (EAPOL / PMKID) to PCAP files on the Flipper's SD card. No clicking
through Marauder menus, no picking indices by hand.

It's the on-the-Flipper equivalent of an `hcxdumptool --filterlist_ap … --filtermode=1`
workflow: attack everyone **except** the networks you name, and hoover up the
handshakes while you do it.

> ⚠️ **Authorized security testing only.** Deauthentication and handshake capture
> are active attacks on Wi-Fi networks. Only run this against networks you own or
> have **written** permission to test. You are responsible for staying inside the
> law and the scope of your engagement. The whitelist exists so you don't hit
> out-of-scope gear by accident — use it.

---

## What it does, each round

1. **Scan** the air for nearby access points (`scanall`).
2. **Filter** — every AP whose SSID is **not** on your whitelist becomes a target
   (with optional RSSI and hidden-AP gates).
3. **Select** those targets and run **`sniffpmkid -c <ch> -d -l -serial`** on each
   active channel — Marauder's *"targeted PMKID sniff with deauthentication"*,
   which deauths **only the selected (non-whitelisted) APs** and captures the
   EAPOL/PMKID it shakes loose, streaming the PCAP back to the Flipper over serial.
4. **Loop.**

Whitelisted SSIDs are **never** sent deauth frames.

### Features

- **Whitelist** protected SSIDs — **scan & pick from the air** (no typing) or type
  a name. Supports `Corp-*` prefix wildcards. Matching networks are never deauthed.
- **Named capture sessions** — each run is grouped into its own folder
  (`Scan_1`, `Scan_2`, … or a name you choose), so captures stay organized.
- **Live capture counter** — a big **CAPS** readout on the attack screen counts
  handshakes as they land, plus an optional **chirp** (beep + vibrate) on each capture.
- **Captures browser** — list every session with its file count, drill into one to
  see the pcaps and sizes, and **delete** whole sessions from the app.
- **Configurable link** — pick the ESP UART pins (USART 13/14 or LPUART 15/16) and
  baud (115200 / 230400) in Settings to match your board and Marauder build.

---

## Hardware

- A **Flipper Zero.**
- An **ESP32 Wi-Fi board on the GPIO header running Marauder firmware** whose CLI
  has `scanall`, `list -a`, `select -a`, `attack`, and `sniffpmkid [-c][-d][-l]`
  (any reasonably current build). For PCAP-over-serial you want a **unified-serial
  Marauder build (≈ v0.13.7+)**. The official Flipper Wi-Fi Dev Board (ESP32-S2)
  works, as do the common ESP32-WROOM "Marauder" boards.
- **2.4 GHz only** — the ESP32 radio can't see or attack 5/6 GHz, so Auto-PCAP only
  targets channels 1–14.

Auto-PCAP powers the board from the Flipper's 5 V (OTG) rail and takes over the
serial UART, exactly like the stock Marauder companion — so **close the Marauder
companion app before launching Auto-PCAP** (only one app can own the UART).

---

## Install

### Option A — download the release

Grab `auto_pcap.fap` from the [Releases](../../releases) page and copy it to your
Flipper's SD card at `apps/GPIO/`. Then launch it from **Apps → GPIO → Auto-PCAP**.

> **FAP API must match your firmware.** A prebuilt `.fap` only loads on firmware
> with the same API version it was built against. The released binary is built for
> **API 88.x (Unleashed dev / RogueMaster)**. If your Flipper reports a different
> API (`device_info` over the CLI, or the "app is for older/newer firmware"
> warning), **build it yourself** for your firmware — see below.

### Option B — build it yourself (recommended)

Auto-PCAP builds with [**uFBT**](https://github.com/flipperdevices/flipperzero-ufbt):

```bash
python3 -m pip install --upgrade ufbt
```

Point uFBT at the SDK that matches **your** firmware, then build & install:

| Firmware            | SDK selection                                                                 |
| ------------------- | ----------------------------------------------------------------------------- |
| Official release    | `ufbt update --channel=release`                                               |
| Unleashed release   | `ufbt update --index-url=https://up.unleashedflip.com/directory.json --channel=release` |
| Unleashed dev / RogueMaster | `ufbt update --index-url=https://up.unleashedflip.com/directory.json --channel=dev` |
| Momentum            | `ufbt update --index-url=https://up.momentum-fw.dev/firmware/directory.json`   |

```bash
ufbt            # build  -> dist/auto_pcap.fap
ufbt launch     # build + upload to /ext/apps/GPIO + run (quit qFlipper first)
```

Full build notes and troubleshooting are in [BUILD.md](BUILD.md).

---

## Using it

1. Flash Marauder to the ESP32 board, seat it on the GPIO header.
2. Open **Auto-PCAP**. If the dev board doesn't respond, check
   **Settings → ESP UART pins / ESP baud** and match what your Marauder companion
   uses (commonly USART 13/14 @ 115200, or 230400 on some builds).
3. **Whitelist** → protect the SSIDs that must not be touched:
   - **Scan & pick from air** — scans, lists nearby SSIDs, tap to toggle protection.
   - **Type SSID** — for hidden networks or `Corp-*` wildcards.
   Saved to `apps_data/auto_pcap/whitelist.txt`.
4. **Start Auto Attack** → name the session (default `Scan_N`, editable) → it runs.
   Watch the **CAPS** counter climb; each capture chirps (toggle in Settings).
   Press **Back** to stop (it sends `stopscan` and disarms).
5. **Captures** → browse sessions, view files + sizes, or delete a session.

Handshakes land in `apps_data/auto_pcap/pcaps/<session>/hs_N.pcap`. Pull them off
the SD card and run them through `hcxpcapngtool` → `hashcat -m 22000`.

---

## Settings

| Setting            | Default | Meaning                                                        |
| ------------------ | ------- | -------------------------------------------------------------- |
| Scan time          | 12 s    | `scanall` duration each round                                  |
| Attack/ch time     | 12 s    | deauth + capture window per target channel                     |
| Deauth (else passive) | ON   | ON = deauth targets (`-d -l`); OFF = passive capture only      |
| Save PCAP          | ON      | stream handshakes to the Flipper SD                            |
| Min RSSI           | -85     | only target APs at least this strong (`off` = no RSSI filter)  |
| Target hidden APs  | OFF     | attack hidden / empty-SSID APs                                 |
| Round limit        | inf     | stop after N rounds (`inf` = run until you press Back)         |
| Chirp on capture   | ON      | beep + vibrate + LED blink when a handshake is captured        |
| ESP UART pins      | USART 13/14 | which serial the dev board is wired to (or LPUART 15/16)   |
| ESP baud           | 115200  | serial speed — must match your Marauder build (some use 230400) |

Settings persist to `apps_data/auto_pcap/settings.txt`.

---

## How it maps to the classic `hcxdumptool` workflow

```
hcxdumptool -i wlan1mon --filterlist_ap=<protect.list> --filtermode=1 ...
```

`--filtermode=1` makes the filter list a **protect list** — attack everything
*except* those APs, capturing broadly. Auto-PCAP expresses the same idea with
Marauder's target selection:

| hcxdumptool                        | Auto-PCAP                                            |
| ---------------------------------- | --------------------------------------------------- |
| `--filterlist_ap … --filtermode=1` | `select -a <non-whitelist>` + `sniffpmkid -d -l`    |
| BSSID protect list                 | in-app **whitelist** (SSID names, `Corp-*` wildcards) |
| static filter file                 | live `scanall` + `list -a` parse, rebuilt each round |
| `*.pcapng` on disk                 | `pcaps/<session>/hs_N.pcap` on the Flipper SD        |

The whitelist gates the **deauth**, not the capture: protected SSIDs are excluded
from `select` so they're never attacked, while capture stays promiscuous — exactly
like hcx `filtermode=1`.

---

## Safety design

- **Empty whitelist = warning.** Arming with no protected SSIDs shows a warning on
  the attack screen: *every* nearby AP is a target. Back out and add entries first.
- **Clean stop.** Leaving the attack screen sends `stopscan` and joins the worker
  before returning, so the board is never left transmitting.
- **Snapshot.** The engine copies your settings + whitelist at Start, so editing
  them mid-run can't race the worker.

---

## Credits & license

- The UART bridge — including the `[BUF/BEGIN]` / `[BUF/CLOSE]` PCAP-over-serial
  framing — and the sequential-file helper are adapted from the **GPLv3**
  [flipperzero-wifi-marauder](https://github.com/0xchocolate/flipperzero-wifi-marauder)
  companion app by **0xchocolate**. Because of that, **Auto-PCAP is GPLv3** — see
  [LICENSE](LICENSE).
- Marauder firmware and its CLI are by
  [justcallmekoko / ESP32Marauder](https://github.com/justcallmekoko/ESP32Marauder).
- Workflow inspired by the "Shadow-Apple" Wi-Fi-Pineapple-clone deauth/capture setup.

Contributions welcome. This is an offensive-security tool — use it responsibly and
legally.
