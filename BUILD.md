# Building & installing Auto-PCAP

This is an external Flipper app (FAP). Build it with **uFBT** (the standalone
Flipper app toolchain) — you do **not** need the full firmware tree.

## 1. Install uFBT

```bash
python3 -m pip install --upgrade ufbt
```

(Windows: use `py -m pip install --upgrade ufbt`. uFBT pulls the matching SDK on
first run.)

## 2. Match the SDK to YOUR firmware (important)

A FAP only runs if it's built against an SDK whose **API major.minor** matches your
Flipper's firmware. Wrong SDK = "app is for an older/newer firmware" warning, and
the HAL calls (serial/OTG) can land on wrong addresses — the app appears to run but
the dev board never responds. Check your firmware with `device_info` over the CLI
(`firmware_api_major.firmware_api_minor`, `firmware_origin_fork`), then pin the SDK:

| Your firmware                     | SDK to use                                                                 |
| --------------------------------- | -------------------------------------------------------------------------- |
| Official (release)                | `ufbt update --channel=release`                                            |
| **RogueMaster** (`fork: RM`)      | `ufbt update --index-url=https://up.unleashedflip.com/directory.json --channel=dev` |
| Unleashed release                 | `ufbt update --index-url=https://up.unleashedflip.com/directory.json --channel=release` |
| Momentum                          | `ufbt update --index-url=https://up.momentum-fw.dev/firmware/directory.json` |

> **RogueMaster note:** RogueMaster has no ufbt index of its own; it tracks
> Unleashed **dev**, so build against that (e.g. RogueMaster `rm-420` ≈ API 88.0 =
> Unleashed dev). If your firmware's API has moved on, re-check `device_info` and,
> if needed, pin with `ufbt update --branch=<matching-tag>`.

## 3. Build

From this folder (the one containing `application.fam`):

```bash
ufbt            # build the FAP -> dist/auto_pcap.fap
```

Confirm the last build line reads the API your device reported, e.g.
`Target: 7, API: 88.0`.

## 4. Install onto the Flipper

Connect the Flipper over USB (and **quit the qFlipper / Marauder companion app**
so the CLI port is free), then:

```bash
ufbt launch     # build, upload to /ext/apps/GPIO/, and start it on the device
```

or just copy `dist/auto_pcap.fap` to `SD Card/apps/GPIO/` with qFlipper and
launch it from **Apps → GPIO → Auto-PCAP**.

> The released `auto_pcap.fap` is built for **Target 7 / API 88.x** (Unleashed dev
> / RogueMaster). On firmware with a different API the FAP is rejected — rebuild
> against your own SDK per step 2 first.

## 5. First run

- Seat the ESP32 dev board (running **Marauder ≥ 0.13.7**) on the GPIO header
  **before** launching, so the app can power and talk to it.
- The app creates `apps_data/auto_pcap/` (with `pcaps/`, `whitelist.txt`,
  `settings.txt`) on the SD card automatically.

## Troubleshooting

- **Nothing happens / no AP counts.** The board isn't answering on the UART.
  Confirm Marauder is flashed and works from its own companion app, that you
  closed that companion (only one app can hold the USART), and that the board is
  firmly seated. Baud is 115200 on the default USART (pin 13 TX / 14 RX).
- **`found 0 APs` every round.** Marauder isn't scanning — check the board's
  antenna and power; try a longer **Scan time** in Settings.
- **PCAPs are 0 bytes / missing.** You need the **unified-serial** Marauder build
  (`v0.13.7`+); older builds stream PCAP on a second UART this app doesn't use.
  Also confirm **Save PCAP** is ON in Settings.
- **Icon / build error about `fap_icon`.** Replace `images/auto_pcap_10px.png` with
  any 10×10 PNG; uFBT converts it to a 1-bit icon at build time.
- **Build fails on an SDK API.** Update the SDK: `ufbt update`. The GUI/serial
  APIs used here match current release firmware (Momentum/Unleashed/official all
  share them), but a very old SDK may differ.
