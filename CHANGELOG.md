# Changelog

All notable changes to Auto-PCAP are documented here. Format loosely follows
[Keep a Changelog](https://keepachangelog.com/).

## [1.0.0] - 2026-07-23

First public release.

### Features
- Hands-free loop: `scanall` → filter out whitelisted APs → targeted
  `sniffpmkid -c <ch> -d -l -serial` (deauth + EAPOL/PMKID capture) per channel.
- Whitelist of protected SSIDs — **scan & pick from the air** or type; supports
  `Corp-*` prefix wildcards. Whitelisted networks are never deauthed.
- Named capture sessions — pcaps grouped under `pcaps/<session>/`, default
  `Scan_N`, editable.
- Live **CAPS** capture counter on the attack screen, plus an optional **chirp**
  (beep + vibrate + LED) on each capture.
- **Captures** browser: list sessions with file counts, view files + sizes, and
  delete whole sessions.
- Configurable ESP link (USART/LPUART pins, 115200/230400 baud) to match your
  board and Marauder build.

### Notes
- 2.4 GHz only (ESP32 radio limitation).
- FAP API must match your Flipper firmware — see BUILD.md. The released binary
  targets API 88.x (Unleashed dev / RogueMaster); rebuild for other firmware.
- GPLv3 — UART/PCAP-over-serial framing adapted from the flipperzero-wifi-marauder
  companion by 0xchocolate.
