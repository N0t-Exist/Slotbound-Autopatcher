# Slotbound Autopatcher

![Version](https://img.shields.io/badge/version-0.2-blue)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB)
![Platform](https://img.shields.io/badge/platform-Windows%20x64-lightgrey)

A lightweight, build-adaptive binary patching utility for Slotbound,
developed by **Not_Exist**.

Designed to automate binary compatibility analysis without relying
on hardcoded offsets for individual game builds.

## Features

- Automatic binary layout detection.
- Support for the SBDAT008 format.
- Static binary analysis.
- Input file compatibility validation.
- SHA-256 integrity verification.
- Detailed patch reports in TXT and JSON formats.
- Report-only analysis mode.
- Original input files remain untouched.
- No execution of input binaries.

## Requirements

- Python 3.10 or newer
- `cryptography`
- Windows x64 game binaries

## Compatibility

The tool is designed to adapt to different game builds
that retain a compatible binary layout.

Future game updates may introduce changes that require
an update to the patcher.

## Reports

The utility generates the following reports:

- `PATCHES.txt` — human-readable analysis report.
- `PATCHES.json` — structured machine-readable report.

## Community

Originally published on CS.RIN.RU.

The original Python implementation has received
over 336 downloads as of December 3, 2026.

## Credits

- **Not_Exist** — original development and reverse engineering.

## Disclaimer

This project is intended for authorized compatibility testing,
binary analysis and research.

No proprietary game files are included.

Slotbound and its associated assets belong to their
respective copyright holders.

This project is not affiliated with the game developers
or Valve Corporation.
