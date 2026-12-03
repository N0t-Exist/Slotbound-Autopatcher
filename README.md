```
▄▄    ▄▄   ▄▄▄▄▄▄   ▄▄▄▄▄▄▄▄         ▄▄▄▄▄▄▄▄ ▄▄    ▄▄ ▄▄▄▄▄▄   ▄▄▄▄▄▄ ▄▄▄▄▄▄▄▄     
 ███▄  ██  ██▀▀▀▀██  ▀▀▀██▀▀▀         ██▀▀▀▀▀▀ ▀██  ██▀ ▀▀██▀▀  ██▀▀▀▀▀ ▀▀▀██▀▀▀    
  ██▀█▄ ██  ██    ██     ██            ███████    ████     ██    ▀█████▄    ██       
   ██  ▀███  ██▄▄▄▄██     ██            ██▄▄▄▄▄  ▄██  ██▄ ▄▄██▄▄ ▄▄▄▄▄██     ██      
    ▀▀    ▀▀   ▀▀▀▀▀▀      ▀▀ ▄▄▄▄▄▄▄▄▄▄ ▀▀▀▀▀▀▀ ▀▀     ▀▀ ▀▀▀▀▀▀ ▀▀▀▀▀       ▀▀     
```

# Slotbound Patch Helper

![Version](https://img.shields.io/badge/version-0.2-blue)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB)
![Platform](https://img.shields.io/badge/platform-Windows%20x64-lightgrey)
![License](https://img.shields.io/badge/license-MIT-green)

A lightweight, build-adaptive autopatcher for **Slotbound**, developed by **Not_Exist**.
The tool supports the `SBDAT008` format, validates matching game files, and generates detailed patch reports without modifying or executing the original input files.

## Features

- Automatic binary layout detection rather than fixed build-specific offsets.
- Support for compatible x64 Steam emulator DLLs, including USNA.
- Input compatibility checks and SHA-256 verification.
- Separate output directory; original input files remain untouched.
- Human-readable and machine-readable patch reports.
- Report-only mode for analysis without writing patched binaries.

## Requirements

- Windows
- Python 3.10 or newer
- `cryptography` (listed in `requirements.txt`)
- The original `Slotbound.exe` and its matching `Slotbound.dat`
- A compatible x64 emulator DLL, supplied separately

## Usage

### 1. Prepare the files

Place `slotbound_patch.py` and `requirements.txt` in the game directory, alongside the original EXE and matching DAT file. Have your compatible emulator DLL available separately.

### 2. Install dependencies

Open PowerShell in the game directory and run:

```powershell
py -m pip install -r requirements.txt
```

### 3. Run the tool

General syntax:

```powershell
py .\slotbound_patch.py "<Game dir>" --emu "<Path to emu>" --out "<Output dir>"
```

Example from the game directory:

```powershell
py .\slotbound_patch.py . --emu ".\steam_api64.dll" --out ".\Result"
```

To display available arguments:

```powershell
py .\slotbound_patch.py --help
```

| Argument | Description |
| --- | --- |
| `game` | Directory containing the original game files. |
| `--emu` | Path to the selected x64 emulator DLL. |
| `--out` | Path to a new output directory. It must not already exist. |
| `--exe` | Optional path to the original EXE if it is stored elsewhere. |
| `--plan-only` | Generate reports without writing EXE or DLL copies. |

### 4. Review the output

After a successful run (`OK`), the output directory contains the generated files and reports. The original EXE, DAT and DLL are not overwritten.

| File | Description |
| --- | --- |
| `Slotbound.exe` | Generated executable copy. |
| `steam_api64.dll` | Copy of the supplied emulator DLL. |
| `PATCHES.txt` | Human-readable patch report. |
| `PATCHES.json` | Structured patch report. |

After **OK**, copy the generated EXE and DLL into the game directory and add the configuration and any additional files required by your emulator. Keep a backup of the original files and retain the matching DAT.

In report-only mode, only the two reports are written. A successful static validation does not mean that the game has been launched or tested.

## Compatibility

The tool is designed to work with builds retaining a compatible `SBDAT008` format and binary layout. The EXE and DAT must belong to the same build. Game compatibility also depends on the selected emulator and its configuration. Future game updates may require changes to the tool.

## Credits

- **Not_Exist** — original Python implementation and reverse engineering.

Originally published on CS.RIN.RU.

## License

This project's original source code is licensed under the **MIT License**. See the [LICENSE](LICENSE) file for the full terms.

Copyright (c) 2026 Not_Exist.

No proprietary game files or third-party emulator binaries are included. Their respective licenses apply separately. This project is not affiliated with the game developers or Valve Corporation. Use only with files you are authorized to modify.
