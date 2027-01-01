# Third-Party Open Source Notices

This project is dual-licensed under `MIT OR Apache-2.0` (see `LICENSE-MIT` and `LICENSE-APACHE`).
All Rust dependencies in default builds use permissive open-source licenses.

## Notable Bundled Third-Party Components

- **SQLite** (via `rusqlite` `bundled` / `libsqlite3-sys`): Public Domain.
- **flate2 / miniz_oxide** (`MIT OR Apache-2.0` / `MIT OR Zlib OR Apache-2.0`): Pure-Rust zlib decompression used by the built-in `PureRustEwfDevice` (`.E01` EWF v1 reader — zero `libewf` LGPL dependency).
- **image / png / zune-jpeg** (`MIT OR Apache-2.0` / `MIT OR Apache-2.0 OR Zlib`): Pure-Rust read-only image thumbnail decoding in the GUI preview modal.
- **egui / eframe** (`MIT OR Apache-2.0`): Includes default embedded fonts under **SIL Open Font License 1.1 (`OFL-1.1`)** and **Ubuntu Font Licence 1.0 (`Ubuntu-font-1.0`)**.
- **r-efi**: Elected under `MIT` or `Apache-2.0` (from its `MIT OR Apache-2.0 OR LGPL-2.1-or-later` tri-license).
- **OS System CJK Fonts**: Korean and Japanese system fonts (`Malgun Gothic`, `Yu Gothic`, `Meiryo`, etc.) are **not bundled** in this repository or its binaries; they are dynamically loaded from the user's operating system at runtime when present.
- **Optional External FFI Slots (`--features ewf,tsk`)**: Disabled by default (`default = []`). Only trait interfaces are defined in this repository; `libewf` (LGPLv3+) and `libtsk` (IPL-1.0/CPL-1.0) are not included or linked.
