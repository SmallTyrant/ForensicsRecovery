# Forensic Data Recovery Suite (Rust)

[한국어](README.md) | **English** | [日本語](README.ja.md)

A pure-Rust digital forensics acquisition, recovery, carving, and cryptographic audit suite engineered around **strict read-only source immutability**, **transparent bad-sector handling (`Mapfile`)**, **deterministic reproducibility**, **append-only SHA-256 hash-chain audit logs**, and **Ed25519-signed `CaseManifest` sealing**.

---

## Table of Contents
1. [NIST CFTT / CFReDS Official Reference Dataset — CLI Benchmark Results](#1-nist-cftt--cfreds-official-reference-dataset--cli-benchmark-results)
   - [1-1. NIST CFTT / CFReDS Official Reference Dataset — GUI Benchmark Results](#1-1-nist-cftt--cfreds-official-reference-dataset--gui-benchmark-results)
   - [1-2. Multi-Core (`rayon`) vs. Sequential I/O Hybrid Architecture](#1-2-multi-core-rayon-vs-sequential-io-hybrid-architecture)
2. [Choosing a Recovery Mode (Standard vs. Forensic Recovery)](#2-choosing-a-recovery-mode-standard-vs-forensic-recovery)
3. [Standard Recovery Mode: Precautions & Practical Limitations](#3-standard-recovery-mode-precautions--practical-limitations)
4. [Forensic Recovery Mode: Step-by-Step Guide & Restoring Original Folder Trees](#4-forensic-recovery-mode-step-by-step-guide--restoring-original-folder-trees)
5. [Imaging & Recovering a Corrupted MBR / RAW Partition Disk](#5-imaging--recovering-a-corrupted-mbr--raw-partition-disk)
6. [Building & Running (GUI & CLI)](#6-building--running-gui--cli)
7. [GUI Usage Guide (`forensic-gui.exe`)](#7-gui-usage-guide-forensic-guiexe)
8. [CLI Subcommand Reference & Verifying Integrity in the GUI](#8-cli-subcommand-reference--verifying-integrity-in-the-gui)
9. [Workspace Architecture](#9-workspace-architecture)
10. [Supported Scope, License & Legal Scope Notice](#10-supported-scope-license--legal-scope-notice)

---

## 1. NIST CFTT / CFReDS Official Reference Dataset — CLI Benchmark Results

Empirical verification results of `forensic-cli.exe` executed against 11 official public test images from the **U.S. National Institute of Standards and Technology ([NIST CFReDS Archive](https://cfreds-archive.nist.gov/))**:

### CLI Headline Summary
- **Source Immutability (`Before SHA-256 == After SHA-256`):** 11 / 11 (**100% PASS**)
- **Audit Chain, Ed25519 Signature & On-Disk Sealed File Re-Verification (`verify-audit --pubkey`):** 11 / 11 (**100% PASS**)
- **Official EnCase `.E01` ↔ RAW `.dd` Bit-Exact Parity (`Cfreds-utf-8.E01` vs `Cfreds001A001.dd`):** **100% Bit-Exact Match (`103,219,200 bytes`, `SHA-256: ae220d69...61ceaa9`)** using our 100% pure-Rust `PureRustEwfDevice` with zero LGPL `libewf` dependency
- **NIST File Carving `L0` Baseline (4 Images, 12 Supported Ground-Truth Source Files):** **12 / 12 (`100.0%`) Exact SHA-256 Match · 0 False Positives**

### CLI Detailed Benchmark Matrix

| Suite | Official NIST Image | Verified Scope & Observed Outcome | Elapsed |
| :--- | :--- | :--- | :---: |
| **EWF `.E01` ↔ `.dd`** | `Cfreds-utf-8.E01` | Acquired `.dd` matches reference `Cfreds001A001.dd` (`103,219,200 B`) **100% SHA-256 bit-for-bit** | `0.15s` |
| **DFR (exFAT)** | `dfr-01-xfat.dd` | Deleted `Betelgeuse.txt` (`4,396 B`) and `._501` (`4,096 B`) recovered 100% intact | `0.02s` |
| **DFR (NTFS)** | `dfr-01-ntfs.dd`, `dfr-02-ntfs.dd` | Deleted `Bunda.txt` (`4,296 B`, `8,192 B`) recovered 100% intact | `0.05s` |
| **DFR (NTFS MFT)** | `dfr-11-mft-ntfs.dd` | MFT-resident deleted files `/Lyra/Sheliak.txt`, `Vega.txt`, `Sulafat.txt` (3/3) recovered 100% intact | `0.05s` |
| **DFR (ext2/3/4)** | `dfr-01-ext.dd` | `ext2` deleted inode `#13` recovered with **original filename (`/Bellatrix.txt`) + payload (`712 B`)** via zeroed-inode directory slack correlation; `ext3`/`ext4` unlink-wiped inodes honestly classified as `EXT4_DELETED_EXTENTS_WIPED` | `0.34s` |
| **DFR (FAT32)** | `dfr-01-fat.dd` | 122,880-cluster (`>65,535`) FAT32 deleted entry (`FstClusHI=0`) safely blocked via `FAT32_HI_CLUSTER_ZEROED` guard (preventing silent wrong-cluster corruption) | `0.04s` |
| **Carving (`L0_Graphic`)** | `L0_Graphic.dd` | `000_0021.png` (`12.96 MB`), `09260002.jpg` (`60.7 KB`) — **2 / 2 Exact SHA-256 Match** | `0.07s` |
| **Carving (`L0_Documents`)** | `L0_Documents.dd` | `D1.pdf` (`3.17 MB`, Linearized), `D2.pdf` (`2.52 MB`, Linearized), `D3.xlsx`, `D4.xlsx`, `D5.docx`, `D6.docx`, `D7.pptx` (`Carving_PPTX`) — **7 / 7 Exact SHA-256 Match** | `0.05s` |
| **Carving (`L0_Archive`)** | `L0_Archive.dd` | `arc1.7z` (`1.13 MB`, `Carving_7Z`), `arc7.zip` (`643 KB`) — **2 / 2 Exact SHA-256 Match** (+ 2 uncompressed JPEGs inside `arc4.tar`) | `0.04s` |
| **Carving (`L0_Video`)** | `L0_Video.dd` | `vid1.mp4` (`1.13 MB`, `Carving_MP4`) — **1 / 1 Exact SHA-256 Match** (+ `vid3.mov`) | `0.04s` |

---

### 1-1. NIST CFTT / CFReDS Official Reference Dataset — GUI Benchmark Results

Empirical verification of the exact same 11 official NIST CFTT / CFReDS images executed through `forensic-gui.exe v0.2.3`'s **live GUI code paths** (Disk Imaging, Standard Selective Recovery, Survival Traffic Light, Live Read-Only Preview, Forensic Mode, real-time percentage & progress bar, and the GUI `Verify Audit` tab). Measured on Windows 11 (16 logical cores, Release LTO build; all 11 images completed in `8.05s` end-to-end).

#### GUI Headline Summary
- **Source Immutability (`Before SHA-256 == After SHA-256`):** 11 / 11 (**100% PASS**)
- **GUI `Verify Audit` Tab (Hash Chain + Ed25519 Signature + Parallel On-Disk File Re-Hash):** 11 / 11 (**100% PASS**, `0.001s ~ 0.056s` per case)
- **GUI `Disk Imaging` (`.E01` → `.dd` + Post-Write Read-Back Verification + Live Progress Bar):** `103,219,200 B` **100% Bit-Exact SHA-256 Match (`0.563s`)**, progress bar `0.0% → 100.0%`
- **GUI `Standard Recovery` (6 DFR Images):** Survival Traffic Lights + Live Read-Only Preview + Original Folder Tree + printable `evidence_certificate.html` verified 6 / 6
- **GUI `Forensic Recovery` Carving (`L0` 4 Images):** **12 / 12 (`100.0%`) Exact SHA-256 Match · 0 False Positives** (`0.036s ~ 0.063s`), **zero outer-window scrolling** verified

#### GUI Detailed Verification Matrix

| GUI Workflow | Official NIST Image | Standard Mode (Traffic Light · Preview · Selective) | Forensic Mode / Imaging Observed Result | GUI Verify Audit |
| :--- | :--- | :--- | :--- | :---: |
| **Disk Imaging** | `Cfreds-utf-8.E01` | — | `.dd` (`103,219,200 B`) **100% SHA-256 Match** · Progress `100.0%` (`0.563s` incl. read-back) | **PASS** (`0.056s`) |
| **Recover (FAT32)** | `dfr-01-fat.dd` | `Bellatrix.txt` detected · `■ Lost/0` honest alert · Preview OK (`0.002s`) | 3 artifacts (`FAT32_HI_CLUSTER_ZEROED` guard active, `0.027s`) | **PASS** (`0.001s`) |
| **Recover (exFAT)** | `dfr-01-xfat.dd` | 2 deleted (`● High` 2/2) · **Hash Matched 2/2** · HTML cert (`0.013s`) | 5 artifacts (`Betelgeuse.txt` intact, `0.019s`) | **PASS** (`0.001s`) |
| **Recover (NTFS)** | `dfr-01-ntfs.dd` | `Bunda.txt` (`● High`) · Preview OK · **Hash Matched 1/1** (`0.003s`) | 11 artifacts (`Bunda.txt` intact, `0.039s`) | **PASS** (`0.005s`) |
| **Recover (ext2/3/4)** | `dfr-01-ext.dd` | 3 deleted detected · Preview OK · intact `Bellatrix.txt` **Hash Matched 1/1** (`0.375s`) | 9 artifacts (`ext2` slack `/Bellatrix.txt` restored, `0.423s`) | **PASS** (`0.001s`) |
| **Recover (NTFS Multi)** | `dfr-02-ntfs.dd` | `Bunda.txt` (`● High`) · Preview OK · **Hash Matched 1/1** (`0.004s`) | 12 artifacts (`Bunda.txt` intact, `0.062s`) | **PASS** (`0.006s`) |
| **Recover (NTFS MFT)** | `dfr-11-mft-ntfs.dd` | 3 deleted (`Sheliak/Vega/Sulafat.txt`, `● High` 3/3) · **Hash Matched 3/3** (`0.011s`) | 17 artifacts (3/3 MFT-resident intact, `0.063s`) | **PASS** (`0.007s`) |
| **Carving (`L0_Graphic`)** | `L0_Graphic.dd` | — | **2 / 2 Exact SHA-256 Match** · Progress `100.0%` (`0.063s`) | **PASS** (`0.007s`) |
| **Carving (`L0_Documents`)** | `L0_Documents.dd` | — | **7 / 7 Exact SHA-256 Match** (`PDF×2/XLSX×2/DOCX×2/PPTX×1`, `0.038s`) | **PASS** (`0.002s`) |
| **Carving (`L0_Archive`)** | `L0_Archive.dd` | — | **2 / 2 Exact SHA-256 Match** (+ 2 JPEGs inside `arc4.tar`, `0.036s`) | **PASS** (`0.001s`) |
| **Carving (`L0_Video`)** | `L0_Video.dd` | — | **1 / 1 Exact SHA-256 Match** (+ `vid3.mov`, `0.036s`) | **PASS** (`0.001s`) |

---

### 1-2. Multi-Core (`rayon`) vs. Sequential I/O Hybrid Architecture

The suite deliberately uses a **hybrid concurrency architecture**: CPU-bound hashing and carving run across all CPU cores via `rayon`, while physical media I/O and forensic chain logging remain intentionally sequential for hardware safety and courtroom determinism.

| Pipeline Stage | Concurrency Model | Engineering Rationale |
| :--- | :---: | :--- |
| **Carving Stage 1 Header Scan** (`forensic-carver/stage1.rs`) | **Multi-Core (`rayon`)** | 1 MiB chunk parallel scanning across all cores (~`1 GB/s`, scanning 40–62 MB NIST images in `0.036s ~ 0.063s`). |
| **Imaging / Cloning Triple Hashing** (`forensic-io/hashing.rs`) | **Multi-Core (`rayon::join`)** | Computes `SHA-256`, `MD5`, and `BLAKE3` simultaneously on 3 cores per read chunk while disk I/O remains one safe sequential stream. |
| **On-Disk Sealed File Re-Verification** (`forensic-audit/verify.rs`) | **Multi-Core (`rayon::par_iter`)** | Re-hashes thousands of sealed evidence files in parallel across all cores while collecting outcomes in deterministic `BTreeMap` order. |
| **Physical Disk Imaging (`acquire`) & Cloning (`clone`) Reads** | **Intentionally Sequential** | Multi-threaded random reads on physical HDDs or bad-sector evidence media cause **seek thrashing** (5–10x slowdown) and risk fatal mechanical head crashes. Sequential 1 MiB reads maximize drive read-ahead and `Mapfile` LBA accuracy. |
| **Cryptographic Audit Hash Chain** (`AuditLogger`) | **Intentionally Sequential** | Each record cryptographically chains from the previous hash (`H[N] = SHA-256(H[N-1] \|\| payload)`). |
| **Filesystem Metadata Traversal** (`NTFS`/`FAT32`/`exFAT`/`ext4`) | **Intentionally Sequential** | Already finishes 1 GB volumes in `0.02s ~ 0.06s`, and sequential traversal guarantees deterministic `ART-000001` IDs and reproducible manifests. |

---

## 2. Choosing a Recovery Mode (Standard vs. Forensic Recovery)

Under **Recover** in `forensic-gui.exe`, two specialized sub-modes are provided:

| Feature | Standard Recovery Mode | Forensic Recovery Mode |
| :--- | :--- | :--- |
| **Best For** | Quickly browsing, previewing, and selectively restoring specific files from a drive or full disk image (`.dd`/`.E01`/`.001`) | Legal evidence collection, corrupted/formatted/RAW-MBR disks, full-disk cataloging and carving |
| **Workflow** | Click a drive or open an image → inspect survival traffic lights & live read-only preview → check files to recover | Mount `.dd`/`.E01`/`.001` + `.mapfile.json` → recover all FS entries + 2-stage unallocated carving |
| **Output Filenames** | Clean original filenames (with `[✓] Preserve original folder tree` option) | `files/ART-000001__contract.pdf` (unique ID + path-traversal-safe sanitization) |
| **Integrity & Reports** | Post-recovery Read-back SHA-256 + magic-header check + printable `evidence_certificate.html` | `artifacts.csv`/`.jsonl`/`.sqlite`, `evidence_certificate.html`, `recover.audit.jsonl`, Ed25519-signed `recover.manifest.json` |

---

## 3. Standard Recovery Mode: Precautions & Practical Limitations

1. **Same-Drive Output Is Strictly Blocked (Overwrite Prevention)**
   - Saving recovered files from `C:\` back onto `C:\` is automatically blocked both in the GUI folder picker and the backend engine. Writing onto the same volume can overwrite unallocated clusters belonging to other deleted files. Always select a **different drive** (e.g., `D:\`, `E:\`, or an external USB drive).
2. **Administrator Privileges for Deep Raw Volume Scanning**
   - Running `forensic-gui.exe` without elevation on Windows limits drive scanning to `$Recycle.Bin` entries. To scan permanently deleted (`Shift+Delete`) files on NTFS/FAT32/exFAT volumes directly, right-click `forensic-gui.exe` and choose **Run as Administrator**.
3. **Suspected Hardware Failure / Bad Sectors**
   - If a drive makes unusual noises or throws frequent read errors, stop scanning it directly and acquire a read-only `.dd` image first following **[Section 5](#5-imaging--recovering-a-corrupted-mbr--raw-partition-disk)**.
4. **SSD TRIM Zeroing (`0x00`)**
   - Even when filenames remain in `$MFT`, SSDs frequently zero deleted clusters via TRIM. Our **Survival Traffic Light** (`● High` / `▲ Suspect` / `■ Lost/0`) and **Live Read-Only Preview** (`Preview` button: image thumbnail, UTF-8/UTF-16 text snippet, and 256-byte Hex+ASCII header dump) let you verify real data survival before recovering.
5. **Overwritten Cluster Detection (Post-Recovery Magic-Header Verification)**
   - After copying each checked file, the engine performs Read-back SHA-256 verification **and** checks container magic headers (JPG, PNG, PDF, HWP/HWPX, DOCX/XLSX/PPTX, 7z, MP4/HEIC, etc.). Overwritten deleted clusters are flagged in **Amber (`⚠ Overwritten/Warn`)** rather than misleading green.
6. **Printable Court Certificate vs. Full Forensic Case Sealing**
   - Standard mode can generate a printable `evidence_certificate.html` with examiner/witness signature blocks. When full artifact cataloging (`artifacts.csv`/`.sqlite`), hash-chain `.audit.jsonl`, and Ed25519-signed `CaseManifest` sealing are required, use **Forensic Recovery Mode**.

---

## 4. Forensic Recovery Mode: Step-by-Step Guide & Restoring Original Folder Trees

### 4-1. Executing Forensic Recovery
1. **Acquire a Forensic Image (Recommended):** Use **Imaging** to acquire a read-only `.dd` copy (or split `.001/.002...`) alongside `.mapfile.json`. Existing `.E01` (EnCase) images are also opened directly read-only.
2. **Run Forensic Recovery:**
   - Open `forensic-gui.exe` → **Recover** → **Forensic Recovery**.
   - Select **1. Source Image File** (`.dd`, `.img`, `.E01`, or `.001`; adjacent `.mapfile.json` is auto-detected).
   - Select **2. Output Folder** on a **different drive**.
   - Check **Include 2-stage unallocated space carving** (JPG, PNG, HEIC, HWP, HWPX, PDF incl. Linearized, DOCX, XLSX, PPTX, ZIP, 7z, MP4) and **Export artifact catalogs**.
   - Click **`▶ Start Recovery`**.
3. **Output Folder Layout:**
   ```text
   D:\cases\CASE-001\recovered\
   ├── files\
   │   ├── ART-000001__contract.hwp
   │   ├── ART-000002__photo.heic
   │   └── ART-000003__carved_0x0001A000.pdf
   ├── artifacts.csv                      # Excel-compatible full artifact schedule
   ├── artifacts.jsonl                    # Deterministic canonical JSON Lines
   ├── artifacts.sqlite                   # Self-contained SQLite 3 database
   ├── evidence_certificate.html          # A4 print/PDF Hash Integrity Certificate (with signature blocks)
   ├── recovery_summary.txt               # Human-readable status summary
   ├── recover.audit.jsonl                # Append-only SHA-256 hash-chain audit log
   ├── recover.manifest.json              # Ed25519-signed CaseManifest sealing logs & every exported file hash
   └── recover.manifest.json.pubkey.hex   # 64-char hex Ed25519 public key for independent verification
   ```

### 4-2. Restoring `ART-XXXXXX__` Files into Their Original Folder Hierarchy

> **Evidence Preservation Rule:** Never rename or move files inside `recovered\files\` directly, or `verify-audit` will flag the modification. Keep `recovered\` sealed intact and **copy** into a separate working directory (e.g., `restored_original\`).

```powershell
# Copy sealed Forensic Recovery artifacts into their original folder tree (Windows PowerShell)
$CsvPath    = "D:\cases\CASE-001\recovered\artifacts.csv"
$RestoreDir = "D:\cases\CASE-001\restored_original"

$rows = Import-Csv -Path $CsvPath -Encoding UTF8
$copied = 0; $skipped = 0

foreach ($row in $rows) {
    if ([string]::IsNullOrWhiteSpace($row.recovered_local_path) -or
        -not (Test-Path -LiteralPath $row.recovered_local_path) -or
        $row.status -in @("Failed", "ZeroedOrTrimmed")) {
        $skipped++; continue
    }
    if ($row.original_path -eq "[Unallocated]" -or [string]::IsNullOrWhiteSpace($row.original_path)) {
        $relPath = Join-Path "_Carved_Unallocated" $row.file_name
    } else {
        $parts = ($row.original_path -split '[/\\]') | Where-Object {
            $_ -ne "" -and $_ -ne "." -and $_ -ne ".." -and $_ -notmatch '^[A-Za-z]:$'
        } | ForEach-Object { ($_ -replace '[:*?"<>|]', '_').TrimEnd(' ', '.') }
        $relPath = if ($parts.Count -gt 0) { $parts -join "\" } else { $row.file_name }
    }
    $destPath = Join-Path $RestoreDir $relPath
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $destPath) | Out-Null
    if (Test-Path -LiteralPath $destPath) {
        $destPath = Join-Path (Split-Path -Parent $destPath) ("{0} ({1}){2}" -f `
            [IO.Path]::GetFileNameWithoutExtension($destPath), $row.artifact_id, [IO.Path]::GetExtension($destPath))
    }
    Copy-Item -LiteralPath $row.recovered_local_path -Destination $destPath
    $copied++
}
Write-Host "Restored $copied file(s) (skipped $skipped) -> $RestoreDir"
```

---

## 5. Imaging & Recovering a Corrupted MBR / RAW Partition Disk

> **CRITICAL — DO NOT:** Never click Windows **"Format disk"**, never **"Initialize Disk (MBR/GPT)"**, and never run `chkdsk /f` on a damaged source drive prior to imaging.

1. **Identify the Physical Drive (Run as Administrator):**
   Open **Devices** (or run `forensic-cli list-devices`) and identify the source disk (e.g., `\\.\PhysicalDrive1`). Click **Select for Imaging**.
2. **Multi-Pass Forensic Imaging (`acquire`):**
   Save the `.dd` copy (or split `.001/.002...` segments) onto another healthy drive with **Verify output image after write** enabled. Any bad sectors are padded with LBA-aligned `0x00`, logged in `.mapfile.json`, retried in Pass 2 (`4 KB → 512 B` forward/reverse), and finalized via a full **Final Verification Read Pass** (`SHA-256`, `MD5`, `BLAKE3`).
3. **Partition & Hidden Volume Diagnostics (`scan`):**
   Disconnect the damaged physical drive and run **Scan** with **Deep 512-byte sector scan** on `evidence.dd`. The engine validates Primary/Backup GPT CRC32 headers, detects encrypted volumes (`BitLocker`, `LUKS1/2`, `APFS/FileVault`), and hunts for lost FAT32/exFAT/NTFS/ext4 VBR/Superblocks.
4. **Recover & Carve (`recover`):**
   Run **Forensic Recovery** against `evidence.dd` + `evidence.dd.mapfile.json`. If both the partition table and filesystem metadata are completely destroyed, enable **Force full-disk carving** (`--carve-scope full`).
5. **Verify Audit Integrity (`verify-audit`):**
   Open **Verify** (or run `forensic-cli verify-audit --audit-log ... --manifest ... --pubkey <HEX>`) to cryptographically verify the hash chain, Ed25519 signature, and every recovered file on disk.

---

## 6. Building & Running (GUI & CLI)

Builds standalone native binaries (`forensic-gui.exe` and `forensic-cli.exe`) with bundled SQLite and fat LTO in one command:

```bash
cargo build --release
```

- **Desktop GUI (`Korean` / `English` / `Japanese` live switcher in Settings):** `target/release/forensic-gui.exe`
- **Command-Line Interface:** `target/release/forensic-cli.exe <subcommand>`
- **Pre-built Signed Releases:** Download `forensic-gui.exe`, `forensic-cli.exe`, and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/SmallTyrant/ForensicsRecovery/releases).

---

## 7. GUI Usage Guide (`forensic-gui.exe`)

`forensic-gui.exe` lets you run every imaging, recovery, live preview, and cryptographic verification workflow using point-and-click cards without typing CLI commands.

- **Privilege Note:** Standard user privileges are sufficient for analyzing image files (`.dd`/`.E01`/`.001`) and `$Recycle.Bin` recovery. For direct physical disk imaging (`\\.\PhysicalDriveN`) or raw volume deleted-file scanning on Windows, right-click `forensic-gui.exe` and choose **Run as Administrator**.
- **Contextual `[?]` Help Buttons:** Click the `[?]` button at the right end of any top tab or form button to open a detailed guide explaining what the action performs, its read-only safety guarantees, and its outputs.
- **Immediate Cancellation (`■ Cancel`):** Every long-running job displays a live elapsed timer and a **`■ Cancel`** button that cooperatively stops imaging, cloning, parallel carving, and recovery threads immediately.

### Screen-by-Screen Guide

| Top Tab | How to Use |
| :--- | :--- |
| **Home** | Click any of the 6 task cards to jump straight into that workflow. |
| **Recover** | Switch between **Standard Recovery** and **Forensic Recovery**:<br>• **Standard Recovery:** Click a mounted drive or **`Select from Image (.dd/.E01/.001)`** → check the **Survival Traffic Light** (`● High` / `▲ Suspect` / `■ Lost/0`) → click **`Preview`** on any row to inspect image thumbnails, UTF-8/UTF-16 text, and 256-byte Hex+ASCII read-only before recovery → check desired files → choose an output folder on a different drive (same-drive selection is blocked live) → toggle **`Preserve original folder tree`** and **`Generate printable Court / Evidence Hash Certificate (HTML)`** → click **`▶ Recover Selected Files`** and review color-coded badges (`✓ Hash Match` Green / `⚠ Overwritten/Warn` Amber / `✗ Failed` Red). If 0 FS entries are found, click **`🔍 Switch to Full-Disk Forensic Carving`** to jump directly to full-disk carving.<br>• **Forensic Recovery:** Pick source image (`.dd`/`.E01`/`.001`), output folder, and optional `.mapfile.json` → check carving & report options → click **`▶ Start Recovery`** → search/filter results by 7-state recovery status and click **`📂 Open Output Folder`**. |
| **Imaging** | Pick a file source or click **`Find Physical Disk`** → choose a destination `.dd` path on a different drive → optionally enable split segments (`.001`, `.002`...) and post-write verification → click **`▶ Start Imaging`**. |
| **Scan** | Select an image/device, optionally check **`Deep 512-byte sector scan`**, and click **`▶ Run Volume Scan`** to inspect MBR/EBR, Backup GPT CRC32 recovery, hidden volumes, and encrypted volume headers (`BitLocker`/`LUKS`/`APFS`). |
| **Clone** | Pick source and target, click **`Look Up Token`** to copy the target's 8-character fingerprint token, paste it, and click **`▶ Run Clone & Read-back Verify`**. |
| **Devices** | View connected physical drives, models, capacities, serials, and 8-char confirmation tokens. Click **`Select for Imaging`** to send a drive path straight to **Imaging**, or **`Copy Token`** to copy its clone token. |
| **Verify** | Select an `.audit.jsonl` log, its `.manifest.json`, and an optional Ed25519 public key (`.pubkey.hex`), then click **`▶ Run Integrity Check`**. |
| **⚙ Settings** | Switch interface and execution output language instantly between **`한국어 (Korean)`**, **`English`**, and **`日本語 (Japanese)`**, save default Case ID / Operator metadata, and inspect the running `forensic-gui.exe` self-SHA-256 hash. |

---

## 8. CLI Subcommand Reference & Verifying Integrity in the GUI

```bash
# 1. List connected physical disks and 8-char confirmation tokens
forensic-cli list-devices

# 2. Multi-pass read-only imaging (single .dd or split .001/.002... + mapfile + Ed25519 manifest)
forensic-cli acquire --source \\.\PhysicalDrive1 --output D:\cases\evidence.dd \
  --split-bytes 2147483648 --verify-after-write --operator examiner --case-id CASE-001 --write-blocker-used

# 3. 1:1 Disk/Image Clone (8-char token safeguard + mandatory Read-back hash verification)
forensic-cli clone --source D:\cases\source.dd --target E:\target.raw \
  --confirm-target-id a1b2c3d4 --operator examiner

# 4. Partition table, Backup GPT, encrypted volume & hidden VBR/Superblock scan
forensic-cli scan --input D:\cases\evidence.E01 --deep-sector-scan

# 5. Full FS recovery + unallocated/full carving + CSV/JSONL/SQLite/HTML Court Certificate
forensic-cli recover --input D:\cases\evidence.dd --mapfile D:\cases\evidence.dd.mapfile.json \
  --output-dir D:\cases\recovered --carve --carve-scope unallocated \
  --export-csv D:\cases\recovered\artifacts.csv \
  --export-jsonl D:\cases\recovered\artifacts.jsonl \
  --export-sqlite D:\cases\recovered\artifacts.sqlite

# 6. Cryptographic verification of audit hash chain, Ed25519 signature & every sealed file on disk
forensic-cli verify-audit \
  --audit-log D:\cases\recovered\recover.audit.jsonl \
  --manifest D:\cases\recovered\recover.manifest.json \
  --pubkey <64-char-hex-from-pubkey.hex>
```

### Integrity Verification Is Also 100% Supported in the GUI (`Verify` Tab)

You do **not** need the command line to verify forensic integrity — the **`Verify`** tab in `forensic-gui.exe` invokes the **exact same verification engine** as `forensic-cli verify-audit`.

1. Open the **`Verify`** tab in the top bar of `forensic-gui.exe`.
2. Click **`Pick Log`** next to **1. Audit Log (.jsonl)** and select `recover.audit.jsonl` (or `evidence.dd.audit.jsonl`).
3. Click **`Pick Manifest`** next to **2. Case Manifest (.json)** and select the paired `recover.manifest.json` (or `evidence.dd.manifest.json`).
4. Optionally paste the 64-character hex string from `.pubkey.hex` into **Ed25519 Public Key (Optional)** (even if left blank, the embedded Ed25519 signature inside the manifest is still cryptographically verified).
5. Click **`▶ Run Integrity Check`** to verify all **6 checks** in one click:
   - ① End-to-end SHA-256 audit hash-chain continuity
   - ② 1-byte payload or whitespace tampering detection
   - ③ Middle-line deletion or reordering detection
   - ④ Tail truncation detection (last N lines removed from `.audit.jsonl`)
   - ⑤ Ed25519 cryptographic manifest signature verification
   - ⑥ **On-disk SHA-256 re-hashing of every sealed recovered file (`files/*`), acquired image (`.dd`/`.001`), CSV/SQLite catalog, and HTML certificate** to catch post-session modification or file deletion
6. A **Green PASS banner** confirms intact integrity, while any tampering or missing file displays a **Red FAILED banner** pinpointing the exact mismatch.

---

## 9. Workspace Architecture

- `crates/forensic-core`: Read-only `BlockDevice` & `FileSystemAdapter` traits, 7-state `RecoveryStatus`, deterministic `ArtifactRecord`, extension-preserving path sanitization, thread-isolated cooperative cancellation.
- `crates/forensic-audit`: Compile-time Git commit hash, binary self-SHA-256, real UTC timestamps, append-only JSONL hash chain, tail-truncation-proof `CaseManifest`, automatic Ed25519 signing/verification, on-disk artifact hash re-verification.
- `crates/forensic-io`: 4096B `AlignedBuffer`, `FileBlockDevice`, split RAW `MultiSegmentFileDevice`, pure-Rust `.E01` `PureRustEwfDevice`, cross-platform `RawDiskDevice` (Windows/Linux/macOS with Windows volume-to-physical-disk reverse-mapping safety guard), `Mapfile`, multi-pass imager, and 1:1 cloner.
- `crates/forensic-partition`: MBR/EBR (loop guard), Primary/Backup GPT CRC32 validator, 1 MiB/512B VBR/Superblock Hunter, and `BitLocker`/`LUKS1`/`LUKS2`/`APFS` encryption detector.
- `crates/forensic-fs`: Pure-Rust FAT32 (`FAT32_HI_CLUSTER_ZEROED` guard), exFAT (allocation bitmap tracking), NTFS (`$MFT` Fixup restoration, Resident/Non-resident runlists), ext2/ext3/ext4 (Extent Tree, Direct/Indirect pointers, orphan inodes & `ext2` zeroed-inode directory slack filename recovery).
- `crates/forensic-carver`: 2-stage parallel streaming carver (`rayon` + `aho-corasick`/`memchr`) for JPEG (EXIF-thumbnail safe), PNG, HEIC, HWP (OLE2), HWPX, PDF (Linearized & incremental-update safe), ZIP/DOCX/XLSX/PPTX, 7z, and MP4.
- `crates/forensic-cli`: `clap` CLI + CSV, JSONL, bundled SQLite 3, and printable A4 HTML Evidence Certificate exporter.
- `crates/forensic-gui`: Native desktop GUI with Standard/Forensic recovery modes, Survival Traffic Lights, Live Read-Only Preview modal (image thumbnail / text / 256B Hex+ASCII), contextual `[?]` help on every action, and real-time `한국어 / English / 日本語` switching.

---

## 10. Supported Scope, License & Legal Scope Notice

- **Supported Image Formats:** Single RAW (`.dd`, `.img`, `.raw`), Split RAW (`.001`, `.002`...), **EnCase EWF v1 (`.E01`, `.E02`... — 100% pure Rust, no LGPL `libewf`)**.
- **Supported File Systems:** FAT32, exFAT, NTFS, ext2 / ext3 / ext4.
- **Supported Carving Formats:** JPEG, PNG, HEIC, HWP (OLE2), HWPX (OWPML), PDF (incl. Linearized), ZIP, DOCX, XLSX, PPTX, 7z, MP4.
- **Currently Unsupported:** Keyless decryption of encrypted volumes (BitLocker/LUKS/FileVault are detected with unlock guidance), EWF v2 (`.Ex01`), NTFS LZNT1 compression, APFS/HFS+/ReFS filesystem tree parsing.
- **License:** Dual-licensed under `MIT` or `Apache-2.0` ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE), [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)).
- **Legal Scope Notice:** *This tool assists technical acquisition, recovery, hashing, and audit logging; legal admissibility depends on lawful collection procedures (authority, chain of custody, participation rights) and the judgment of the competent court.*
