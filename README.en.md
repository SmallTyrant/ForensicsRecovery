# Forensic Data Recovery Suite (Rust)

[한국어](README.md) | **English** | [日本語](README.ja.md)

A pure-Rust digital forensics acquisition, recovery, carving, and cryptographic audit suite engineered around **strict read-only source immutability**, **transparent bad-sector handling (`Mapfile`)**, **deterministic reproducibility**, **append-only SHA-256 hash-chain audit logs**, and **Ed25519-signed `CaseManifest` sealing**.

---

## Table of Contents
1. [NIST CFTT / CFReDS Official Reference Dataset Benchmark Results](#1-nist-cftt--cfreds-official-reference-dataset-benchmark-results)
2. [Choosing a Recovery Mode (Standard vs. Forensic Recovery)](#2-choosing-a-recovery-mode-standard-vs-forensic-recovery)
3. [Standard Recovery Mode: Precautions & Practical Limitations](#3-standard-recovery-mode-precautions--practical-limitations)
4. [Forensic Recovery Mode: Step-by-Step Guide & Restoring Original Folder Trees](#4-forensic-recovery-mode-step-by-step-guide--restoring-original-folder-trees)
5. [Imaging & Recovering a Corrupted MBR / RAW Partition Disk](#5-imaging--recovering-a-corrupted-mbr--raw-partition-disk)
6. [Building & Running (GUI & CLI)](#6-building--running-gui--cli)
7. [CLI Subcommand Reference](#7-cli-subcommand-reference)
8. [Workspace Architecture](#8-workspace-architecture)
9. [Supported Scope, License & Legal Scope Notice](#9-supported-scope-license--legal-scope-notice)

---

## 1. NIST CFTT / CFReDS Official Reference Dataset Benchmark Results

Empirical verification results of `forensic-cli.exe v0.2.1` executed against 11 official public test images from the **U.S. National Institute of Standards and Technology ([NIST CFReDS Archive](https://cfreds-archive.nist.gov/))**:

### Headline Summary
- **Source Immutability (`Before SHA-256 == After SHA-256`):** 11 / 11 (**100% PASS**)
- **Audit Chain, Ed25519 Signature & On-Disk Sealed File Re-Verification (`verify-audit --pubkey`):** 11 / 11 (**100% PASS**)
- **Official EnCase `.E01` ↔ RAW `.dd` Bit-Exact Parity (`Cfreds-utf-8.E01` vs `Cfreds001A001.dd`):** **100% Bit-Exact Match (`103,219,200 bytes`, `SHA-256: ae220d69...61ceaa9`)** using our 100% pure-Rust `PureRustEwfDevice` with zero LGPL `libewf` dependency
- **NIST File Carving `L0` Baseline (4 Images, 12 Supported Ground-Truth Source Files):** **12 / 12 (`100.0%`) Exact SHA-256 Match · 0 False Positives**

### Detailed Benchmark Matrix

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

## 7. CLI Subcommand Reference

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

---

## 8. Workspace Architecture

- `crates/forensic-core`: Read-only `BlockDevice` & `FileSystemAdapter` traits, 7-state `RecoveryStatus`, deterministic `ArtifactRecord`, extension-preserving path sanitization, thread-isolated cooperative cancellation.
- `crates/forensic-audit`: Compile-time Git commit hash, binary self-SHA-256, real UTC timestamps, append-only JSONL hash chain, tail-truncation-proof `CaseManifest`, automatic Ed25519 signing/verification, on-disk artifact hash re-verification.
- `crates/forensic-io`: 4096B `AlignedBuffer`, `FileBlockDevice`, split RAW `MultiSegmentFileDevice`, pure-Rust `.E01` `PureRustEwfDevice`, cross-platform `RawDiskDevice` (Windows/Linux/macOS with Windows volume-to-physical-disk reverse-mapping safety guard), `Mapfile`, multi-pass imager, and 1:1 cloner.
- `crates/forensic-partition`: MBR/EBR (loop guard), Primary/Backup GPT CRC32 validator, 1 MiB/512B VBR/Superblock Hunter, and `BitLocker`/`LUKS1`/`LUKS2`/`APFS` encryption detector.
- `crates/forensic-fs`: Pure-Rust FAT32 (`FAT32_HI_CLUSTER_ZEROED` guard), exFAT (allocation bitmap tracking), NTFS (`$MFT` Fixup restoration, Resident/Non-resident runlists), ext2/ext3/ext4 (Extent Tree, Direct/Indirect pointers, orphan inodes & `ext2` zeroed-inode directory slack filename recovery).
- `crates/forensic-carver`: 2-stage parallel streaming carver (`rayon` + `aho-corasick`/`memchr`) for JPEG (EXIF-thumbnail safe), PNG, HEIC, HWP (OLE2), HWPX, PDF (Linearized & incremental-update safe), ZIP/DOCX/XLSX/PPTX, 7z, and MP4.
- `crates/forensic-cli`: `clap` CLI + CSV, JSONL, bundled SQLite 3, and printable A4 HTML Evidence Certificate exporter.
- `crates/forensic-gui`: Native desktop GUI with Standard/Forensic recovery modes, Survival Traffic Lights, Live Read-Only Preview modal (image thumbnail / text / 256B Hex+ASCII), contextual `[?]` help on every action, and real-time `한국어 / English / 日本語` switching.

---

## 9. Supported Scope, License & Legal Scope Notice

- **Supported Image Formats:** Single RAW (`.dd`, `.img`, `.raw`), Split RAW (`.001`, `.002`...), **EnCase EWF v1 (`.E01`, `.E02`... — 100% pure Rust, no LGPL `libewf`)**.
- **Supported File Systems:** FAT32, exFAT, NTFS, ext2 / ext3 / ext4.
- **Supported Carving Formats:** JPEG, PNG, HEIC, HWP (OLE2), HWPX (OWPML), PDF (incl. Linearized), ZIP, DOCX, XLSX, PPTX, 7z, MP4.
- **Currently Unsupported:** Keyless decryption of encrypted volumes (BitLocker/LUKS/FileVault are detected with unlock guidance), EWF v2 (`.Ex01`), NTFS LZNT1 compression, APFS/HFS+/ReFS filesystem tree parsing.
- **License:** Dual-licensed under `MIT` or `Apache-2.0` ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE), [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)).
- **Legal Scope Notice:** *This tool assists technical acquisition, recovery, hashing, and audit logging; legal admissibility depends on lawful collection procedures (authority, chain of custody, participation rights) and the judgment of the competent court.*
