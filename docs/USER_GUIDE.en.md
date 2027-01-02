# Beginner's File Recovery Guide (`forensic-gui.exe` — v0.2.8)

[한국어](USER_GUIDE.md) | **English** | [日本語](USER_GUIDE.ja.md) | 🌐 **[Open Clean Web Guide](https://smalltyrant.github.io/ForensicsRecovery/guide.html?lang=en)**

This step-by-step guide shows you how to recover deleted files or rescue data from a damaged/formatted USB drive or SD card using only your mouse—no command-line knowledge needed.  
Clicking the wrong option in a hurry can permanently overwrite surviving files, so **stop and check these 3 rules first**.

---

## Step 0: 3 Things You Must NEVER Do Before Recovery

1. **Always click [Cancel] if Windows says "You need to format the disk" or "Initialize Disk".**
   * Clicking Format or Initialize overwrites critical partition and directory structures.
2. **Do NOT save, download, or install anything onto the drive that lost your files.**
   * Writing new files onto the affected drive overwrites the space where your deleted files still live.
   * Prepare **another drive with plenty of free space** (such as an external SSD/HDD, a second USB drive, or `D:\`) to receive your recovered files.
3. **If a hard drive makes clicking or grinding noises, power it off immediately.**
   * Mechanical head/platter damage gets worse every second it spins—take clicking drives directly to a cleanroom hardware recovery lab.

---

## Step 1: Download and Launch the App

1. Download **`forensic-gui.exe`** from the GitHub **[Releases](https://github.com/SmallTyrant/ForensicsRecovery/releases)** page.
   * **Important:** Save `forensic-gui.exe` onto a healthy drive (e.g., Desktop or `D:\`), **never** onto the drive that lost files.
2. **Right-click `forensic-gui.exe` → click [Run as administrator]**.
   * Running without Administrator privileges only sees Recycle Bin files. To recover permanently deleted files (`Shift+Delete` or emptied Recycle Bin) or scan USB/SD raw volumes, you **must** run as Administrator.
3. **If a blue "Windows protected your PC" (SmartScreen) window appears:**
   * Because this is a free open-source tool without a paid commercial EV certificate, Windows may show a standard prompt.
   * Click **`More info`**, then click **`Run anyway`** at the bottom.

> To switch the interface language (`한국어` / `English` / `日本語`), click **`⚙ Settings`** in the top navigation bar.  
> Click the **`[?]`** button on the right side of any button to see a plain-language explanation of what it does.

---

## Step 2: Pick Your Situation

| What Happened? | Follow This Section |
| :--- | :--- |
| I accidentally deleted photos/documents and emptied the Recycle Bin (the drive still opens normally) | 👉 **[Situation A: Standard Recovery Mode](#situation-a-recover-accidentally-deleted-files-standard-recovery-mode)** |
| Windows asks to "Format disk" when I plug in my USB/microSD, or I accidentally formatted it | 👉 **[Situation B: Broken or Formatted USB/SD](#situation-b-recover-a-broken-or-formatted-usbsd-card)** |
| Situation A found 0 files, or the folder table was completely wiped | 👉 **[Situation C: Full Deep Carving](#situation-c-when-no-files-appear-in-the-list-full-deep-carving)** |

---

## Situation A: Recover Accidentally Deleted Files (Standard Recovery Mode)

Use this when your drive (`C:`, `D:`, USB drive, etc.) opens normally in Explorer, and only specific files were deleted.

1. Click **`Recover`** in the top bar → select **`Standard Recovery Mode`**.
2. Click the **drive** that lost your files (e.g., `Volume E:`) to start scanning.
3. Once the list appears, check the **Survival Indicator** and **Preview** before recovering:
   * **`● Good` (Green):** High chance of clean, intact recovery.
   * **`▲ Caution` (Amber):** Header looks partially overwritten—check with Preview first.
   * **`■ Lost/0` (Red):** Data blocks are already zeroed out (common on SSDs due to TRIM).
   * Click **`Preview`** on any row to view an instant photo thumbnail, text snippet, or 256-byte hex header before restoring.
4. Check the **checkboxes** next to the files you want back.
5. Choose an **Output Folder**.
   * **Important:** Pick an empty folder on a **different drive** from the one being recovered. Selecting the same drive is automatically blocked to protect your data.
6. Optionally check **`Restore original folder structure`**, then click **`▶ Recover Selected Files`**.
7. Check the color-coded result badge on each row:
   * **Green (`✓ Hash Match`):** Recovered cleanly with verified hash match.
   * **Amber (`⚠ Overwritten/Corrupted`):** Extracted, but parts of the file may have been overwritten after deletion.
   * **Red (`✗ Recovery Failed`):** Data clusters were unrecoverable.

---

## Situation B: Recover a Broken or Formatted USB/SD Card

Repeatedly scanning an unstable or corrupted USB/SD card directly can wear it out further.  
The safest method is a two-step workflow: **1) save a complete `.dd` backup copy onto a healthy drive, then 2) extract your files from that copy.**

### What You Need
* A **healthy drive with more free space than the total capacity of your USB/SD card** (for example, at least 40 GB free on `D:\` for a 32 GB USB drive).

### 1. Save a Safe Backup Copy (`.dd` Image) of the USB/SD Card
1. Click **`Devices`** in the top bar.
2. Find your USB drive or SD card in the table.
   * Your PC's main internal drive is usually `PhysicalDrive0`, while a plugged-in USB/SD card is typically `PhysicalDrive1` or `2`. Double-check the **Model** and **Size (e.g., 32 GB, 64 GB)**.
3. Click **`Select as Imaging Source`** on that row (this switches automatically to the `Imaging` screen).
4. For **`Output Image (.dd)`**, choose a folder on your healthy drive and give it a filename (e.g., `D:\usb_backup\my_usb.dd`).
5. Keep **`Verify output image after write`** checked, then click **`▶ Start Imaging`**.
6. Once finished, **unplug your original damaged USB/SD card and set it aside safely**. Everything else is done safely from `my_usb.dd`.

### 2. Extract Files & Copy Back to Original Folders
1. Click **`Recover`** in the top bar → select **`Forensic Recovery Mode`**.
2. Select `my_usb.dd` as the **`Source Image File`**.
3. Pick a new empty folder for **`Output Folder`** (e.g., `D:\usb_backup\recovered`).
4. Keep both **`Include deep carving of unallocated space`** and **`Auto-generate recovery manifest/reports`** checked, then click **`▶ Start Recovery`**.
5. When recovery completes, two buttons appear in the green summary banner:
   * **`📂 Open Output Folder`:** Opens the sealed forensic output folder (`recovered\files\ART-000001__...`).
   * **`📁 Copy to Original Folders` (Recommended):** Click this button, choose a separate empty folder (e.g., `D:\usb_backup\restored_files`), and click **`▶ Start Copy to Separate Folder`**. It automatically copies your recovered files into their **original folder hierarchy and clean filenames** (without `ART-000001__` prefixes, placing carved files neatly inside `_Carved_Unallocated`) while leaving `recovered\` untouched!

---

## Situation C: When No Files Appear in the List (Full Deep Carving)

If a drive was formatted multiple times or its filesystem directory table is completely destroyed, file names may be gone—but the raw file contents often still exist on disk.  
Deep Carving scans every sector to rescue **photos (JPG/PNG/HEIC), documents (PDF/DOCX/XLSX/PPTX/HWP/HWPX), archives (ZIP/7z), and videos (MP4/MOV)** by their binary signatures.

1. First create a `.dd` image copy as shown in **Situation B-1** (or use an existing image).
2. Open **`Recover`** → **`Forensic Recovery Mode`** and select the image and an empty output folder.
3. Check **both** **`Include deep carving of unallocated space`** AND **`Force full-disk carving`**.
4. Click **`▶ Start Recovery`** and wait for completion. (You can safely stop anytime via **`■ Cancel`** in the progress banner.)

---

## Frequently Asked Questions (Troubleshooting)

**Q. The Start button is disabled or a red banner blocks my output folder.**  
To prevent overwriting your own lost files (or contaminating a sealed `recovered/` evidence folder), saving onto the **same source drive** or inside `recovered/` is blocked automatically. Choose a new empty folder on another drive (`D:\`, external USB/HDD, etc.).

**Q. Deleted files or physical USB drives don't show up at all.**  
Close the app, then **Right-click `forensic-gui.exe` → Run as administrator**. Windows blocks raw volume and physical disk access for non-admin processes.

**Q. A recovered file won't open or is completely blank/zeroed.**  
* **SSD TRIM:** Modern Windows/macOS SSDs automatically erase deleted blocks to `0x00` via TRIM almost immediately after deletion. Once trimmed, no software can reconstruct the zeroed bytes.
* **Cluster Overwrite:** If the drive continued to be used after the file was deleted, new files or OS temporary data may have overwritten parts of the old clusters.
