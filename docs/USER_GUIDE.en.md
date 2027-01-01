# Beginner's File Recovery Guide (`forensic-gui.exe`)

[한국어](USER_GUIDE.md) | English | [日本語](USER_GUIDE.ja.md)

This guide walks you through recovering deleted files or rescuing data from a damaged USB drive or SD card using simple mouse clicks—no command-line experience required.  
When data disappears, clicking the wrong button can overwrite what is still recoverable. **Stop and check the 3 rules below first**, then follow the steps in order.

---

## Step 0: 3 Things You Must NEVER Do Before Recovery

1. **Always click [Cancel] on "You need to format the disk" or "Initialize Disk" pop-ups.**
   * Confirming a format prompt on a USB drive or SD card can drastically reduce your chances of recovery.
2. **Do not save anything new to the drive where you lost your files.**
   * Saving new files or installing software on the same drive can overwrite the hidden space where deleted files still sit, destroying them permanently.
   * Prepare a **separate, healthy drive with enough free space** (such as another USB drive, an external hard drive, or your `D:` drive) to save the recovered files.
3. **If a hard drive is making clicking or grinding noises, power it off immediately and contact a professional recovery lab.**
   * Clicking sounds usually indicate physical hardware failure. Running any recovery software on a mechanically failing drive will only make the damage worse.

---

## Step 1: Download and Run the Program

1. Download **`forensic-gui.exe`** from the GitHub **Releases** page.
   * **Important:** Save the program to a healthy drive (for example, your Desktop or `D:` drive), **not** to the USB drive or disk you are trying to recover.
2. **Right-click `forensic-gui.exe` → click [Run as administrator].**
   * Double-clicking normally only lets Windows show files still inside the Recycle Bin. To recover permanently deleted files (`Shift+Delete` or emptied Recycle Bin) or scan a broken USB drive, you must run it as an administrator.
3. **If a blue "Windows protected your PC" pop-up appears:**
   * Because this is a free, open-source program without a paid commercial certificate, Windows SmartScreen may show a default warning.
   * Click **`More info`** on the left, then click **`Run anyway`** at the bottom.

> If the app opens in Korean or Japanese, click **`⚙ Settings`** in the top-right menu and select **`English`**.  
> You can also click the **`[?]`** icon next to any button to see a plain-language explanation of what it does.

---

## Step 2: Pick the Situation That Matches Yours

| What happened? | Follow this guide |
| :--- | :--- |
| I accidentally deleted photos or documents and emptied the Recycle Bin (the drive still opens normally) | 👉 **[Scenario A: Standard Recovery Mode](#scenario-a-recovering-accidentally-deleted-files-standard-recovery-mode)** |
| My USB drive or microSD card asks to be formatted, won't open, or was accidentally formatted | 👉 **[Scenario B: Broken or Formatted USB or SD Card](#scenario-b-recovering-a-broken-or-formatted-usb-or-sd-card)** |
| I tried Scenario A, but nothing showed up or the recovered files were broken | 👉 **[Scenario C: Full Forced Recovery](#scenario-c-nothing-shows-up-in-the-list-full-forced-recovery)** |

---

## Scenario A: Recovering Accidentally Deleted Files (Standard Recovery Mode)

Use this when your drive (`C:`, `D:`, USB drive, etc.) still opens normally, and only specific files were deleted.

1. In the top menu, click **`File Recovery`** → **`Standard Recovery Mode`**.
2. Select the drive where the files were lost (for example, your `E:` USB drive) to start scanning.
3. Once the scan finishes, check the **status indicator** and **Preview** before recovering:
   * **`● Good` (Green):** High chance of clean recovery.
   * **`▲ Caution` (Yellow):** Parts of the file may have been overwritten—use Preview to check first.
   * **`■ Lost/0` (Red):** The data area is already empty and likely unrecoverable.
   * Click **`Preview`** on the right side of any row to check whether a photo thumbnail or document header is still intact before saving it.
4. Check the boxes next to the files you want back.
5. Choose a **Save Folder**.
   * **Important:** You **must** choose a folder on a **different drive** from the one you are scanning. Selecting the same drive is blocked automatically to protect your remaining data.
6. Check **`Restore original folder structure`** if you want files sorted back into their original folders, then click **`▶ Recover Selected Files`**.
7. Check the row color when finished:
   * **Green (`✓ Hash Match`):** Recovered cleanly.
   * **Orange (`⚠ Overwritten/Corrupted`):** Extracted, but the contents may be damaged.
   * **Red (`✗ Recovery Failed`):** Could not be recovered.

---

## Scenario B: Recovering a Broken or Formatted USB or SD Card

Repeatedly scanning an unstable or broken USB/SD card can push it into complete failure.  
Instead, you will **make one safe copy (`.dd` image file) of the entire USB drive onto your computer**, unplug the fragile USB drive, and pull your files out of that safe copy.

### What You Need
* A healthy drive with **more free space than the total size of the broken USB/SD card** (for example, a 32 GB USB drive needs at least 40 GB of free space on your `D:` drive).

### Part 1: Create a Safe Copy (`.dd` Image) of the Broken Drive
1. Click **`Storage Devices`** in the top menu.
2. Find your broken USB drive or SD card in the list.
   * Your main PC drive is usually `PhysicalDrive0`, while a plugged-in USB drive is typically `PhysicalDrive1` or `2`. Check the **model name and capacity (e.g., 32 GB, 64 GB)** carefully to make sure you pick the right one.
3. Click **`Select as Imaging Source`** on the right side of that row. (This takes you straight to the `Disk Imaging` screen.)
4. Under **`Output Image (.dd)`**, pick a folder on your healthy drive and type a filename (for example, `D:\usb_backup\my_usb.dd`).
5. Leave **`Verify full image after writing`** checked and click **`▶ Start Imaging`**.
6. Once finished, **safely unplug the broken USB drive and set it aside.** From this point on, you will only work on the `my_usb.dd` copy.

### Part 2: Extract Your Files from the Copy
1. Click **`File Recovery`** → **`Forensic Recovery Mode`** in the top menu.
2. For **`Source Image File`**, select the `my_usb.dd` file you just created.
3. For **`Output Folder`**, choose a new empty folder on your healthy drive (for example, `D:\usb_backup\recovered`).
4. Check both of these options:
   * **`Include deep carving of unallocated space`** (finds photos, documents, and videos even when filenames are gone)
   * **`Auto-generate recovery manifest/reports`**
5. Click **`▶ Start Recovery`**.
6. When it finishes, click **`📂 Open Output Folder`** and open the `files` folder to check your recovered data.
   * Filenames will have an ID prefix like `ART-000001__`. Copy the files you want to another folder and remove the prefix before using them.

---

## Scenario C: Nothing Shows Up in the List (Full Forced Recovery)

Use this as a last resort when a drive was formatted multiple times or its file structure is completely destroyed.  
Original filenames and folders cannot be restored here, but the program will scan every byte of the drive to rescue recognizable **photos (JPG/PNG/HEIC), documents (PDF/DOCX/XLSX/PPTX/HWP/HWPX), archives (ZIP/7z), and videos (MP4/MOV)**.

1. Follow **Scenario B — Part 1** first to create a safe `.dd` copy (or use an existing image file).
2. Go to **`File Recovery`** → **`Forensic Recovery Mode`** and select your image file and output folder.
3. Check **both** **`Include deep carving of unallocated space`** and **`Force full-disk carving`**.
4. Click **`▶ Start Recovery`** and wait for it to finish. (Large drives can take a while; if you need to stop, click **`■ Cancel`** in the top banner.)

---

## Frequently Asked Questions (Troubleshooting)

**Q. The recovery button won't work or says saving is blocked.**  
Saving is blocked if your Save Folder is on the **same drive** where the files were deleted. Pick a folder on a different drive (such as `D:\` or another USB drive).

**Q. My deleted files don't show up in the list at all.**  
You may have launched `forensic-gui.exe` by double-clicking it normally. Close the program, **right-click it, and choose [Run as administrator]**, then scan again.

**Q. A file was recovered, but it won't open or shows up blank (0 bytes / black image).**  
This usually happens for one of two reasons:
* **SSD TRIM:** Modern laptop and PC SSDs automatically wipe deleted data blocks to zeros (`TRIM`) almost immediately after deletion. The filename may still appear in the list, but the actual contents are already gone and cannot be recovered by any software.
* **Overwritten data:** New files were saved onto the drive after deletion, replacing the original data.

**Q. The scan is taking too long. Is it safe to close the app?**  
Do not force-kill the program. Click **`■ Cancel`** in the top progress banner to stop safely. Because the program never writes to your original drive, canceling will not harm your disk.