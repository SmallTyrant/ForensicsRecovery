#![forbid(unsafe_code)]

use std::fs;
use std::process::Command;

use forensic_audit::{compute_file_sha256, CaseManifest, LEGAL_DISCLAIMER};
use forensic_cli::run_from_os_args;
use forensic_core::RecoveryStatus;
use forensic_fs::fat_lfn_short_checksum;
use forensic_io::{acquire_image, AcquireConfig, FaultInjectBlockDevice, MemoryBlockDevice};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

/// Builds a JPEG containing an `APP1` EXIF segment with an embedded `FF D8 ... FF D9` thumbnail,
/// ensuring the carver skips the thumbnail `FF D9` and extracts the full outer JPEG up to the final `FF D9`.
fn build_exif_thumbnail_jpeg() -> Vec<u8> {
    let mut jpg = Vec::from(&[0xFFu8, 0xD8][..]);
    let thumb = [
        0xFFu8, 0xD8, 0xFF, 0xDB, 0x00, 0x04, 0x08, 0x08, 0xFF, 0xDA, 0x00, 0x06, 0x01, 0x01, 0x00,
        0x00, 0x55, 0xFF, 0xD9,
    ];
    let mut app1 = Vec::from(&b"Exif\0\0"[..]);
    app1.extend_from_slice(&thumb);

    jpg.extend_from_slice(&[0xFF, 0xE1]);
    jpg.extend_from_slice(&((app1.len() + 2) as u16).to_be_bytes());
    jpg.extend_from_slice(&app1);

    jpg.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x05, 0x00, 0x11, 0x22]);
    jpg.extend_from_slice(&[
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x20, 0x00, 0x20, 0x01, 0x01, 0x11, 0x00,
    ]);
    jpg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
    jpg.extend_from_slice(&[0xAA, 0xBB, 0xFF, 0x00, 0xCC, 0xDD, 0xEE]);
    jpg.extend_from_slice(&[0xFF, 0xD9]);
    jpg
}

/// Builds a synthetic MBR-partitioned disk image (`2 MiB`) containing a FAT32 partition at `1 MiB` (`LBA 2048`)
/// with:
/// 1. Active normal file (`Active_Case_Note.txt`)
/// 2. Deleted LFN file (`0xE5`, `Deleted_Contract_2026.txt`)
/// 3. Active file destined for BadSector fault injection (`Degraded_Evidence.bin`)
/// 4. Unallocated slack containing a JPEG with an embedded EXIF thumbnail (`FF D9` inside `APP1`)!
fn build_e2e_synthetic_disk() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, u64) {
    let bps = 512usize;
    let total_lbas = 4096usize; // 2 MiB disk
    let part_start_lba = 2048usize; // 1 MiB
    let part_sectors = 2048u32; // 1 MiB FAT32 partition
    let mut disk = vec![0u8; total_lbas * bps];

    // Write MBR at LBA 0 (Primary slot 0: FAT32 LBA 0x0C at LBA 2048, 2048 sectors)
    disk[440..444].copy_from_slice(&0xCAFE_2026u32.to_le_bytes());
    disk[446] = 0x80;
    disk[446 + 4] = 0x0C;
    disk[446 + 8..446 + 12].copy_from_slice(&(part_start_lba as u32).to_le_bytes());
    disk[446 + 12..446 + 16].copy_from_slice(&part_sectors.to_le_bytes());
    disk[510..512].copy_from_slice(&[0x55, 0xAA]);

    // Format FAT32 inside `disk[part_base..]` (reserved = 32, 2 FATs x 4 sectors = 8 -> data at +40 sectors, spc = 2 -> 1024B/cluster)
    let part_base = part_start_lba * bps;
    let reserved = 32usize;
    let fat_secs = 4usize;
    let spc = 2usize;
    let csize = bps * spc;

    let mut vbr = [0u8; 512];
    vbr[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    vbr[3..11].copy_from_slice(b"MSDOS5.0");
    vbr[11..13].copy_from_slice(&512u16.to_le_bytes());
    vbr[13] = spc as u8;
    vbr[14..16].copy_from_slice(&(reserved as u16).to_le_bytes());
    vbr[16] = 2;
    vbr[21] = 0xF8;
    vbr[32..36].copy_from_slice(&part_sectors.to_le_bytes());
    vbr[36..40].copy_from_slice(&(fat_secs as u32).to_le_bytes());
    vbr[44..48].copy_from_slice(&2u32.to_le_bytes());
    vbr[48..50].copy_from_slice(&1u16.to_le_bytes());
    vbr[50..52].copy_from_slice(&6u16.to_le_bytes());
    vbr[82..90].copy_from_slice(b"FAT32   ");
    vbr[510..512].copy_from_slice(&[0x55, 0xAA]);

    disk[part_base..part_base + 512].copy_from_slice(&vbr);
    disk[part_base + 6 * 512..part_base + 7 * 512].copy_from_slice(&vbr);

    let set_fat = |buf: &mut [u8], clus: u32, val: u32| {
        let f1 = part_base + reserved * bps + (clus as usize) * 4;
        let f2 = part_base + (reserved + fat_secs) * bps + (clus as usize) * 4;
        buf[f1..f1 + 4].copy_from_slice(&val.to_le_bytes());
        buf[f2..f2 + 4].copy_from_slice(&val.to_le_bytes());
    };
    set_fat(&mut disk, 0, 0x0FFF_FFF8);
    set_fat(&mut disk, 1, 0x0FFF_FFFF);
    set_fat(&mut disk, 2, 0x0FFF_FFFF); // Root Dir at Cluster 2

    let data_base = part_base + (reserved + 2 * fat_secs) * bps;
    let clus_off = |c: u32| -> usize { data_base + ((c as usize) - 2) * csize };

    let append_dir_entry = |buf: &mut [u8],
                            slot_idx: &mut usize,
                            short_11: &[u8; 11],
                            lfn: &str,
                            first_cluster: u32,
                            size: u32,
                            deleted: bool| {
        let root_off = clus_off(2);
        let chk = fat_lfn_short_checksum(short_11);
        let mut utf16: Vec<u16> = lfn.encode_utf16().collect();
        let slots = utf16.len().div_ceil(13);
        if utf16.len() < slots * 13 {
            utf16.push(0x0000);
            while utf16.len() < slots * 13 {
                utf16.push(0xFFFF);
            }
        }
        for seq in (1..=slots).rev() {
            let part = &utf16[(seq - 1) * 13..seq * 13];
            let mut lslot = [0u8; 32];
            lslot[0] = if deleted {
                0xE5
            } else if seq == slots {
                (seq as u8) | 0x40
            } else {
                seq as u8
            };
            lslot[11] = 0x0F;
            lslot[13] = chk;
            for i in 0..5 {
                lslot[1 + i * 2..3 + i * 2].copy_from_slice(&part[i].to_le_bytes());
            }
            for i in 0..6 {
                lslot[14 + i * 2..16 + i * 2].copy_from_slice(&part[5 + i].to_le_bytes());
            }
            for i in 0..2 {
                lslot[28 + i * 2..30 + i * 2].copy_from_slice(&part[11 + i].to_le_bytes());
            }
            let dst = root_off + (*slot_idx) * 32;
            buf[dst..dst + 32].copy_from_slice(&lslot);
            *slot_idx += 1;
        }

        let mut sslot = [0u8; 32];
        sslot[0..11].copy_from_slice(short_11);
        if deleted {
            sslot[0] = 0xE5;
        }
        sslot[11] = 0x20;
        let date: u16 = (46 << 9) | (12 << 5) | 30;
        sslot[16..18].copy_from_slice(&date.to_le_bytes());
        sslot[24..26].copy_from_slice(&date.to_le_bytes());
        sslot[26..28].copy_from_slice(&(first_cluster as u16).to_le_bytes());
        sslot[28..32].copy_from_slice(&size.to_le_bytes());
        let dst = root_off + (*slot_idx) * 32;
        buf[dst..dst + 32].copy_from_slice(&sslot);
        *slot_idx += 1;
    };

    let mut dir_cursor = 0usize;

    // 1. Active file at Cluster 3 (`700` bytes)
    let active_data = b"Active forensic record content verified end-to-end.".repeat(13);
    disk[clus_off(3)..clus_off(3) + active_data.len()].copy_from_slice(&active_data);
    set_fat(&mut disk, 3, 0x0FFF_FFFF);
    append_dir_entry(
        &mut disk,
        &mut dir_cursor,
        b"ACTIVE~1TXT",
        "Active_Case_Note.txt",
        3,
        active_data.len() as u32,
        false,
    );

    // 2. Deleted file (`0xE5` + LFN) at Cluster 4 (`850` bytes, FAT zeroed on delete)
    let deleted_data = b"Deleted contract evidence recovered cleanly from FAT32.".repeat(15);
    disk[clus_off(4)..clus_off(4) + deleted_data.len()].copy_from_slice(&deleted_data);
    set_fat(&mut disk, 4, 0x0000_0000);
    append_dir_entry(
        &mut disk,
        &mut dir_cursor,
        b"DELCON~1TXT",
        "Deleted_Contract_2026.txt",
        4,
        deleted_data.len() as u32,
        true,
    );

    // 3. Active 2-sector (`1024`B) file at Cluster 5 whose 2nd sector (`+512`) will suffer a permanent BadSector!
    let degraded_orig: Vec<u8> = (0..1024usize).map(|i| ((i % 251) + 1) as u8).collect();
    disk[clus_off(5)..clus_off(5) + 1024].copy_from_slice(&degraded_orig);
    set_fat(&mut disk, 5, 0x0FFF_FFFF);
    append_dir_entry(
        &mut disk,
        &mut dir_cursor,
        b"DEGRAD~1BIN",
        "Degraded_Evidence.bin",
        5,
        1024,
        false,
    );
    let bad_sector_index = ((clus_off(5) + 512) / bps) as u64;

    // 4. Unallocated carved target at Cluster 20: JPEG with embedded EXIF thumbnail (`FF D9` inside `APP1`)!
    let carved_jpeg = build_exif_thumbnail_jpeg();
    let carve_off = clus_off(20);
    disk[carve_off..carve_off + carved_jpeg.len()].copy_from_slice(&carved_jpeg);

    (
        disk,
        active_data,
        deleted_data,
        carved_jpeg,
        bad_sector_index,
    )
}

#[test]
fn end_to_end_acquire_scan_recover_exports_and_verify_audit_tamper_detection() -> TestResult {
    let tmp = TempDir::new()?;
    let (raw_disk_bytes, active_gt, deleted_gt, carved_jpeg_gt, bad_sec_lba) =
        build_e2e_synthetic_disk();

    // ========================================================================
    // Step 1: Acquire synthetic disk with injected permanent BadSector -> RAW `.dd` + `.mapfile.json` + `.manifest.json`
    // ========================================================================
    let mem_src = MemoryBlockDevice::new("synth-usb-e2e", 512, raw_disk_bytes)?;
    let faulty_src = FaultInjectBlockDevice::new(Box::new(mem_src));
    faulty_src.inject_permanent_bad_sectors(bad_sec_lba, 1)?;

    let acquired_img_path = tmp.path().join("acquired").join("evidence.dd");
    let mut acq_cfg = AcquireConfig::new(
        "CASE-E2E-2026",
        "EVID-USB-01",
        "examiner_jung",
        acquired_img_path.clone(),
    );
    acq_cfg.chunk_size_bytes = 64 * 1024;
    let acq_report = acquire_image(&faulty_src, acq_cfg)?;

    assert!(acq_report.final_verification_pass_executed);
    assert_eq!(acq_report.final_bad_sector_count, 1);
    assert_eq!(
        acq_report.final_digests.sha256,
        compute_file_sha256(&acquired_img_path)?
    );

    // Verify acquisition audit log via CLI `verify-audit`
    let acq_verify_out = run_from_os_args([
        "forensic-cli",
        "verify-audit",
        "--audit-log",
        &acq_report.audit_log_path.display().to_string(),
        "--manifest",
        &acq_report.manifest_path.display().to_string(),
    ])?;
    assert!(acq_verify_out.contains("PASSED"));
    assert!(acq_verify_out.contains(LEGAL_DISCLAIMER));

    // ========================================================================
    // Step 2: `forensic-cli scan` on acquired image
    // ========================================================================
    let scan_out = run_from_os_args([
        "forensic-cli",
        "scan",
        "--input",
        &acquired_img_path.display().to_string(),
    ])?;
    assert!(scan_out.contains("Partition #0"));
    assert!(scan_out.contains("detected_fs=FAT32"));
    assert!(scan_out.contains(LEGAL_DISCLAIMER));

    // ========================================================================
    // Step 3: `forensic-cli recover` (FS + Unallocated Carving + CSV / JSONL / SQLite exports)
    // ========================================================================
    let recover_dir = tmp.path().join("recovered_case");
    let csv_path = recover_dir.join("artifacts.csv");
    let jsonl_path = recover_dir.join("artifacts.jsonl");
    let sqlite_path = recover_dir.join("artifacts.sqlite");

    let recover_out = run_from_os_args([
        "forensic-cli",
        "recover",
        "--input",
        &acquired_img_path.display().to_string(),
        "--mapfile",
        &acq_report.mapfile_path.display().to_string(),
        "--output-dir",
        &recover_dir.display().to_string(),
        "--carve",
        "--carve-scope",
        "unallocated",
        "--export-csv",
        &csv_path.display().to_string(),
        "--export-jsonl",
        &jsonl_path.display().to_string(),
        "--export-sqlite",
        &sqlite_path.display().to_string(),
        "--operator",
        "examiner_jung",
        "--case-id",
        "CASE-E2E-2026",
    ])?;
    assert!(recover_out.contains(LEGAL_DISCLAIMER));

    // Parse exported JSONL records and verify every single artifact & SHA-256!
    let jsonl_text = fs::read_to_string(&jsonl_path)?;
    let records: Vec<forensic_core::ArtifactRecord> = jsonl_text
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;

    // Expect 4 artifacts: Active_Case_Note.txt, Deleted_Contract_2026.txt, Degraded_Evidence.bin, and Carved EXIF JPEG!
    assert_eq!(records.len(), 4);

    let r_active = records
        .iter()
        .find(|r| r.file_name == "Active_Case_Note.txt")
        .ok_or("missing active file")?;
    assert_eq!(r_active.status, RecoveryStatus::CompleteUnverified);
    assert_eq!(r_active.sha256_recovered, Some(sha256_hex(&active_gt)));

    let r_deleted = records
        .iter()
        .find(|r| r.file_name == "Deleted_Contract_2026.txt")
        .ok_or("missing deleted file")?;
    assert_eq!(r_deleted.discovery_method, "FAT32_Deleted");
    assert_eq!(r_deleted.status, RecoveryStatus::CompleteUnverified);
    assert_eq!(r_deleted.sha256_recovered, Some(sha256_hex(&deleted_gt)));

    let r_degraded = records
        .iter()
        .find(|r| r.file_name == "Degraded_Evidence.bin")
        .ok_or("missing degraded file")?;
    assert!(matches!(
        r_degraded.status,
        RecoveryStatus::PartialBadSector {
            readable_bytes: 512,
            total_bytes: 1024,
            ..
        }
    ));
    assert_eq!(r_degraded.coverage_bps, 5000);
    assert_eq!(r_degraded.bad_sector_count, 1);

    let r_carved_jpg = records
        .iter()
        .find(|r| r.discovery_method == "Carving_JPEG")
        .ok_or("missing carved JPEG")?;
    assert_eq!(r_carved_jpg.original_path, "[Unallocated]");
    assert_eq!(r_carved_jpg.status, RecoveryStatus::VerifiedFull);
    // Crucial check: full outer JPEG recovered (NOT truncated at EXIF thumbnail FF D9!)
    assert_eq!(r_carved_jpg.recovered_bytes, carved_jpeg_gt.len() as u64);
    assert_eq!(
        r_carved_jpg.sha256_recovered,
        Some(sha256_hex(&carved_jpeg_gt))
    );

    // Verify CSV & bundled SQLite database contents + self-SHA-256 hashes sealed in `recover.manifest.json`
    assert!(csv_path.exists());
    let conn = Connection::open(&sqlite_path)?;
    let sqlite_count: i64 =
        conn.query_row("SELECT COUNT(*) FROM artifacts", [], |row| row.get(0))?;
    assert_eq!(sqlite_count, 4);
    let sqlite_disclaimer: String = conn.query_row(
        "SELECT value FROM report_metadata WHERE key = 'legal_disclaimer'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(sqlite_disclaimer, LEGAL_DISCLAIMER);
    conn.close().map_err(|(_, e)| e)?;

    let recover_manifest_path = recover_dir.join("recover.manifest.json");
    let recover_audit_path = recover_dir.join("recover.audit.jsonl");
    let rec_manifest: CaseManifest =
        serde_json::from_str(&fs::read_to_string(&recover_manifest_path)?)?;

    assert_eq!(
        rec_manifest
            .exported_artifact_hashes
            .get("exports/artifacts.csv"),
        Some(&compute_file_sha256(&csv_path)?)
    );
    assert_eq!(
        rec_manifest
            .exported_artifact_hashes
            .get("exports/artifacts.jsonl"),
        Some(&compute_file_sha256(&jsonl_path)?)
    );
    assert_eq!(
        rec_manifest
            .exported_artifact_hashes
            .get("exports/artifacts.sqlite"),
        Some(&compute_file_sha256(&sqlite_path)?)
    );

    // ========================================================================
    // Step 4: Spawn `forensic-cli verify-audit` binary process & check exact exit codes
    // ========================================================================
    let cli_exe = env!("CARGO_BIN_EXE_forensic-cli");

    // (A) Intact audit log + manifest -> Exit code 0
    let ok_status = Command::new(cli_exe)
        .args([
            "verify-audit",
            "--audit-log",
            &recover_audit_path.display().to_string(),
            "--manifest",
            &recover_manifest_path.display().to_string(),
        ])
        .output()?;
    assert!(
        ok_status.status.success(),
        "expected verify-audit exit 0, stderr={}",
        String::from_utf8_lossy(&ok_status.stderr)
    );

    // (B) 1-byte modification in the middle of audit JSONL -> Non-zero exit code!
    let original_audit = fs::read_to_string(&recover_audit_path)?;
    let tampered_middle_path = tmp.path().join("tampered_middle.audit.jsonl");
    let tampered_middle =
        original_audit.replacen("Active_Case_Note.txt", "Active_Case_Note.txX", 1);
    assert_ne!(original_audit, tampered_middle);
    fs::write(&tampered_middle_path, &tampered_middle)?;

    let bad_middle_out = Command::new(cli_exe)
        .args([
            "verify-audit",
            "--audit-log",
            &tampered_middle_path.display().to_string(),
            "--manifest",
            &recover_manifest_path.display().to_string(),
        ])
        .output()?;
    assert!(
        !bad_middle_out.status.success(),
        "expected non-zero exit code on 1-byte audit tamper"
    );

    // (C) Tail Truncation (delete last line of audit JSONL) -> Non-zero exit code!
    let mut audit_lines: Vec<&str> = original_audit.lines().collect();
    audit_lines.pop();
    let truncated_audit_path = tmp.path().join("tail_truncated.audit.jsonl");
    fs::write(&truncated_audit_path, audit_lines.join("\n") + "\n")?;

    let bad_tail_out = Command::new(cli_exe)
        .args([
            "verify-audit",
            "--audit-log",
            &truncated_audit_path.display().to_string(),
            "--manifest",
            &recover_manifest_path.display().to_string(),
        ])
        .output()?;
    assert!(
        !bad_tail_out.status.success(),
        "expected non-zero exit code on tail-truncated audit log"
    );

    // (D) Auto-generated Ed25519 signature + `.pubkey.hex` sidecar + Court HTML Certificate exist & verify!
    let cert_html_path = recover_dir.join("evidence_certificate.html");
    assert!(cert_html_path.is_file());
    let cert_html = fs::read_to_string(&cert_html_path)?;
    assert!(cert_html.contains("디지털 증거 복구 및 해시 무결성 확인서"));
    assert!(cert_html.contains(LEGAL_DISCLAIMER));

    let pubkey_hex = fs::read_to_string(recover_dir.join("recover.manifest.json.pubkey.hex"))?;
    let ok_with_pk = Command::new(cli_exe)
        .args([
            "verify-audit",
            "--audit-log",
            &recover_audit_path.display().to_string(),
            "--manifest",
            &recover_manifest_path.display().to_string(),
            "--pubkey",
            pubkey_hex.trim(),
        ])
        .output()?;
    assert!(ok_with_pk.status.success());

    // (E) 1-byte tampering of an actual recovered evidence file on disk (`files/ART-...`) -> Non-zero exit code!
    let active_on_disk = r_active
        .recovered_local_path
        .as_deref()
        .ok_or("missing recovered_local_path")?;
    let mut disk_bytes = fs::read(active_on_disk)?;
    disk_bytes[0] ^= 0xFF;
    fs::write(active_on_disk, &disk_bytes)?;

    let tampered_file_out = Command::new(cli_exe)
        .args([
            "verify-audit",
            "--audit-log",
            &recover_audit_path.display().to_string(),
            "--manifest",
            &recover_manifest_path.display().to_string(),
        ])
        .output()?;
    assert!(
        !tampered_file_out.status.success(),
        "expected non-zero exit code when a sealed recovered file on disk is modified by 1 byte"
    );

    Ok(())
}

#[test]
fn legal_admissibility_patches_persistent_key_exports_deletion_source_hash_cert_and_write_probe(
) -> TestResult {
    use forensic_audit::Ed25519KeyPair;
    use forensic_io::{probe_os_device_write_protection, OsWriteProtectionStatus};

    let tmp = TempDir::new()?;
    let (disk_bytes, _, _, _, _) = build_e2e_synthetic_disk();
    let src_img = tmp.path().join("raw_evidence.dd");
    fs::write(&src_img, &disk_bytes)?;
    let src_sha256 = compute_file_sha256(&src_img)?;

    // 1. OS write-protection probe on a regular file reports NonPhysicalFileOrUnavailable
    assert_eq!(
        probe_os_device_write_protection(&src_img.display().to_string()),
        OsWriteProtectionStatus::NonPhysicalFileOrUnavailable
    );

    // 2. Generate a persistent examiner Ed25519 keypair via `keygen`
    let key_file = tmp.path().join("examiner_ed25519.key");
    let keygen_out = run_from_os_args([
        "forensic-cli",
        "keygen",
        "--output",
        &key_file.display().to_string(),
    ])?;
    assert!(keygen_out.contains("Persistent Examiner Ed25519 Keypair Generated"));
    assert!(key_file.is_file());
    let pub_file = tmp.path().join("examiner_ed25519.key.pub");
    assert!(pub_file.is_file());
    let expected_pub = fs::read_to_string(&pub_file)?.trim().to_string();
    let loaded_kp = Ed25519KeyPair::from_secret_file(&key_file)?;
    assert_eq!(loaded_kp.public_key_hex(), expected_pub);

    // 3. Acquire with persistent examiner signing key + write-blocker probe
    let acq_out = tmp.path().join("acq").join("sealed.dd");
    let acq_text = run_from_os_args([
        "forensic-cli",
        "acquire",
        "--source",
        &src_img.display().to_string(),
        "--output",
        &acq_out.display().to_string(),
        "--write-blocker-used",
        "--signing-key-file",
        &key_file.display().to_string(),
        "--case-id",
        "CASE-COURT-2027",
        "--operator",
        "examiner_kim",
    ])?;
    assert!(acq_text.contains("Write-Protection Probe: non_physical_or_unavailable"));

    let acq_manifest_path = tmp.path().join("acq").join("sealed.dd.manifest.json");
    let acq_manifest: CaseManifest =
        serde_json::from_str(&fs::read_to_string(&acq_manifest_path)?)?;
    assert_eq!(
        acq_manifest
            .signature
            .as_ref()
            .map(|s| s.public_key_hex.as_str()),
        Some(expected_pub.as_str())
    );
    let acq_notes = acq_manifest.case_info.notes.as_deref().unwrap_or("");
    assert!(acq_notes.contains("key_mode=persistent_examiner_key"));
    assert!(acq_notes.contains("hardware_write_blocker_declared=true"));
    assert!(acq_notes.contains("os_write_protection_probe=non_physical_or_unavailable"));

    // Verify real-time audit log timestamps exist, acquisition HTML certificate is sealed, and acquire verifies with persistent public key
    let acq_cert_path = tmp.path().join("acq").join("sealed.dd.certificate.html");
    assert!(
        acq_cert_path.is_file(),
        "acquire must generate a sealed Court HTML Certificate"
    );
    let acq_cert_html = fs::read_to_string(&acq_cert_path)?;
    assert!(acq_cert_html.contains(&expected_pub));
    assert!(acq_cert_html.contains("Event seq=#"));

    let acq_audit_path = tmp.path().join("acq").join("sealed.dd.audit.jsonl");
    let verify_acq = run_from_os_args([
        "forensic-cli",
        "verify-audit",
        "--audit-log",
        &acq_audit_path.display().to_string(),
        "--manifest",
        &acq_manifest_path.display().to_string(),
        "--pubkey",
        &expected_pub,
    ])?;
    assert!(verify_acq.contains("PASSED"));

    // 3b. Generate RFC 3161 .tsq query for acquire manifest via `tsa-query`
    let tsq_path = tmp.path().join("acq").join("sealed.tsq");
    let tsq_out = run_from_os_args([
        "forensic-cli",
        "tsa-query",
        "--manifest",
        &acq_manifest_path.display().to_string(),
        "--output",
        &tsq_path.display().to_string(),
    ])?;
    assert!(tsq_out.contains("RFC 3161 Timestamp Query (.tsq) Generated"));
    assert!(tsq_path.is_file());
    assert_eq!(fs::read(&tsq_path)?.len(), 59);

    // 4. Recover with persistent examiner key + exports CSV/SQLite + inspect Court HTML Certificate
    let rec_dir = tmp.path().join("recovered_court");
    let csv_path = rec_dir.join("artifacts.csv");
    let sqlite_path = rec_dir.join("artifacts.sqlite");
    let _rec_text = run_from_os_args([
        "forensic-cli",
        "recover",
        "--input",
        &acq_out.display().to_string(),
        "--output-dir",
        &rec_dir.display().to_string(),
        "--export-csv",
        &csv_path.display().to_string(),
        "--export-sqlite",
        &sqlite_path.display().to_string(),
        "--signing-key-file",
        &key_file.display().to_string(),
        "--case-id",
        "CASE-COURT-2027",
        "--operator",
        "examiner_kim",
    ])?;

    let cert_html = fs::read_to_string(rec_dir.join("evidence_certificate.html"))?;
    assert!(
        cert_html.contains(&src_sha256),
        "evidence_certificate.html must bind the authoritative source image SHA-256"
    );
    assert!(
        cert_html.contains(&expected_pub),
        "evidence_certificate.html must embed the manifest Ed25519 public key"
    );
    assert!(
        cert_html.contains("Persistent Examiner Key"),
        "evidence_certificate.html must state persistent examiner key provenance"
    );
    assert!(
        cert_html.contains("Event seq=#"),
        "evidence_certificate.html must clearly label the audit chain event sequence number"
    );

    // 4a. Copy entire recovered folder to a completely different directory & delete original -> portability PASS!
    let moved_dir = tmp.path().join("moved_evidence_copy");
    fs::create_dir_all(moved_dir.join("files"))?;
    for entry in fs::read_dir(&rec_dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_file() {
            fs::copy(&p, moved_dir.join(entry.file_name()))?;
        }
    }
    for entry in fs::read_dir(rec_dir.join("files"))? {
        let entry = entry?;
        let p = entry.path();
        if p.is_file() {
            fs::copy(&p, moved_dir.join("files").join(entry.file_name()))?;
        }
    }
    fs::remove_dir_all(&rec_dir)?;

    let moved_audit = moved_dir.join("recover.audit.jsonl");
    let moved_manifest = moved_dir.join("recover.manifest.json");

    // 4b. Pubkey branch ①: matching external trusted pubkey -> PASS (EXTERNAL_TRUSTED_PUBKEY)
    let ver_ok = run_from_os_args([
        "forensic-cli",
        "verify-audit",
        "--audit-log",
        &moved_audit.display().to_string(),
        "--manifest",
        &moved_manifest.display().to_string(),
        "--pubkey",
        &expected_pub,
    ])?;
    assert!(ver_ok.contains("PASSED"));
    assert!(ver_ok.contains("EXTERNAL_TRUSTED_PUBKEY"));

    // 4c. Pubkey branch ②: 1-char flipped pubkey -> FAIL
    let mut bad_pub_chars: Vec<char> = expected_pub.chars().collect();
    bad_pub_chars[0] = if bad_pub_chars[0] == 'a' { 'b' } else { 'a' };
    let bad_pub: String = bad_pub_chars.into_iter().collect();
    let ver_bad_pub = run_from_os_args([
        "forensic-cli",
        "verify-audit",
        "--audit-log",
        &moved_audit.display().to_string(),
        "--manifest",
        &moved_manifest.display().to_string(),
        "--pubkey",
        &bad_pub,
    ]);
    assert!(
        ver_bad_pub.is_err(),
        "1-char wrong --pubkey MUST fail verify-audit"
    );

    // 4d. Pubkey branch ③: omitted --pubkey -> PASS with explicit EMBEDDED_MANIFEST_PUBKEY_ONLY WARNING
    let ver_no_pub = run_from_os_args([
        "forensic-cli",
        "verify-audit",
        "--audit-log",
        &moved_audit.display().to_string(),
        "--manifest",
        &moved_manifest.display().to_string(),
    ])?;
    assert!(ver_no_pub.contains("PASSED"));
    assert!(ver_no_pub.contains("EMBEDDED_MANIFEST_PUBKEY_ONLY"));
    assert!(ver_no_pub.contains("WARNING:"));

    // 4e. 1-byte tamper inside `evidence_certificate.html` -> FAIL, then restore -> PASS
    let moved_cert = moved_dir.join("evidence_certificate.html");
    let orig_cert_bytes = fs::read(&moved_cert)?;
    let mut tampered_cert = orig_cert_bytes.clone();
    if let Some(pos) = String::from_utf8_lossy(&tampered_cert).find(&src_sha256) {
        tampered_cert[pos] = if tampered_cert[pos] == b'a' {
            b'b'
        } else {
            b'a'
        };
    }
    fs::write(&moved_cert, &tampered_cert)?;
    let ver_cert_tamper = run_from_os_args([
        "forensic-cli",
        "verify-audit",
        "--audit-log",
        &moved_audit.display().to_string(),
        "--manifest",
        &moved_manifest.display().to_string(),
        "--pubkey",
        &expected_pub,
    ]);
    assert!(
        ver_cert_tamper.is_err(),
        "1-byte hash tamper in evidence_certificate.html MUST fail verify-audit"
    );
    fs::write(&moved_cert, &orig_cert_bytes)?;

    // 5. Deleting sealed `exports/` files (`artifacts.csv` and `artifacts.sqlite`) MUST fail `verify-audit`!
    let moved_csv = moved_dir.join("artifacts.csv");
    let orig_csv = fs::read(&moved_csv)?;
    fs::remove_file(&moved_csv)?;
    let ver_after_csv_delete = run_from_os_args([
        "forensic-cli",
        "verify-audit",
        "--audit-log",
        &moved_audit.display().to_string(),
        "--manifest",
        &moved_manifest.display().to_string(),
        "--pubkey",
        &expected_pub,
    ]);
    assert!(
        ver_after_csv_delete.is_err(),
        "deleting sealed exports/artifacts.csv MUST be rejected by verify-audit!"
    );
    fs::write(&moved_csv, &orig_csv)?;

    let moved_sqlite = moved_dir.join("artifacts.sqlite");
    fs::remove_file(&moved_sqlite)?;
    let ver_after_sqlite_delete = run_from_os_args([
        "forensic-cli",
        "verify-audit",
        "--audit-log",
        &moved_audit.display().to_string(),
        "--manifest",
        &moved_manifest.display().to_string(),
        "--pubkey",
        &expected_pub,
    ]);
    assert!(
        ver_after_sqlite_delete.is_err(),
        "deleting sealed exports/artifacts.sqlite MUST be rejected by verify-audit!"
    );

    Ok(())
}
