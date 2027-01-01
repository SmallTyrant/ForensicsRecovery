#![forbid(unsafe_code)]

use std::fs;

use forensic_audit::{
    compute_file_sha256, verify_chain_with_manifest, Ed25519KeyPair, LEGAL_DISCLAIMER,
};
use forensic_core::{BlockDevice, ByteRange, ReadStatus};
use forensic_io::{
    acquire_image, clone_disk_to_disk, compute_target_fingerprint_token,
    hash_image_files_end_to_end, is_linux_whole_disk_name, is_macos_raw_whole_disk_name,
    is_same_or_child_raw_device, is_windows_physical_drive_path, validate_output_isolation,
    AcquireConfig, AlignedBuffer, Blake3Hasher, CloneConfig, CloneTargetDevice,
    FaultInjectBlockDevice, FileBlockDevice, FileCloneTarget, HashDeterminationMethod, IoError,
    IoResult, MapExtent, Mapfile, Md5Hasher, MemoryBlockDevice, MultiHasher, SectorState,
    TailHandlingPolicy, TailStatus, TargetDeviceIdentity, WindowsVolumeLockGuidance,
    PAGE_ALIGNMENT,
};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Builds deterministic pseudo-random non-zero test payload with explicit genuine all-zero regions.
fn build_structured_source_bytes(total_sectors: usize, zero_sector_indices: &[usize]) -> Vec<u8> {
    let sector_size = 512usize;
    let mut data = vec![0u8; total_sectors * sector_size];
    for sec in 0..total_sectors {
        let start = sec * sector_size;
        let slice = &mut data[start..start + sector_size];
        if zero_sector_indices.contains(&sec) {
            slice.fill(0x00);
        } else {
            for (i, byte) in slice.iter_mut().enumerate() {
                // Guaranteed non-zero deterministic pattern (`1..=255`)
                let v = (((sec * 37 + i * 13 + 7) % 255) + 1) as u8;
                *byte = v;
            }
        }
    }
    data
}

#[test]
fn aligned_buffer_4096_alignment_and_streaming_bounds() -> TestResult {
    let mut buf_1m = AlignedBuffer::new_1mb()?;
    assert_eq!(buf_1m.alignment(), PAGE_ALIGNMENT);
    assert!(buf_1m.is_aligned());
    assert!((buf_1m.as_ptr() as usize).is_multiple_of(4096));
    assert!((buf_1m.as_mut_ptr() as usize).is_multiple_of(4096));
    assert_eq!(buf_1m.len(), 1024 * 1024);

    let buf_4m = AlignedBuffer::new_4mb()?;
    assert!(buf_4m.is_aligned());
    assert_eq!(buf_4m.len(), 4 * 1024 * 1024);

    // Non-multiple size still maintains 4096-byte base alignment and rounds backing pages up
    let odd = AlignedBuffer::new(5000)?;
    assert!(odd.is_aligned());
    assert_eq!(odd.len(), 5000);
    assert_eq!(odd.capacity_aligned(), 8192);

    assert!(matches!(
        AlignedBuffer::new(0),
        Err(IoError::InvalidBufferSize { .. })
    ));
    assert!(matches!(
        AlignedBuffer::new_streaming(512 * 1024),
        Err(IoError::InvalidBufferSize { .. })
    ));
    Ok(())
}

#[test]
fn md5_and_blake3_match_official_test_vectors() {
    // RFC 1321 official MD5 vectors
    let md5_cases = [
        ("", "d41d8cd98f00b204e9800998ecf8427e"),
        ("abc", "900150983cd24fb0d6963f7d28e17f72"),
        ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
        (
            "abcdefghijklmnopqrstuvwxyz",
            "c3fcd3d76192e4007dfb496cca67e13b",
        ),
        (
            "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
            "57edf4a22be3c955ac49da2e2107b67a",
        ),
    ];
    for (msg, expected) in md5_cases {
        let mut h = Md5Hasher::new();
        h.update(msg.as_bytes());
        assert_eq!(h.finalize_hex(), expected);
    }

    // Official BLAKE3 test vectors (empty, "abc", and official mod-251 multi-chunk sequence)
    let mut b0 = Blake3Hasher::new();
    b0.update(b"");
    assert_eq!(
        b0.finalize_hex(),
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    );

    let mut babc = Blake3Hasher::new();
    babc.update(b"abc");
    assert_eq!(
        babc.finalize_hex(),
        "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
    );

    let pattern: Vec<u8> = (0..10_000usize).map(|i| (i % 251) as u8).collect();
    let blake3_official_cases = [
        (
            1usize,
            "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
        ),
        (
            1024usize,
            "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
        ),
        (
            1025usize,
            "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
        ),
        (
            2048usize,
            "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
        ),
    ];
    for (len, expected_hex) in blake3_official_cases {
        let mut bulk = Blake3Hasher::new();
        bulk.update(&pattern[..len]);
        assert_eq!(
            bulk.finalize_hex(),
            expected_hex,
            "BLAKE3 mismatch at len={len}"
        );

        // Byte-by-byte and irregular chunk streaming equivalence check
        let mut incremental = Blake3Hasher::new();
        for chunk in pattern[..len].chunks(17) {
            incremental.update(chunk);
        }
        assert_eq!(incremental.finalize_hex(), expected_hex);
    }

    // Multi-level Merkle tree streaming equivalence across 10,000 bytes (10 chunks)
    let mut full_10k = Blake3Hasher::new();
    full_10k.update(&pattern);
    let mut chunked_10k = Blake3Hasher::new();
    for piece in pattern.chunks(333) {
        chunked_10k.update(piece);
    }
    assert_eq!(full_10k.finalize_hex(), chunked_10k.finalize_hex());
}

#[test]
fn file_block_device_handles_arbitrary_non_aligned_file_sizes() -> TestResult {
    let tmp = TempDir::new()?;
    let img_path = tmp.path().join("odd_size.img");
    let raw_bytes: Vec<u8> = (0..1539usize).map(|i| (i % 253) as u8).collect();
    fs::write(&img_path, &raw_bytes)?;

    let dev = FileBlockDevice::open(&img_path)?;
    assert_eq!(dev.size_bytes(), 1539);
    assert_eq!(dev.sector_size(), 512);

    let mut buf = [0u8; 1024];
    assert_eq!(dev.read_at(0, &mut buf)?, ReadStatus::Full);
    assert_eq!(&buf[..], &raw_bytes[..1024]);

    // Tail read past 1539 returns Partial { bytes_read: 515 }
    assert_eq!(
        dev.read_at(1024, &mut buf)?,
        ReadStatus::Partial { bytes_read: 515 }
    );
    assert_eq!(&buf[..515], &raw_bytes[1024..]);

    // Read at or beyond EOF returns Eof
    assert_eq!(dev.read_at(1539, &mut buf)?, ReadStatus::Eof);
    assert_eq!(dev.read_at(9999, &mut buf)?, ReadStatus::Eof);
    Ok(())
}

#[test]
fn mapfile_auto_merges_splits_roundtrips_json_and_queries_bad_ranges() -> TestResult {
    let tmp = TempDir::new()?;
    let mut mf = Mapfile::new("disk-test", 4096, 512)?;
    assert_eq!(
        mf.extents,
        vec![MapExtent::new(0, 4096, SectorState::Untried)]
    );

    // Adjacent updates of the same state automatically coalesce
    mf.update_range(0, 1024, SectorState::Readable)?;
    mf.update_range(1024, 1024, SectorState::Readable)?;
    assert_eq!(mf.extents.len(), 2);
    assert_eq!(
        mf.extents[0],
        MapExtent::new(0, 2048, SectorState::Readable)
    );

    // Punch a BadSector hole inside Readable and mark ZeroedInSource afterward
    mf.update_range(512, 512, SectorState::BadSector)?;
    mf.update_range(2048, 1024, SectorState::ZeroedInSource)?;
    mf.update_range(3072, 1024, SectorState::BadSector)?;
    mf.validate()?;

    // Query bad ranges across [256, 3328) -> hits [512, 1024) and [3072, 3584)
    let bad_hits = mf.query_bad_ranges(256, 3328);
    assert_eq!(
        bad_hits,
        vec![ByteRange::new(512, 512), ByteRange::new(3072, 512)]
    );
    // Querying strictly inside ZeroedInSource returns 0 bad ranges
    assert!(mf.query_bad_ranges(2048, 1024).is_empty());

    let json_path = tmp.path().join("test.mapfile.json");
    mf.save_json(&json_path)?;
    let loaded = Mapfile::load_json(&json_path)?;
    assert_eq!(loaded, mf);
    Ok(())
}

#[test]
fn single_pass_clean_imaging_matches_source_hashes_and_seals_manifest() -> TestResult {
    let tmp = TempDir::new()?;
    let src_path = tmp.path().join("source_clean.dd");
    let out_dir = tmp.path().join("output");
    let out_img = out_dir.join("acquired.dd");

    // 2.5 MiB (5120 sectors) with genuine zero sectors mixed in
    let src_bytes = build_structured_source_bytes(5120, &[0, 1, 100, 2048]);
    fs::write(&src_path, &src_bytes)?;

    let mut expected_hasher = MultiHasher::new();
    expected_hasher.update(&src_bytes);
    let expected_digests = expected_hasher.finalize();

    let source_dev = FileBlockDevice::open(&src_path)?;
    let keypair = Ed25519KeyPair::generate()?;
    let mut cfg = AcquireConfig::new("CASE-P2-01", "EVID-01", "examiner_lee", out_img.clone());
    cfg.source_path_hint = Some(src_path.clone());
    cfg.signing_key = Some(keypair);

    let report = acquire_image(&source_dev, cfg)?;

    assert_eq!(report.image_paths, vec![out_img.clone()]);
    assert_eq!(report.pass1_bad_bytes, 0);
    assert_eq!(report.pass2_patched_bytes, 0);
    assert_eq!(report.final_bad_bytes, 0);
    assert_eq!(report.hash_method, HashDeterminationMethod::Pass1Streaming);
    assert!(!report.final_verification_pass_executed);
    assert_eq!(report.final_digests, expected_digests);

    // Confirm on-disk output image SHA-256 matches source SHA-256 100%
    let disk_sha256 = compute_file_sha256(&out_img)?;
    assert_eq!(disk_sha256, expected_digests.sha256);
    assert_eq!(compute_file_sha256(&src_path)?, disk_sha256);

    // Confirm sidecars & signed CaseManifest + audit chain integrity
    assert!(report.manifest_path.exists());
    assert!(report.mapfile_path.exists());
    assert!(report.sha256_sidecar_path.exists());
    assert_eq!(report.manifest.legal_disclaimer, LEGAL_DISCLAIMER);

    let chain_report = verify_chain_with_manifest(&report.audit_log_path, &report.manifest)?;
    assert!(chain_report.signature_verified);
    Ok(())
}

#[test]
fn split_raw_imaging_001_002_matches_combined_stream_hash() -> TestResult {
    let tmp = TempDir::new()?;
    let src_bytes = build_structured_source_bytes(4500, &[10, 11, 12]); // ~2.2 MiB
    let mut src_hasher = MultiHasher::new();
    src_hasher.update(&src_bytes);
    let expected_stream_digests = src_hasher.finalize();

    let mem_src = MemoryBlockDevice::new("mem-split-src", 512, src_bytes.clone())?;
    let out_base = tmp.path().join("split_out").join("evidence.dd");

    let mut cfg = AcquireConfig::new("CASE-P2-02", "EVID-02", "examiner_lee", out_base);
    cfg.split_size_bytes = Some(1024 * 1024); // 1 MiB segments -> .001 (1 MiB), .002 (1 MiB), .003 (remaining)
    cfg.verify_after_write = true;

    let report = acquire_image(&mem_src, cfg)?;

    assert_eq!(report.image_paths.len(), 3);
    assert!(report.image_paths[0].to_string_lossy().ends_with(".001"));
    assert!(report.image_paths[1].to_string_lossy().ends_with(".002"));
    assert!(report.image_paths[2].to_string_lossy().ends_with(".003"));
    assert_eq!(
        report.hash_method,
        HashDeterminationMethod::Pass1VerifiedAfterWrite
    );
    assert!(report.final_verification_pass_executed);
    assert_eq!(report.final_digests, expected_stream_digests);

    // Manually concatenate .001 + .002 + .003 and verify combined bytes & hashes
    let mut combined = Vec::new();
    for seg in &report.image_paths {
        combined.extend_from_slice(&fs::read(seg)?);
    }
    assert_eq!(combined, src_bytes);

    let mut scratch = vec![0u8; 64 * 1024];
    let (rehashed, per_seg) = hash_image_files_end_to_end(&report.image_paths, &mut scratch)?;
    assert_eq!(rehashed, expected_stream_digests);
    for (seg_path, seg_sha) in per_seg {
        let fname = seg_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        assert_eq!(
            report.manifest.exported_artifact_hashes.get(&fname),
            Some(&seg_sha)
        );
    }

    verify_chain_with_manifest(&report.audit_log_path, &report.manifest)?;
    Ok(())
}

#[test]
fn transient_bad_sector_pass1_fail_pass2_512b_recovery_runs_final_verification_pass() -> TestResult
{
    let tmp = TempDir::new()?;
    // 2.5 MiB image with both data sectors and genuine zero sectors
    let src_bytes = build_structured_source_bytes(5120, &[5, 2501]);
    let mut expected_hasher = MultiHasher::new();
    expected_hasher.update(&src_bytes);
    let expected_digests = expected_hasher.finalize();

    let inner = MemoryBlockDevice::new("degraded-transient-disk", 512, src_bytes.clone())?;
    let faulty = FaultInjectBlockDevice::new(Box::new(inner));

    // Inject transient 512B-only recoverable bad sectors across 8 sectors (4096 bytes) in segment 1
    // AND 3 sectors (1536 bytes) in segment 2:
    // - Pass 1 (1 MiB read) FAILS and zero-fills these ranges in the image & marks BadSector in Mapfile.
    // - Pass 2 coarse 4 KiB read ALSO FAILS (4096 > 512).
    // - Pass 2 fine 512B sector retry SUCCEEDS and patches the exact offsets in the split image segments!
    faulty.inject_512b_recoverable_bad_sectors(100, 8)?;
    faulty.inject_512b_recoverable_bad_sectors(2500, 3)?;

    let out_base = tmp.path().join("recovered").join("transient.dd");
    let mut cfg = AcquireConfig::new("CASE-P2-03", "EVID-03", "examiner_park", out_base);
    // Use split image as well to prove Pass 2 random-offset patching works seamlessly across .001/.002/.003!
    cfg.split_size_bytes = Some(1024 * 1024);

    let report = acquire_image(&faulty, cfg)?;

    let telemetry = faulty.telemetry()?;
    assert!(telemetry.total_fault_triggers >= 3); // Triggered in Pass 1 and 4KB coarse probe
    assert!(telemetry.total_recovered_reads >= 11); // All 11 sectors recovered on 512B retry!

    assert_eq!(report.pass1_bad_bytes, 11 * 512);
    assert_eq!(report.pass2_patched_bytes, 11 * 512);
    assert_eq!(report.pass2_patched_sectors, 11);
    assert_eq!(report.final_bad_bytes, 0);
    assert_eq!(report.final_bad_sector_count, 0);

    // Crucial rule verification: Pass 1 streaming hash (which hashed 0x00 placeholders!) was discarded,
    // Final Verification Read Pass ran over the patched files, and final hash equals actual file & source 100%!
    assert!(report.final_verification_pass_executed);
    assert_eq!(
        report.hash_method,
        HashDeterminationMethod::FinalVerificationReadPass
    );
    assert_eq!(report.final_digests, expected_digests);

    let mut scratch = vec![0u8; 128 * 1024];
    let (actual_disk_digests, _) = hash_image_files_end_to_end(&report.image_paths, &mut scratch)?;
    assert_eq!(report.final_digests, actual_disk_digests);

    // Also verify sector 2501 (which was genuinely all-zero inside the recovered bad range!) is now ZeroedInSource, not BadSector
    assert!(report.mapfile.bad_extents().is_empty());
    assert!(report.mapfile.query_bad_ranges(2501 * 512, 512).is_empty());
    verify_chain_with_manifest(&report.audit_log_path, &report.manifest)?;
    Ok(())
}

#[test]
fn permanent_bad_sectors_remain_bad_sector_and_never_confuse_with_zeroed_in_source() -> TestResult {
    let tmp = TempDir::new()?;
    // Sectors 10..14 (4 sectors = 2048B) are genuine ZeroedInSource (0x00 in original media).
    // Sectors 20..24 (4 sectors = 2048B) have real non-zero data on disk, but fail permanently (0x00-substituted).
    let src_bytes = build_structured_source_bytes(128, &[10, 11, 12, 13]);
    let inner = MemoryBlockDevice::new("perm-bad-disk", 512, src_bytes.clone())?;
    let faulty = FaultInjectBlockDevice::new(Box::new(inner));
    faulty.inject_permanent_bad_sectors(20, 4)?;

    let out_img = tmp.path().join("perm_out").join("perm.dd");
    let mut cfg = AcquireConfig::new("CASE-P2-04", "EVID-04", "examiner_choi", out_img.clone());
    cfg.chunk_size_bytes = 16 * 1024; // Multiple chunks across 64 KiB image

    let report = acquire_image(&faulty, cfg)?;

    assert_eq!(report.pass1_bad_bytes, 4 * 512);
    assert_eq!(report.pass2_patched_bytes, 0);
    assert_eq!(report.final_bad_bytes, 4 * 512);
    assert_eq!(report.final_bad_sector_count, 4);
    assert!(report.final_verification_pass_executed);
    assert_eq!(
        report.hash_method,
        HashDeterminationMethod::FinalVerificationReadPass
    );

    // Output file preserves exact LBA length and contains 0x00 at BOTH genuine-zero and bad-sector ranges
    let written = fs::read(&out_img)?;
    assert_eq!(written.len(), src_bytes.len());
    assert!(written[10 * 512..14 * 512].iter().all(|&b| b == 0));
    assert!(written[20 * 512..24 * 512].iter().all(|&b| b == 0));
    // Non-bad regions match original byte-for-byte
    assert_eq!(&written[0..20 * 512], &src_bytes[0..20 * 512]);
    assert_eq!(&written[24 * 512..], &src_bytes[24 * 512..]);

    // Mapfile strictly distinguishes ZeroedInSource (sectors 10..14) from BadSector (sectors 20..24)
    let loaded_mf = Mapfile::load_json(&report.mapfile_path)?;
    assert!(loaded_mf.query_bad_ranges(10 * 512, 4 * 512).is_empty());
    assert_eq!(
        loaded_mf.query_bad_ranges(20 * 512, 4 * 512),
        vec![ByteRange::new(20 * 512, 4 * 512)]
    );
    assert_eq!(
        loaded_mf.total_bytes_in_state(SectorState::ZeroedInSource),
        4 * 512
    );
    assert_eq!(
        loaded_mf.total_bytes_in_state(SectorState::BadSector),
        4 * 512
    );

    // Final manifest/report SHA-256 equals the actual written image file SHA-256
    assert_eq!(report.final_digests.sha256, compute_file_sha256(&out_img)?);
    verify_chain_with_manifest(&report.audit_log_path, &report.manifest)?;
    Ok(())
}

#[test]
fn output_safety_blocks_same_file_same_device_and_child_paths() -> TestResult {
    let tmp = TempDir::new()?;
    let src_file = tmp.path().join("evidence_src.dd");
    fs::write(&src_file, [0xAAu8; 4096])?;

    let dev = FileBlockDevice::open(&src_file)?;

    // Attempting to overwrite source image directly must be blocked immediately
    let cfg_same = AcquireConfig::new("CASE-SAFE", "EVID-SAFE", "op", src_file.clone());
    let res = acquire_image(&dev, cfg_same);
    assert!(matches!(res, Err(IoError::OutputSafetyViolation { .. })));
    // Source file must remain completely untouched
    assert_eq!(fs::read(&src_file)?, vec![0xAAu8; 4096]);

    // Raw device & partition child blocking checks
    assert!(is_same_or_child_raw_device("/dev/sda", "/dev/sda"));
    assert!(is_same_or_child_raw_device("/dev/sda", "/dev/sda1"));
    assert!(is_same_or_child_raw_device(
        "/dev/nvme0n1",
        "/dev/nvme0n1p2"
    ));
    assert!(is_same_or_child_raw_device(
        "/dev/mmcblk0",
        "/dev/mmcblk0p1"
    ));
    assert!(is_same_or_child_raw_device("/dev/rdisk2", "/dev/disk2s1"));
    assert!(is_same_or_child_raw_device(
        r"\\.\PhysicalDrive0",
        r"\\.\physicaldrive0"
    ));
    assert!(!is_same_or_child_raw_device("/dev/sda", "/dev/sdb1"));
    // Drive letters are only resolvable on Windows hosts      // 추가
    #[cfg(windows)]
    assert!(matches!(
        validate_output_isolation(r"\\.\E:", None, std::path::Path::new(r"E:\cases\out.dd")),
        Err(IoError::OutputSafetyViolation { .. })
    ));

    // Source directory / volume containment check
    let fake_mounted_src = tmp.path().join("mounted_source_partition");
    fs::create_dir_all(&fake_mounted_src)?;
    let out_inside_src = fake_mounted_src.join("subdir").join("dump.dd");
    assert!(matches!(
        validate_output_isolation(
            &fake_mounted_src.display().to_string(),
            Some(&fake_mounted_src),
            &out_inside_src
        ),
        Err(IoError::OutputSafetyViolation { .. })
    ));

    Ok(())
}

#[test]
fn disk_to_disk_clone_enforces_fingerprint_capacity_readback_and_tail_policy() -> TestResult {
    let tmp = TempDir::new()?;
    let src_bytes = build_structured_source_bytes(256, &[3, 4]); // 128 KiB source
    let mut src_hasher = MultiHasher::new();
    src_hasher.update(&src_bytes);
    let expected_digests = src_hasher.finalize();

    let source = MemoryBlockDevice::new("usb-evidence-01", 512, src_bytes.clone())?;

    // Target disk has 160 KiB capacity (32 KiB larger than source), initially filled with 0xEE
    let target_file_path = tmp.path().join("target_disk.raw");
    let mut target = FileCloneTarget::create(
        &target_file_path,
        "Generic USB Reader",
        None, // Simulates cheap USB/SD reader with missing serial number (`serial_or_none` -> "none")
        160 * 1024,
        512,
        0xEE,
    )?;

    let valid_token = compute_target_fingerprint_token(target.identity());
    assert_eq!(valid_token.len(), 8);

    // 1. Wrong `--confirm-target-id` token MUST be rejected before writing a single byte
    let bad_cfg = CloneConfig::new(
        "CASE-CLONE-1",
        "EVID-C1",
        "examiner_han",
        "deadbeef",
        tmp.path().join("meta_bad"),
    );
    let err_token = clone_disk_to_disk(&source, &mut target, bad_cfg);
    assert!(matches!(
        err_token,
        Err(IoError::TargetFingerprintMismatch { .. })
    ));
    // Verify target was NOT touched (still 0xEE)
    assert!(fs::read(&target_file_path)?.iter().all(|&b| b == 0xEE));

    // 2. Smaller target disk MUST be rejected
    let small_target_path = tmp.path().join("small_target.raw");
    let mut small_target = FileCloneTarget::create(
        &small_target_path,
        "Small USB",
        Some(String::from("00000000")),
        64 * 1024,
        512,
        0x00,
    )?;
    let small_token = compute_target_fingerprint_token(small_target.identity());
    let small_cfg = CloneConfig::new(
        "CASE-CLONE-SMALL",
        "EVID-CS",
        "examiner_han",
        small_token,
        tmp.path().join("meta_small"),
    );
    assert!(matches!(
        clone_disk_to_disk(&source, &mut small_target, small_cfg),
        Err(IoError::InsufficientTargetCapacity { .. })
    ));

    // 3. Valid clone with `TailHandlingPolicy::Untouched` passes Read-back verification and preserves tail
    let mut ok_cfg = CloneConfig::new(
        "CASE-CLONE-OK",
        "EVID-COK",
        "examiner_han",
        valid_token.to_uppercase(), // Case-insensitive token acceptance
        tmp.path().join("meta_ok"),
    );
    ok_cfg.chunk_size_bytes = 32 * 1024;
    ok_cfg.tail_policy = TailHandlingPolicy::Untouched;

    let report = clone_disk_to_disk(&source, &mut target, ok_cfg)?;
    assert!(report.readback_verified);
    assert_eq!(report.readback_digests, expected_digests);
    assert_eq!(report.tail_bytes, 32 * 1024);
    assert_eq!(report.tail_status, TailStatus::Untouched);

    let cloned_bytes = fs::read(&target_file_path)?;
    assert_eq!(&cloned_bytes[..128 * 1024], &src_bytes[..]);
    assert!(cloned_bytes[128 * 1024..].iter().all(|&b| b == 0xEE));
    verify_chain_with_manifest(&report.audit_log_path, &report.manifest)?;

    // 4. Valid clone with `TailHandlingPolicy::ZeroWiped` zero-wipes `original_size..target_size`
    let target2_path = tmp.path().join("target_disk_wiped.raw");
    let mut target2 = FileCloneTarget::create(
        &target2_path,
        "Generic USB Reader",
        Some(String::from("00000000")),
        160 * 1024,
        512,
        0xFF,
    )?;
    let token2 = compute_target_fingerprint_token(target2.identity());
    let mut wipe_cfg = CloneConfig::new(
        "CASE-CLONE-WIPE",
        "EVID-CW",
        "examiner_han",
        token2,
        tmp.path().join("meta_wipe"),
    );
    wipe_cfg.tail_policy = TailHandlingPolicy::ZeroWiped;
    let wipe_report = clone_disk_to_disk(&source, &mut target2, wipe_cfg)?;
    assert!(wipe_report.readback_verified);
    assert_eq!(wipe_report.tail_status, TailStatus::ZeroWiped);
    let wiped_bytes = fs::read(&target2_path)?;
    assert_eq!(&wiped_bytes[..128 * 1024], &src_bytes[..]);
    assert!(wiped_bytes[128 * 1024..].iter().all(|&b| b == 0x00));

    // 5. Corrupted target disk that silently flips a bit on write MUST fail Read-back verification!
    struct CorruptingTarget {
        identity: TargetDeviceIdentity,
        buf: Vec<u8>,
    }
    impl CloneTargetDevice for CorruptingTarget {
        fn identity(&self) -> &TargetDeviceIdentity {
            &self.identity
        }
        fn sector_size(&self) -> u32 {
            512
        }
        fn write_at(&mut self, offset: u64, data: &[u8]) -> IoResult<()> {
            let s = offset as usize;
            self.buf[s..s + data.len()].copy_from_slice(data);
            // Flip 1 bit silently
            self.buf[s] ^= 0x01;
            Ok(())
        }
        fn read_at(&mut self, offset: u64, dst: &mut [u8]) -> IoResult<usize> {
            let s = offset as usize;
            let n = dst.len().min(self.buf.len().saturating_sub(s));
            dst[..n].copy_from_slice(&self.buf[s..s + n]);
            Ok(n)
        }
        fn flush(&mut self) -> IoResult<()> {
            Ok(())
        }
    }

    let corrupt_id = TargetDeviceIdentity {
        device_id: String::from("mock-corrupt-target"),
        model: String::from("BadController"),
        size_bytes: 128 * 1024,
        serial: None,
    };
    let corrupt_token = compute_target_fingerprint_token(&corrupt_id);
    let mut corrupt_target = CorruptingTarget {
        identity: corrupt_id,
        buf: vec![0u8; 128 * 1024],
    };
    let corrupt_cfg = CloneConfig::new(
        "CASE-CLONE-CORRUPT",
        "EVID-CC",
        "examiner_han",
        corrupt_token,
        tmp.path().join("meta_corrupt"),
    );
    assert!(matches!(
        clone_disk_to_disk(&source, &mut corrupt_target, corrupt_cfg),
        Err(IoError::ReadBackVerificationFailed { .. })
    ));

    Ok(())
}

#[test]
fn os_raw_disk_classifiers_and_windows_lock_guidance_work_without_physical_io() {
    assert!(is_windows_physical_drive_path(r"\\.\PhysicalDrive0"));
    assert!(is_windows_physical_drive_path(r"\\?\physicaldrive12"));
    assert!(!is_windows_physical_drive_path(r"\\.\C:"));

    assert!(is_linux_whole_disk_name("sda"));
    assert!(is_linux_whole_disk_name("mmcblk0"));
    assert!(is_linux_whole_disk_name("nvme0n1"));
    assert!(!is_linux_whole_disk_name("sda1"));
    assert!(!is_linux_whole_disk_name("mmcblk0p1"));
    assert!(!is_linux_whole_disk_name("nvme0n1p1"));
    assert!(!is_linux_whole_disk_name("loop0"));

    assert!(is_macos_raw_whole_disk_name("rdisk0"));
    assert!(is_macos_raw_whole_disk_name("rdisk12"));
    assert!(!is_macos_raw_whole_disk_name("disk0"));
    assert!(!is_macos_raw_whole_disk_name("rdisk0s1"));

    let guidance =
        WindowsVolumeLockGuidance::build(2, &[String::from(r"\\.\E:"), String::from(r"\\.\F:")]);
    assert_eq!(guidance.target_physical_drive, r"\\.\PhysicalDrive2");
    assert_eq!(guidance.mounted_volumes.len(), 2);
    assert!(guidance
        .lock_ioctl_sequence
        .iter()
        .any(|s| s.contains("FSCTL_LOCK_VOLUME")));
    assert!(guidance
        .lock_ioctl_sequence
        .iter()
        .any(|s| s.contains("FSCTL_DISMOUNT_VOLUME")));
    assert!(guidance
        .lock_ioctl_sequence
        .iter()
        .any(|s| s.contains("FSCTL_UNLOCK_VOLUME")));
}
