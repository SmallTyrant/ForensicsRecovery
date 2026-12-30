#![forbid(unsafe_code)]

use std::fs;

use forensic_carver::{carve_device_to_dir, CarveScope, CarverConfig, Crc32Hasher, MaxCarveSizes};
use forensic_core::{ByteRange, RecoveryStatus};
use forensic_io::{Mapfile, MemoryBlockDevice, SectorState};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

/// Constructs a valid JPEG containing an `APP1` EXIF segment with an embedded `FF D8 ... FF D9` thumbnail,
/// `DQT`, `SOF0`, and `SOS` entropy data containing byte-stuffed `FF 00` and restart marker `FF D0`,
/// ending with the true outer `FF D9`.
fn build_jpeg_with_exif_thumbnail() -> Vec<u8> {
    let mut jpg = Vec::new();
    // Outer SOI
    jpg.extend_from_slice(&[0xFF, 0xD8]);

    // Embedded thumbnail JPEG (`FF D8 ... FF D9`) inside APP1 EXIF!
    let embedded_thumb = [
        0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x04, 0x11, 0x22, 0xFF, 0xDA, 0x00, 0x06, 0x01, 0x01, 0x00,
        0x00, 0x7A, 0xFF, 0xD9,
    ];
    let mut app1_payload = Vec::new();
    app1_payload.extend_from_slice(b"Exif\0\0");
    app1_payload.extend_from_slice(&embedded_thumb);

    // APP1 marker (`FF E1`) + 2-byte BE length (`payload + 2`)
    jpg.extend_from_slice(&[0xFF, 0xE1]);
    let app1_len = (app1_payload.len() + 2) as u16;
    jpg.extend_from_slice(&app1_len.to_be_bytes());
    jpg.extend_from_slice(&app1_payload);

    // DQT (`FF DB`)
    jpg.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x05, 0x00, 0x10, 0x20]);
    // SOF0 (`FF C0`)
    jpg.extend_from_slice(&[
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x10, 0x00, 0x10, 0x01, 0x01, 0x11, 0x00,
    ]);
    // SOS (`FF DA`, header length = 8 -> 6 bytes after length)
    jpg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
    // Entropy scan data with byte-stuffed `FF 00` and restart marker `FF D0`
    jpg.extend_from_slice(&[0x12, 0x34, 0xFF, 0x00, 0x56, 0xFF, 0xD0, 0x78, 0x9A]);
    // True outer EOI (`FF D9`)
    jpg.extend_from_slice(&[0xFF, 0xD9]);
    jpg
}

fn build_png(corrupt_idat_crc: bool) -> Vec<u8> {
    let mut png = Vec::from(&b"\x89PNG\r\n\x1A\n"[..]);

    let append_chunk = |out: &mut Vec<u8>, ctype: &[u8; 4], payload: &[u8], bad_crc: bool| {
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(ctype);
        out.extend_from_slice(payload);
        let mut crc = Crc32Hasher::new();
        crc.update(ctype);
        crc.update(payload);
        let mut val = crc.finalize();
        if bad_crc {
            val ^= 0xDEAD_BEEF;
        }
        out.extend_from_slice(&val.to_be_bytes());
    };

    // 13-byte IHDR
    let ihdr = [0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0];
    append_chunk(&mut png, b"IHDR", &ihdr, false);
    append_chunk(
        &mut png,
        b"IDAT",
        &[0x78, 0x9C, 0x63, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01],
        corrupt_idat_crc,
    );
    append_chunk(&mut png, b"IEND", &[], false);
    png
}

fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = Vec::new();
    let mut cd = Vec::new();

    for &(name, data) in entries {
        let local_offset = archive.len() as u32;
        let mut crc = Crc32Hasher::new();
        crc.update(data);
        let crc_val = crc.finalize();
        let name_bytes = name.as_bytes();
        let size = data.len() as u32;

        // Local File Header (`PK\x03\x04`, 30 bytes)
        let mut lfh = [0u8; 30];
        lfh[0..4].copy_from_slice(b"PK\x03\x04");
        lfh[4..6].copy_from_slice(&20u16.to_le_bytes()); // version needed
        lfh[8..10].copy_from_slice(&0u16.to_le_bytes()); // method 0 = Stored
        lfh[14..18].copy_from_slice(&crc_val.to_le_bytes());
        lfh[18..22].copy_from_slice(&size.to_le_bytes());
        lfh[22..26].copy_from_slice(&size.to_le_bytes());
        lfh[26..28].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        archive.extend_from_slice(&lfh);
        archive.extend_from_slice(name_bytes);
        archive.extend_from_slice(data);

        // Central Directory File Header (`PK\x01\x02`, 46 bytes)
        let mut cdh = [0u8; 46];
        cdh[0..4].copy_from_slice(b"PK\x01\x02");
        cdh[4..6].copy_from_slice(&20u16.to_le_bytes());
        cdh[6..8].copy_from_slice(&20u16.to_le_bytes());
        cdh[10..12].copy_from_slice(&0u16.to_le_bytes());
        cdh[16..20].copy_from_slice(&crc_val.to_le_bytes());
        cdh[20..24].copy_from_slice(&size.to_le_bytes());
        cdh[24..28].copy_from_slice(&size.to_le_bytes());
        cdh[28..30].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        cdh[42..46].copy_from_slice(&local_offset.to_le_bytes());
        cd.extend_from_slice(&cdh);
        cd.extend_from_slice(name_bytes);
    }

    let cd_offset = archive.len() as u32;
    let cd_size = cd.len() as u32;
    archive.extend_from_slice(&cd);

    // End of Central Directory (`PK\x05\x06`, 22 bytes)
    let mut eocd = [0u8; 22];
    eocd[0..4].copy_from_slice(b"PK\x05\x06");
    let cnt = entries.len() as u16;
    eocd[8..10].copy_from_slice(&cnt.to_le_bytes());
    eocd[10..12].copy_from_slice(&cnt.to_le_bytes());
    eocd[12..16].copy_from_slice(&cd_size.to_le_bytes());
    eocd[16..20].copy_from_slice(&cd_offset.to_le_bytes());
    archive.extend_from_slice(&eocd);
    archive
}

fn build_pdf() -> Vec<u8> {
    Vec::from(
        &b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\nxref\n0 2\ntrailer\n<< /Root 1 0 R >>\nstartxref\n45\n%%EOF\n"[..],
    )
}

fn build_mp4() -> Vec<u8> {
    let mut mp4 = Vec::new();
    // ftyp (20 bytes)
    mp4.extend_from_slice(&20u32.to_be_bytes());
    mp4.extend_from_slice(b"ftypisom\x00\x00\x02\x00isom");
    // moov (16 bytes)
    mp4.extend_from_slice(&16u32.to_be_bytes());
    mp4.extend_from_slice(b"moov\x00\x00\x00\x08mvhd");
    // mdat (24 bytes)
    mp4.extend_from_slice(&24u32.to_be_bytes());
    mp4.extend_from_slice(b"mdat\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F\x10");
    mp4
}

#[test]
fn two_stage_carver_recovers_jpeg_with_exif_thumb_png_docx_xlsx_pdf_and_mp4() -> TestResult {
    let tmp = TempDir::new()?;
    let mut disk = vec![0u8; 64 * 1024];

    let jpeg = build_jpeg_with_exif_thumbnail();
    let png_valid = build_png(false);
    let png_corrupt_crc = build_png(true);
    let docx = build_stored_zip(&[
        ("[Content_Types].xml", b"<Types/>"),
        (
            "word/document.xml",
            b"<w:document>Forensic DOCX</w:document>",
        ),
    ]);
    let xlsx = build_stored_zip(&[
        ("[Content_Types].xml", b"<Types/>"),
        ("xl/workbook.xml", b"<workbook/>"),
    ]);
    let pdf = build_pdf();
    let mp4 = build_mp4();

    // Place JPEG right across a 4096-byte Stage 1 chunk boundary (offset 4094!) to test 64B boundary overlap!
    disk[4094..4094 + jpeg.len()].copy_from_slice(&jpeg);
    disk[8192..8192 + png_valid.len()].copy_from_slice(&png_valid);
    disk[12_288..12_288 + png_corrupt_crc.len()].copy_from_slice(&png_corrupt_crc);
    disk[16_384..16_384 + docx.len()].copy_from_slice(&docx);
    disk[24_576..24_576 + xlsx.len()].copy_from_slice(&xlsx);
    disk[32_768..32_768 + pdf.len()].copy_from_slice(&pdf);
    disk[40_960..40_960 + mp4.len()].copy_from_slice(&mp4);

    let dev = MemoryBlockDevice::new("carve-multi-format", 512, disk)?;
    let cfg = CarverConfig {
        scope: CarveScope::Full,
        stage1_chunk_size_bytes: 4096, // Forces parallel boundary splits every 4 KiB!
        ..CarverConfig::default()
    };

    let out_dir = tmp.path().join("carved_out");
    let rep = carve_device_to_dir(&dev, None, &out_dir, &cfg)?;

    assert_eq!(rep.artifacts.len(), 7);

    // 1. JPEG with EXIF thumbnail: MUST match full outer JPEG (NOT truncated at EXIF thumbnail FF D9!)
    let a_jpg = &rep.artifacts[0];
    assert_eq!(a_jpg.discovery_method, "Carving_JPEG");
    assert_eq!(a_jpg.status, RecoveryStatus::VerifiedFull);
    assert_eq!(a_jpg.recovered_bytes, jpeg.len() as u64);
    assert_eq!(a_jpg.sha256_recovered, Some(sha256_hex(&jpeg)));
    assert_eq!(
        fs::read(a_jpg.recovered_local_path.as_deref().ok_or("no path")?)?,
        jpeg
    );

    // 2. Valid PNG -> VerifiedFull
    let a_png = &rep.artifacts[1];
    assert_eq!(a_png.discovery_method, "Carving_PNG");
    assert_eq!(a_png.status, RecoveryStatus::VerifiedFull);
    assert_eq!(a_png.sha256_recovered, Some(sha256_hex(&png_valid)));

    // 3. Corrupt-CRC PNG -> RecoveredCarvedConflict
    let a_png_bad = &rep.artifacts[2];
    assert_eq!(a_png_bad.discovery_method, "Carving_PNG");
    assert!(matches!(
        a_png_bad.status,
        RecoveryStatus::RecoveredCarvedConflict { .. }
    ));

    // 4. DOCX (multi-entry ZIP with `word/document.xml`, interior `PK\x03\x04` suppressed!) -> VerifiedFull
    let a_docx = &rep.artifacts[3];
    assert_eq!(a_docx.discovery_method, "Carving_DOCX");
    assert_eq!(a_docx.status, RecoveryStatus::VerifiedFull);
    assert_eq!(a_docx.sha256_recovered, Some(sha256_hex(&docx)));

    // 5. XLSX (`xl/workbook.xml`) -> VerifiedFull
    let a_xlsx = &rep.artifacts[4];
    assert_eq!(a_xlsx.discovery_method, "Carving_XLSX");
    assert_eq!(a_xlsx.status, RecoveryStatus::VerifiedFull);
    assert_eq!(a_xlsx.sha256_recovered, Some(sha256_hex(&xlsx)));

    // 6. PDF -> VerifiedFull
    let a_pdf = &rep.artifacts[5];
    assert_eq!(a_pdf.discovery_method, "Carving_PDF");
    assert_eq!(a_pdf.status, RecoveryStatus::VerifiedFull);
    assert_eq!(a_pdf.sha256_recovered, Some(sha256_hex(&pdf)));

    // 7. MP4 (`ftyp` + `moov` + `mdat`) -> VerifiedFull
    let a_mp4 = &rep.artifacts[6];
    assert_eq!(a_mp4.discovery_method, "Carving_MP4");
    assert_eq!(a_mp4.status, RecoveryStatus::VerifiedFull);
    assert_eq!(a_mp4.sha256_recovered, Some(sha256_hex(&mp4)));

    Ok(())
}

#[test]
fn carver_enforces_unallocated_scope_max_carve_size_and_mapfile_bad_sectors() -> TestResult {
    let tmp = TempDir::new()?;
    let mut disk = vec![0u8; 32 * 1024];

    let pdf_allocated = build_pdf();
    let pdf_unallocated_bad = build_pdf();
    let mp4_oversized = build_mp4(); // 60 bytes

    // Offset 2048: Allocated PDF (should be skipped in `Unallocated` scope!)
    disk[2048..2048 + pdf_allocated.len()].copy_from_slice(&pdf_allocated);
    // Offset 8192: Unallocated PDF overlapping a Mapfile BadSector
    disk[8192..8192 + pdf_unallocated_bad.len()].copy_from_slice(&pdf_unallocated_bad);
    // Offset 16384: Unallocated MP4 capped by `max_carve_size = 32` -> PartialTruncated!
    disk[16_384..16_384 + mp4_oversized.len()].copy_from_slice(&mp4_oversized);

    let mut mf = Mapfile::new("carve-scope-dev", disk.len() as u64, 512)?;
    mf.update_range(0, disk.len() as u64, SectorState::Readable)?;
    // Mark 16 bytes inside `pdf_unallocated_bad` as BadSector
    mf.update_range(8208, 16, SectorState::BadSector)?;

    let dev = MemoryBlockDevice::new("carve-scope-dev", 512, disk)?;
    let cfg = CarverConfig {
        scope: CarveScope::Unallocated {
            excluded_ranges: vec![ByteRange::new(0, 4096)], // Excludes offset 2048!
        },
        max_sizes: MaxCarveSizes {
            mp4_bytes: 32, // Force max_carve_size truncation on MP4
            ..MaxCarveSizes::default()
        },
        ..CarverConfig::default()
    };

    let rep = carve_device_to_dir(&dev, Some(&mf), &tmp.path().join("out"), &cfg)?;
    assert_eq!(rep.artifacts.len(), 2);

    // First carved item: Unallocated PDF at 8192 -> PartialBadSector!
    assert_eq!(rep.artifacts[0].discovery_method, "Carving_PDF");
    assert!(matches!(
        rep.artifacts[0].status,
        RecoveryStatus::PartialBadSector { .. }
    ));

    // Second carved item: Unallocated MP4 at 16384 -> PartialTruncated at 32 bytes!
    assert_eq!(rep.artifacts[1].discovery_method, "Carving_MP4");
    assert!(matches!(
        rep.artifacts[1].status,
        RecoveryStatus::PartialTruncated {
            recovered_bytes: 32,
            ..
        }
    ));

    Ok(())
}
