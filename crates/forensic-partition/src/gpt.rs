use forensic_core::{BlockDevice, ReadStatus};
use serde::{Deserialize, Serialize};

use crate::crc32::crc32_ieee;
use crate::error::{PartitionError, PartitionResult};
use crate::types::{format_uefi_guid, DiscoveredPartition, PartitionSourceScheme};

pub const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";
pub const MIN_GPT_HEADER_SIZE: u32 = 92;
pub const MAX_GPT_ENTRIES: u32 = 4096;
pub const MAX_GPT_ENTRY_SIZE: u32 = 4096;

/// Parsed UEFI GPT Header (Primary at LBA 1 or Backup at last LBA).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GptHeader {
    pub revision: u32,
    pub header_size: u32,
    pub stored_header_crc32: u32,
    pub computed_header_crc32: u32,
    pub my_lba: u64,
    pub alternate_lba: u64,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub disk_guid: String,
    pub partition_entry_lba: u64,
    pub num_partition_entries: u32,
    pub sizeof_partition_entry: u32,
    pub stored_partition_array_crc32: u32,
    pub computed_partition_array_crc32: Option<u32>,
}

impl GptHeader {
    pub const fn is_header_crc_valid(&self) -> bool {
        self.stored_header_crc32 == self.computed_header_crc32
    }

    pub fn is_array_crc_valid(&self) -> bool {
        self.computed_partition_array_crc32 == Some(self.stored_partition_array_crc32)
    }
}

/// Non-empty UEFI GPT Partition Entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GptPartitionEntry {
    pub entry_index: u32,
    pub type_guid: String,
    pub type_name: String,
    pub unique_guid: String,
    pub starting_lba: u64,
    pub ending_lba: u64,
    pub attributes: u64,
    pub name: String,
    pub start_offset_bytes: u64,
    pub size_bytes: u64,
}

/// Overall cryptographic health and cross-verification status of Primary vs Backup GPT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GptHealthStatus {
    /// Both Primary (LBA 1) and Backup (last LBA) passed Header + Entry Array CRC32 and matched.
    HealthyBothMatched,
    /// Both Primary and Backup passed CRC32, with minor metadata discrepancy noted in `warnings`.
    BothValidWithDiscrepancy,
    /// Primary GPT is intact and authoritative, while Backup GPT at disk tail is missing or damaged.
    PrimaryValidBackupCorrupted,
    /// Primary GPT was damaged/corrupted; partitions and LBA 1 restoration proposal were automatically recovered from Backup GPT.
    RecoveredFromBackup,
}

/// Read-only restoration candidate synthesized from a verified Backup GPT when Primary GPT (LBA 1) is damaged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GptRecoveryProposal {
    pub primary_failure_reason: String,
    pub backup_header_lba: u64,
    pub proposed_primary_lba: u64,
    pub proposed_primary_entry_array_lba: u64,
    pub disk_guid: String,
    pub recovered_partition_count: usize,
    /// Exact 92-byte reconstructed LBA 1 GPT header (with valid recomputed `header_crc32`) for forensic reference.
    pub reconstructed_lba1_header_bytes: Vec<u8>,
}

/// Full forensic GPT parse & cross-validation report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GptParseReport {
    pub health: GptHealthStatus,
    pub authoritative_header: GptHeader,
    pub primary_header: Option<GptHeader>,
    pub backup_header: Option<GptHeader>,
    pub partitions: Vec<GptPartitionEntry>,
    pub recovery_proposal: Option<GptRecoveryProposal>,
    pub warnings: Vec<String>,
}

impl GptParseReport {
    pub fn to_discovered_partitions(&self) -> Vec<DiscoveredPartition> {
        let scheme = match self.health {
            GptHealthStatus::RecoveredFromBackup => PartitionSourceScheme::GptBackupRecovered,
            _ => PartitionSourceScheme::GptPrimary,
        };
        let mut out = Vec::with_capacity(self.partitions.len());
        for p in &self.partitions {
            let mut notes = vec![format!("GUID={}", p.unique_guid)];
            if matches!(self.health, GptHealthStatus::RecoveredFromBackup) {
                notes.push(String::from(
                    "automatically recovered from CRC32-verified Backup GPT",
                ));
            }
            out.push(DiscoveredPartition {
                index: out.len(),
                source_scheme: scheme,
                start_offset_bytes: p.start_offset_bytes,
                size_bytes: p.size_bytes,
                type_label: format!("GPT:{} ({})", p.type_name, p.type_guid),
                name: if p.name.is_empty() {
                    None
                } else {
                    Some(p.name.clone())
                },
                confidence_score: 100,
                notes,
            });
        }
        out
    }
}

pub fn gpt_type_guid_name(guid_upper: &str) -> &'static str {
    match guid_upper {
        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" => "EFI_System_Partition",
        "E3C9E316-0B5C-4DB8-817D-F92DF00215AE" => "Microsoft_Reserved_MSR",
        "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" => "Microsoft_Basic_Data",
        "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC" => "Windows_Recovery_Env",
        "0FC63DAF-8483-4772-8E79-3D69D8477DE4" => "Linux_Filesystem",
        "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F" => "Linux_Swap",
        "48465300-0000-11AA-AA11-00306543ECAC" => "Apple_HFS_Plus",
        "7C3457EF-0000-11AA-AA11-00306543ECAC" => "Apple_APFS",
        _ => "GPT_Data_Or_Custom",
    }
}

fn read_exact_clean(device: &dyn BlockDevice, offset: u64, buf: &mut [u8]) -> Result<(), String> {
    match device.read_at(offset, buf) {
        Ok(ReadStatus::Full) => Ok(()),
        Ok(ReadStatus::Partial { bytes_read }) => Err(format!(
            "short read at offset {offset}: expected {}, got {bytes_read}",
            buf.len()
        )),
        Ok(ReadStatus::BadSector { .. }) => {
            Err(format!("bad sector encountered at offset {offset}"))
        }
        Ok(ReadStatus::Eof) => Err(format!("EOF encountered at offset {offset}")),
        Err(err) => Err(format!("I/O error at offset {offset}: {err}")),
    }
}

fn decode_utf16le_name(bytes_72: &[u8]) -> String {
    let mut units = Vec::with_capacity(36);
    for pair in bytes_72.as_chunks::<2>().0 {
        let code = u16::from_le_bytes(*pair);
        if code == 0 {
            break;
        }
        units.push(code);
    }
    String::from_utf16_lossy(&units)
}

#[derive(Debug)]
struct EvaluatedGptCandidate {
    header: GptHeader,
    raw_guid_bytes: [u8; 16],
    partitions: Vec<GptPartitionEntry>,
}

fn try_parse_gpt_at_lba(
    device: &dyn BlockDevice,
    target_lba: u64,
    lb_bytes: u64,
) -> Result<EvaluatedGptCandidate, String> {
    let header_offset = target_lba
        .checked_mul(lb_bytes)
        .ok_or_else(|| format!("LBA {target_lba} byte offset overflow"))?;

    let mut sector_buf = vec![0u8; lb_bytes as usize];
    read_exact_clean(device, header_offset, &mut sector_buf)?;

    if &sector_buf[0..8] != GPT_SIGNATURE {
        return Err(format!("missing 'EFI PART' signature at LBA {target_lba}"));
    }

    let revision =
        u32::from_le_bytes([sector_buf[8], sector_buf[9], sector_buf[10], sector_buf[11]]);
    let header_size = u32::from_le_bytes([
        sector_buf[12],
        sector_buf[13],
        sector_buf[14],
        sector_buf[15],
    ]);

    if header_size < MIN_GPT_HEADER_SIZE || u64::from(header_size) > lb_bytes {
        return Err(format!(
            "invalid GPT header_size {header_size} at LBA {target_lba} (sector={lb_bytes})"
        ));
    }

    let stored_header_crc32 = u32::from_le_bytes([
        sector_buf[16],
        sector_buf[17],
        sector_buf[18],
        sector_buf[19],
    ]);

    let mut crc_input = sector_buf[..header_size as usize].to_vec();
    crc_input[16..20].fill(0x00);
    let computed_header_crc32 = crc32_ieee(&crc_input);

    if computed_header_crc32 != stored_header_crc32 {
        return Err(format!(
            "GPT header CRC32 mismatch at LBA {target_lba}: stored=0x{stored_header_crc32:08X}, computed=0x{computed_header_crc32:08X}"
        ));
    }

    let my_lba = u64::from_le_bytes([
        sector_buf[24],
        sector_buf[25],
        sector_buf[26],
        sector_buf[27],
        sector_buf[28],
        sector_buf[29],
        sector_buf[30],
        sector_buf[31],
    ]);
    if my_lba != target_lba {
        return Err(format!(
            "GPT header my_lba ({my_lba}) does not match physical LBA ({target_lba})"
        ));
    }

    let alternate_lba = u64::from_le_bytes([
        sector_buf[32],
        sector_buf[33],
        sector_buf[34],
        sector_buf[35],
        sector_buf[36],
        sector_buf[37],
        sector_buf[38],
        sector_buf[39],
    ]);
    let first_usable_lba = u64::from_le_bytes([
        sector_buf[40],
        sector_buf[41],
        sector_buf[42],
        sector_buf[43],
        sector_buf[44],
        sector_buf[45],
        sector_buf[46],
        sector_buf[47],
    ]);
    let last_usable_lba = u64::from_le_bytes([
        sector_buf[48],
        sector_buf[49],
        sector_buf[50],
        sector_buf[51],
        sector_buf[52],
        sector_buf[53],
        sector_buf[54],
        sector_buf[55],
    ]);

    let mut raw_guid_bytes = [0u8; 16];
    raw_guid_bytes.copy_from_slice(&sector_buf[56..72]);
    let disk_guid = format_uefi_guid(&raw_guid_bytes);

    let partition_entry_lba = u64::from_le_bytes([
        sector_buf[72],
        sector_buf[73],
        sector_buf[74],
        sector_buf[75],
        sector_buf[76],
        sector_buf[77],
        sector_buf[78],
        sector_buf[79],
    ]);
    let num_partition_entries = u32::from_le_bytes([
        sector_buf[80],
        sector_buf[81],
        sector_buf[82],
        sector_buf[83],
    ]);
    let sizeof_partition_entry = u32::from_le_bytes([
        sector_buf[84],
        sector_buf[85],
        sector_buf[86],
        sector_buf[87],
    ]);
    let stored_partition_array_crc32 = u32::from_le_bytes([
        sector_buf[88],
        sector_buf[89],
        sector_buf[90],
        sector_buf[91],
    ]);

    if num_partition_entries == 0 || num_partition_entries > MAX_GPT_ENTRIES {
        return Err(format!(
            "unreasonable GPT num_partition_entries={num_partition_entries} at LBA {target_lba}"
        ));
    }
    if !(128..=MAX_GPT_ENTRY_SIZE).contains(&sizeof_partition_entry)
        || !sizeof_partition_entry.is_power_of_two()
    {
        return Err(format!(
            "invalid GPT sizeof_partition_entry={sizeof_partition_entry} at LBA {target_lba}"
        ));
    }

    let array_bytes_len = (num_partition_entries as usize)
        .checked_mul(sizeof_partition_entry as usize)
        .ok_or_else(|| String::from("GPT entry array byte size overflow"))?;
    let array_offset = partition_entry_lba
        .checked_mul(lb_bytes)
        .ok_or_else(|| String::from("GPT entry array byte offset overflow"))?;

    let mut array_buf = vec![0u8; array_bytes_len];
    read_exact_clean(device, array_offset, &mut array_buf)?;
    let computed_array_crc32 = crc32_ieee(&array_buf);

    if computed_array_crc32 != stored_partition_array_crc32 {
        return Err(format!(
            "GPT partition entry array CRC32 mismatch at LBA {partition_entry_lba}: stored=0x{stored_partition_array_crc32:08X}, computed=0x{computed_array_crc32:08X}"
        ));
    }

    let step = sizeof_partition_entry as usize;
    let mut partitions = Vec::new();
    for idx in 0..(num_partition_entries as usize) {
        let entry = &array_buf[idx * step..(idx + 1) * step];
        if entry[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let mut type_raw = [0u8; 16];
        type_raw.copy_from_slice(&entry[0..16]);
        let type_guid = format_uefi_guid(&type_raw);

        let mut uniq_raw = [0u8; 16];
        uniq_raw.copy_from_slice(&entry[16..32]);
        let unique_guid = format_uefi_guid(&uniq_raw);

        let starting_lba = u64::from_le_bytes([
            entry[32], entry[33], entry[34], entry[35], entry[36], entry[37], entry[38], entry[39],
        ]);
        let ending_lba = u64::from_le_bytes([
            entry[40], entry[41], entry[42], entry[43], entry[44], entry[45], entry[46], entry[47],
        ]);
        if ending_lba < starting_lba {
            return Err(format!(
                "GPT entry {idx} has ending_lba ({ending_lba}) < starting_lba ({starting_lba})"
            ));
        }

        let attributes = u64::from_le_bytes([
            entry[48], entry[49], entry[50], entry[51], entry[52], entry[53], entry[54], entry[55],
        ]);
        let name = decode_utf16le_name(&entry[56..128]);
        let sector_count = ending_lba - starting_lba + 1;

        partitions.push(GptPartitionEntry {
            entry_index: idx as u32,
            type_name: String::from(gpt_type_guid_name(&type_guid)),
            type_guid,
            unique_guid,
            starting_lba,
            ending_lba,
            attributes,
            name,
            start_offset_bytes: starting_lba.saturating_mul(lb_bytes),
            size_bytes: sector_count.saturating_mul(lb_bytes),
        });
    }

    let header = GptHeader {
        revision,
        header_size,
        stored_header_crc32,
        computed_header_crc32,
        my_lba,
        alternate_lba,
        first_usable_lba,
        last_usable_lba,
        disk_guid,
        partition_entry_lba,
        num_partition_entries,
        sizeof_partition_entry,
        stored_partition_array_crc32,
        computed_partition_array_crc32: Some(computed_array_crc32),
    };

    Ok(EvaluatedGptCandidate {
        header,
        raw_guid_bytes,
        partitions,
    })
}

fn synthesize_primary_lba1_header_from_backup(
    backup: &GptHeader,
    raw_guid_bytes: &[u8; 16],
) -> Vec<u8> {
    let mut hdr = vec![0u8; MIN_GPT_HEADER_SIZE as usize];
    hdr[0..8].copy_from_slice(GPT_SIGNATURE);
    hdr[8..12].copy_from_slice(&backup.revision.to_le_bytes());
    hdr[12..16].copy_from_slice(&MIN_GPT_HEADER_SIZE.to_le_bytes());
    // 16..20: header_crc32 zeroed during preimage computation
    // 20..24: reserved 0
    let proposed_primary_lba: u64 = if backup.alternate_lba > 0 {
        backup.alternate_lba
    } else {
        1
    };
    let proposed_entry_lba: u64 = 2;
    hdr[24..32].copy_from_slice(&proposed_primary_lba.to_le_bytes());
    hdr[32..40].copy_from_slice(&backup.my_lba.to_le_bytes());
    hdr[40..48].copy_from_slice(&backup.first_usable_lba.to_le_bytes());
    hdr[48..56].copy_from_slice(&backup.last_usable_lba.to_le_bytes());
    hdr[56..72].copy_from_slice(raw_guid_bytes);
    hdr[72..80].copy_from_slice(&proposed_entry_lba.to_le_bytes());
    hdr[80..84].copy_from_slice(&backup.num_partition_entries.to_le_bytes());
    hdr[84..88].copy_from_slice(&backup.sizeof_partition_entry.to_le_bytes());
    hdr[88..92].copy_from_slice(&backup.stored_partition_array_crc32.to_le_bytes());

    let crc = crc32_ieee(&hdr);
    hdr[16..20].copy_from_slice(&crc.to_le_bytes());
    hdr
}

/// Parses and cross-validates Primary GPT (LBA 1) and Backup GPT (last LBA), verifying both Header CRC32
/// and Partition Entry Array CRC32. Automatically restores partition entries and proposes a reconstructed
/// LBA 1 header from Backup GPT when Primary GPT is corrupted.
pub fn parse_gpt(device: &dyn BlockDevice) -> PartitionResult<GptParseReport> {
    let sector_size = device.sector_size();
    if sector_size < 512 || !sector_size.is_power_of_two() {
        return Err(PartitionError::InvalidSectorSize { sector_size });
    }
    let lb_bytes = u64::from(sector_size);
    let total_lbas = device.size_bytes() / lb_bytes;
    if total_lbas < 3 {
        return Err(PartitionError::InvalidGpt {
            reason: format!("device too small for GPT ({total_lbas} LBAs)"),
        });
    }

    let last_lba = total_lbas - 1;
    let primary_res = try_parse_gpt_at_lba(device, 1, lb_bytes);

    // Candidate backup LBA: check `primary.alternate_lba` first (if primary succeeded and differs from `last_lba`),
    // otherwise check `last_lba` at the end of the disk.
    let backup_res = match &primary_res {
        Ok(prim) if prim.header.alternate_lba > 1 && prim.header.alternate_lba < total_lbas => {
            try_parse_gpt_at_lba(device, prim.header.alternate_lba, lb_bytes)
                .or_else(|_| try_parse_gpt_at_lba(device, last_lba, lb_bytes))
        }
        _ => try_parse_gpt_at_lba(device, last_lba, lb_bytes),
    };

    let mut warnings = Vec::new();

    match (primary_res, backup_res) {
        (Ok(prim), Ok(back)) => {
            let mut discrepancy = false;
            if prim.header.disk_guid != back.header.disk_guid {
                discrepancy = true;
                warnings.push(format!(
                    "Primary disk_guid ({}) != Backup disk_guid ({})",
                    prim.header.disk_guid, back.header.disk_guid
                ));
            }
            if prim.header.stored_partition_array_crc32 != back.header.stored_partition_array_crc32
            {
                discrepancy = true;
                warnings.push(format!(
                    "Primary partition array CRC32 (0x{:08X}) != Backup array CRC32 (0x{:08X})",
                    prim.header.stored_partition_array_crc32,
                    back.header.stored_partition_array_crc32
                ));
            }
            if prim.header.first_usable_lba != back.header.first_usable_lba
                || prim.header.last_usable_lba != back.header.last_usable_lba
            {
                discrepancy = true;
                warnings.push(String::from(
                    "Primary and Backup GPT disagree on usable LBA bounds",
                ));
            }
            if prim.header.alternate_lba != back.header.my_lba {
                discrepancy = true;
                warnings.push(format!(
                    "Primary alternate_lba ({}) != Backup my_lba ({})",
                    prim.header.alternate_lba, back.header.my_lba
                ));
            }

            let health = if discrepancy {
                GptHealthStatus::BothValidWithDiscrepancy
            } else {
                GptHealthStatus::HealthyBothMatched
            };

            Ok(GptParseReport {
                health,
                authoritative_header: prim.header.clone(),
                primary_header: Some(prim.header),
                backup_header: Some(back.header),
                partitions: prim.partitions,
                recovery_proposal: None,
                warnings,
            })
        }
        (Ok(prim), Err(back_err)) => {
            warnings.push(format!("Backup GPT missing or corrupted: {back_err}"));
            Ok(GptParseReport {
                health: GptHealthStatus::PrimaryValidBackupCorrupted,
                authoritative_header: prim.header.clone(),
                primary_header: Some(prim.header),
                backup_header: None,
                partitions: prim.partitions,
                recovery_proposal: None,
                warnings,
            })
        }
        (Err(prim_err), Ok(back)) => {
            warnings.push(format!(
                "Primary GPT corrupted ({prim_err}); automatically recovered from Backup GPT at LBA {}",
                back.header.my_lba
            ));
            let reconstructed =
                synthesize_primary_lba1_header_from_backup(&back.header, &back.raw_guid_bytes);
            let proposal = GptRecoveryProposal {
                primary_failure_reason: prim_err,
                backup_header_lba: back.header.my_lba,
                proposed_primary_lba: 1,
                proposed_primary_entry_array_lba: 2,
                disk_guid: back.header.disk_guid.clone(),
                recovered_partition_count: back.partitions.len(),
                reconstructed_lba1_header_bytes: reconstructed,
            };

            Ok(GptParseReport {
                health: GptHealthStatus::RecoveredFromBackup,
                authoritative_header: back.header.clone(),
                primary_header: None,
                backup_header: Some(back.header),
                partitions: back.partitions,
                recovery_proposal: Some(proposal),
                warnings,
            })
        }
        (Err(prim_err), Err(back_err)) => Err(PartitionError::InvalidGpt {
            reason: format!("primary=({prim_err}); backup=({back_err})"),
        }),
    }
}
