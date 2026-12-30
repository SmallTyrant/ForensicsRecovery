use std::collections::BTreeSet;

use forensic_core::{BlockDevice, ReadStatus};
use serde::{Deserialize, Serialize};

use crate::error::{PartitionError, PartitionResult};
use crate::types::{DiscoveredPartition, PartitionSourceScheme};

/// Maximum EBR chain hops allowed even without exact offset cycles, preventing pathological traversal.
pub const MAX_EBR_CHAIN_HOPS: usize = 1024;

pub const fn is_extended_mbr_type(partition_type: u8) -> bool {
    matches!(partition_type, 0x05 | 0x0F | 0x85)
}

pub const fn mbr_type_description(partition_type: u8) -> &'static str {
    match partition_type {
        0x00 => "Empty",
        0x01 => "FAT12",
        0x04 | 0x06 | 0x0E => "FAT16",
        0x05 | 0x0F | 0x85 => "ExtendedContainer",
        0x07 => "NTFS_exFAT_HPFS",
        0x0B | 0x0C => "FAT32",
        0x1B | 0x1C => "Hidden_FAT32",
        0x17 => "Hidden_NTFS_exFAT",
        0x82 => "Linux_Swap",
        0x83 => "Linux_Native",
        0x8E => "Linux_LVM",
        0xEE => "GPT_Protective",
        0xEF => "EFI_System",
        _ => "MBR_Other",
    }
}

/// Raw or logical partition entry extracted from MBR (LBA 0) or an EBR chain link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MbrPartitionEntry {
    pub slot_index: usize,
    pub is_logical_ebr: bool,
    pub bootable: bool,
    pub raw_status: u8,
    pub partition_type: u8,
    pub type_name: String,
    pub start_lba: u64,
    pub sector_count: u64,
    pub start_offset_bytes: u64,
    pub size_bytes: u64,
    pub exceeds_device_bounds: bool,
}

/// Complete forensic MBR + EBR parse report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MbrParseReport {
    pub disk_signature: u32,
    pub has_gpt_protective_partition: bool,
    pub ebr_loop_detected: bool,
    pub visited_ebr_offsets: Vec<u64>,
    pub partitions: Vec<MbrPartitionEntry>,
    pub warnings: Vec<String>,
}

impl MbrParseReport {
    /// Converts non-container, non-protective MBR/EBR partitions into [`DiscoveredPartition`] items.
    pub fn to_discovered_partitions(&self) -> Vec<DiscoveredPartition> {
        let mut out = Vec::new();
        for entry in &self.partitions {
            if entry.partition_type == 0x00
                || entry.partition_type == 0xEE
                || is_extended_mbr_type(entry.partition_type)
                || entry.sector_count == 0
            {
                continue;
            }
            let mut notes = Vec::new();
            if entry.bootable {
                notes.push(String::from("bootable flag (0x80) set"));
            }
            if entry.exceeds_device_bounds {
                notes.push(String::from(
                    "warning: declared partition end exceeds device size",
                ));
            }
            out.push(DiscoveredPartition {
                index: out.len(),
                source_scheme: if entry.is_logical_ebr {
                    PartitionSourceScheme::MbrLogicalEbr
                } else {
                    PartitionSourceScheme::MbrPrimary
                },
                start_offset_bytes: entry.start_offset_bytes,
                size_bytes: entry.size_bytes,
                type_label: format!("MBR:0x{:02X} ({})", entry.partition_type, entry.type_name),
                name: None,
                confidence_score: if entry.exceeds_device_bounds { 70 } else { 95 },
                notes,
            });
        }
        out
    }
}

#[derive(Debug, Clone, Copy)]
struct RawMbrSlot {
    status: u8,
    partition_type: u8,
    rel_start_lba: u32,
    sector_count: u32,
}

fn decode_mbr_slot(bytes_16: &[u8]) -> RawMbrSlot {
    let status = bytes_16[0];
    let partition_type = bytes_16[4];
    let rel_start_lba = u32::from_le_bytes([bytes_16[8], bytes_16[9], bytes_16[10], bytes_16[11]]);
    let sector_count = u32::from_le_bytes([bytes_16[12], bytes_16[13], bytes_16[14], bytes_16[15]]);
    RawMbrSlot {
        status,
        partition_type,
        rel_start_lba,
        sector_count,
    }
}

fn read_sector_512(device: &dyn BlockDevice, byte_offset: u64) -> PartitionResult<[u8; 512]> {
    let mut sector = [0u8; 512];
    let status = device.read_at(byte_offset, &mut sector)?;
    match status {
        ReadStatus::Full => Ok(sector),
        ReadStatus::Partial { bytes_read } => Err(PartitionError::MissingMbrSignature {
            found: u16::from(bytes_read as u8),
        }),
        ReadStatus::BadSector { .. } | ReadStatus::Eof => {
            Err(PartitionError::MissingMbrSignature { found: 0 })
        }
    }
}

/// Parses LBA 0 MBR (4 primary slots) and traverses any Extended Boot Record (EBR) chains
/// with strict visited-offset cycle detection (`BTreeSet<u64>`).
pub fn parse_mbr(device: &dyn BlockDevice) -> PartitionResult<MbrParseReport> {
    let sector_size = device.sector_size();
    if sector_size < 512 || !sector_size.is_power_of_two() {
        return Err(PartitionError::InvalidSectorSize { sector_size });
    }
    let lb_bytes = u64::from(sector_size);
    let total_device_bytes = device.size_bytes();

    let lba0 = read_sector_512(device, 0)?;
    let sig = u16::from_le_bytes([lba0[510], lba0[511]]);
    if sig != 0xAA55 {
        return Err(PartitionError::MissingMbrSignature { found: sig });
    }

    let disk_signature = u32::from_le_bytes([lba0[440], lba0[441], lba0[442], lba0[443]]);
    let mut has_gpt_protective_partition = false;
    let mut ebr_loop_detected = false;
    let mut visited_ebr_set: BTreeSet<u64> = BTreeSet::new();
    let mut partitions = Vec::new();
    let mut warnings = Vec::new();
    let mut extended_containers: Vec<u64> = Vec::new();

    for slot_idx in 0..4usize {
        let base = 446 + slot_idx * 16;
        let raw = decode_mbr_slot(&lba0[base..base + 16]);
        if raw.partition_type == 0x00 || raw.sector_count == 0 {
            continue;
        }
        if raw.partition_type == 0xEE {
            has_gpt_protective_partition = true;
        }

        let start_lba = u64::from(raw.rel_start_lba);
        let sector_count = u64::from(raw.sector_count);
        let start_offset_bytes = start_lba.saturating_mul(lb_bytes);
        let size_bytes = sector_count.saturating_mul(lb_bytes);
        let exceeds_device_bounds =
            start_offset_bytes.saturating_add(size_bytes) > total_device_bytes;

        if exceeds_device_bounds {
            warnings.push(format!(
                "primary MBR slot {slot_idx} (type 0x{:02X}) exceeds device capacity",
                raw.partition_type
            ));
        }

        if is_extended_mbr_type(raw.partition_type) {
            extended_containers.push(start_lba);
        }

        partitions.push(MbrPartitionEntry {
            slot_index: slot_idx,
            is_logical_ebr: false,
            bootable: (raw.status & 0x80) != 0,
            raw_status: raw.status,
            partition_type: raw.partition_type,
            type_name: String::from(mbr_type_description(raw.partition_type)),
            start_lba,
            sector_count,
            start_offset_bytes,
            size_bytes,
            exceeds_device_bounds,
        });
    }

    // Traverse EBR chain(s) with cycle detection
    let mut next_logical_index = 4usize;
    for ext_base_lba in extended_containers {
        let mut current_ebr_lba = ext_base_lba;
        let mut hops = 0usize;

        loop {
            if hops >= MAX_EBR_CHAIN_HOPS {
                warnings.push(format!(
                    "EBR chain reached safety hop limit ({MAX_EBR_CHAIN_HOPS}) at LBA {current_ebr_lba}"
                ));
                break;
            }
            hops += 1;

            let Some(ebr_byte_offset) = current_ebr_lba.checked_mul(lb_bytes) else {
                warnings.push(format!("EBR LBA overflow at LBA {current_ebr_lba}"));
                break;
            };

            if ebr_byte_offset == 0 {
                ebr_loop_detected = true;
                warnings.push(String::from(
                    "EBR chain illegally pointed back to LBA 0 (MBR); loop aborted",
                ));
                break;
            }

            if !visited_ebr_set.insert(ebr_byte_offset) {
                ebr_loop_detected = true;
                warnings.push(format!(
                    "EBR infinite loop prevented: already visited EBR at byte offset {ebr_byte_offset} (LBA {current_ebr_lba})"
                ));
                break;
            }

            if ebr_byte_offset.saturating_add(512) > total_device_bytes {
                warnings.push(format!(
                    "EBR at byte offset {ebr_byte_offset} lies beyond device size {total_device_bytes}"
                ));
                break;
            }

            let ebr_sector = match read_sector_512(device, ebr_byte_offset) {
                Ok(sec) => sec,
                Err(_) => {
                    warnings.push(format!(
                        "unreadable EBR sector at byte offset {ebr_byte_offset}"
                    ));
                    break;
                }
            };

            let ebr_sig = u16::from_le_bytes([ebr_sector[510], ebr_sector[511]]);
            if ebr_sig != 0xAA55 {
                warnings.push(format!(
                    "invalid EBR signature 0x{ebr_sig:04X} at byte offset {ebr_byte_offset}"
                ));
                break;
            }

            // EBR Entry 0 (446..462): Logical partition relative to `current_ebr_lba`
            let logical_raw = decode_mbr_slot(&ebr_sector[446..462]);
            if logical_raw.partition_type != 0x00
                && !is_extended_mbr_type(logical_raw.partition_type)
                && logical_raw.sector_count > 0
            {
                let abs_start_lba =
                    current_ebr_lba.saturating_add(u64::from(logical_raw.rel_start_lba));
                let sec_count = u64::from(logical_raw.sector_count);
                let start_offset_bytes = abs_start_lba.saturating_mul(lb_bytes);
                let size_bytes = sec_count.saturating_mul(lb_bytes);
                let exceeds_device_bounds =
                    start_offset_bytes.saturating_add(size_bytes) > total_device_bytes;

                partitions.push(MbrPartitionEntry {
                    slot_index: next_logical_index,
                    is_logical_ebr: true,
                    bootable: (logical_raw.status & 0x80) != 0,
                    raw_status: logical_raw.status,
                    partition_type: logical_raw.partition_type,
                    type_name: String::from(mbr_type_description(logical_raw.partition_type)),
                    start_lba: abs_start_lba,
                    sector_count: sec_count,
                    start_offset_bytes,
                    size_bytes,
                    exceeds_device_bounds,
                });
                next_logical_index += 1;
            }

            // EBR Entry 1 (462..478): Next EBR link relative to `ext_base_lba`
            let link_raw = decode_mbr_slot(&ebr_sector[462..478]);
            if link_raw.partition_type == 0x00 || link_raw.sector_count == 0 {
                break;
            }
            current_ebr_lba = ext_base_lba.saturating_add(u64::from(link_raw.rel_start_lba));
        }
    }

    Ok(MbrParseReport {
        disk_signature,
        has_gpt_protective_partition,
        ebr_loop_detected,
        visited_ebr_offsets: visited_ebr_set.into_iter().collect(),
        partitions,
        warnings,
    })
}
