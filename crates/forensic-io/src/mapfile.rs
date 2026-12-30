#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use forensic_core::ByteRange;
use serde::{Deserialize, Serialize};

use crate::error::{IoError, IoResult};
use crate::fault_device::merge_byte_ranges;

pub const MAPFILE_FORMAT_VERSION: u32 = 1;

/// Forensic sector/range status inside a [`Mapfile`] (`AGENTS.md` Section 1.2).
///
/// Crucially distinguishes genuine all-zero source sectors (`ZeroedInSource`) from
/// unreadable sectors whose output bytes were substituted with `0x00` (`BadSector`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum SectorState {
    Untried,
    Readable,
    BadSector,
    ZeroedInSource,
}

/// Contiguous byte extent `[offset, offset + len)` sharing a uniform [`SectorState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapExtent {
    pub offset: u64,
    pub len: u64,
    pub state: SectorState,
}

impl MapExtent {
    pub const fn new(offset: u64, len: u64, state: SectorState) -> Self {
        Self { offset, len, state }
    }

    pub const fn end_exclusive(&self) -> u64 {
        self.offset.saturating_add(self.len)
    }

    pub const fn as_byte_range(&self) -> ByteRange {
        ByteRange::new(self.offset, self.len)
    }
}

/// Auto-coalescing forensic sector map tracking `Untried`, `Readable`, `BadSector`, and `ZeroedInSource` ranges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mapfile {
    pub version: u32,
    pub device_id: String,
    pub total_size_bytes: u64,
    pub sector_size: u32,
    pub extents: Vec<MapExtent>,
}

impl Mapfile {
    /// Initializes a new [`Mapfile`] covering `0..total_size_bytes` in [`SectorState::Untried`].
    pub fn new(
        device_id: impl Into<String>,
        total_size_bytes: u64,
        sector_size: u32,
    ) -> IoResult<Self> {
        if sector_size == 0 {
            return Err(IoError::InvalidMapfile {
                reason: String::from("sector_size must be greater than zero"),
            });
        }

        let extents = if total_size_bytes > 0 {
            vec![MapExtent::new(0, total_size_bytes, SectorState::Untried)]
        } else {
            Vec::new()
        };

        Ok(Self {
            version: MAPFILE_FORMAT_VERSION,
            device_id: device_id.into(),
            total_size_bytes,
            sector_size,
            extents,
        })
    }

    /// Updates `[offset, offset + len)` to `new_state`, splitting overlapping extents and
    /// automatically merging neighboring extents with identical [`SectorState`].
    pub fn update_range(&mut self, offset: u64, len: u64, new_state: SectorState) -> IoResult<()> {
        if len == 0 {
            return Ok(());
        }
        let end = offset
            .checked_add(len)
            .ok_or_else(|| IoError::InvalidMapfile {
                reason: format!("range overflow: offset={offset}, len={len}"),
            })?;
        if end > self.total_size_bytes {
            return Err(IoError::InvalidMapfile {
                reason: format!(
                    "update range [{offset}, {end}) exceeds total_size_bytes {}",
                    self.total_size_bytes
                ),
            });
        }

        let mut next_extents: Vec<MapExtent> = Vec::with_capacity(self.extents.len() + 2);
        let mut inserted = false;

        for ext in &self.extents {
            let ext_end = ext.end_exclusive();
            if ext_end <= offset {
                Self::push_coalesced(&mut next_extents, *ext);
                continue;
            }
            if ext.offset >= end {
                if !inserted {
                    Self::push_coalesced(&mut next_extents, MapExtent::new(offset, len, new_state));
                    inserted = true;
                }
                Self::push_coalesced(&mut next_extents, *ext);
                continue;
            }

            // `ext` overlaps `[offset, end)`
            if ext.offset < offset {
                Self::push_coalesced(
                    &mut next_extents,
                    MapExtent::new(ext.offset, offset - ext.offset, ext.state),
                );
            }
            if !inserted {
                Self::push_coalesced(&mut next_extents, MapExtent::new(offset, len, new_state));
                inserted = true;
            }
            if ext_end > end {
                Self::push_coalesced(
                    &mut next_extents,
                    MapExtent::new(end, ext_end - end, ext.state),
                );
            }
        }

        if !inserted {
            Self::push_coalesced(&mut next_extents, MapExtent::new(offset, len, new_state));
        }

        self.extents = next_extents;
        Ok(())
    }

    fn push_coalesced(out: &mut Vec<MapExtent>, candidate: MapExtent) {
        if candidate.len == 0 {
            return;
        }
        if let Some(last) = out.last_mut() {
            if last.state == candidate.state && last.end_exclusive() == candidate.offset {
                last.len = last.len.saturating_add(candidate.len);
                return;
            }
        }
        out.push(candidate);
    }

    /// Classifies an observed data buffer `[offset, offset + data.len())` into `BadSector`,
    /// `ZeroedInSource`, and `Readable` at `sector_size` granularity.
    ///
    /// Any sub-range overlapping `bad_ranges` is strictly recorded as `BadSector` even though
    /// its bytes in `data` were zero-padded (`0x00`).
    pub fn record_buffer_observation(
        &mut self,
        offset: u64,
        data: &[u8],
        sector_size: u32,
        bad_ranges: &[ByteRange],
    ) -> IoResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        let step = (sector_size.max(1)) as usize;
        let normalized_bad = merge_byte_ranges(bad_ranges.to_vec());

        // First classify intact vs zeroed sectors across the buffer, then stamp exact `bad_ranges`
        // so sub-sector or multi-sector bad ranges are always preserved accurately.
        let mut cursor = 0usize;
        while cursor < data.len() {
            let chunk_len = step.min(data.len() - cursor);
            let slice = &data[cursor..cursor + chunk_len];
            let sec_offset = offset.saturating_add(cursor as u64);
            let sec_range = ByteRange::new(sec_offset, chunk_len as u64);

            let overlaps_bad = normalized_bad.iter().any(|b| b.overlaps(&sec_range));
            if !overlaps_bad {
                let state = if slice.iter().all(|&b| b == 0) {
                    SectorState::ZeroedInSource
                } else {
                    SectorState::Readable
                };
                self.update_range(sec_offset, chunk_len as u64, state)?;
            } else {
                // Default overlapping sector to Readable if any non-bad bytes exist, before exact BadSector stamping below.
                // Wait: if the entire sector is covered by `bad_ranges`, stamping below marks it BadSector directly.
                let completely_bad = normalized_bad.iter().any(|b| {
                    b.offset <= sec_range.offset && b.end_exclusive() >= sec_range.end_exclusive()
                });
                if !completely_bad {
                    // Check non-bad bytes within this sector
                    let mut all_non_bad_zero = true;
                    for (idx, &byte) in slice.iter().enumerate() {
                        let byte_off = sec_offset.saturating_add(idx as u64);
                        let in_bad = normalized_bad
                            .iter()
                            .any(|b| byte_off >= b.offset && byte_off < b.end_exclusive());
                        if !in_bad && byte != 0 {
                            all_non_bad_zero = false;
                            break;
                        }
                    }
                    let base_state = if all_non_bad_zero {
                        SectorState::ZeroedInSource
                    } else {
                        SectorState::Readable
                    };
                    self.update_range(sec_offset, chunk_len as u64, base_state)?;
                }
            }
            cursor += chunk_len;
        }

        let buf_end = offset.saturating_add(data.len() as u64);
        for bad in &normalized_bad {
            let clipped_start = bad.offset.max(offset);
            let clipped_end = bad.end_exclusive().min(buf_end);
            if clipped_end > clipped_start {
                self.update_range(
                    clipped_start,
                    clipped_end - clipped_start,
                    SectorState::BadSector,
                )?;
            }
        }

        Ok(())
    }

    /// Queries whether `[offset, offset + len)` overlaps any `BadSector` extents and returns
    /// the exact intersected bad byte ranges.
    pub fn query_bad_ranges(&self, offset: u64, len: u64) -> Vec<ByteRange> {
        if len == 0 {
            return Vec::new();
        }
        let query = ByteRange::new(offset, len);
        let mut hits = Vec::new();

        for ext in &self.extents {
            if ext.end_exclusive() <= query.offset {
                continue;
            }
            if ext.offset >= query.end_exclusive() {
                break;
            }
            if ext.state == SectorState::BadSector {
                let start = ext.offset.max(query.offset);
                let end = ext.end_exclusive().min(query.end_exclusive());
                if end > start {
                    hits.push(ByteRange::new(start, end - start));
                }
            }
        }

        hits
    }

    /// Returns all `BadSector` extents across the entire device.
    pub fn bad_extents(&self) -> Vec<ByteRange> {
        self.extents
            .iter()
            .filter(|e| e.state == SectorState::BadSector)
            .map(MapExtent::as_byte_range)
            .collect()
    }

    /// Total number of bytes currently in `state`.
    pub fn total_bytes_in_state(&self, state: SectorState) -> u64 {
        self.extents
            .iter()
            .filter(|e| e.state == state)
            .fold(0u64, |acc, e| acc.saturating_add(e.len))
    }

    /// Total count of bad logical sectors across all `BadSector` extents.
    pub fn bad_sector_count(&self) -> u64 {
        let sec = u64::from(self.sector_size.max(1));
        self.extents
            .iter()
            .filter(|e| e.state == SectorState::BadSector)
            .fold(0u64, |acc, e| acc.saturating_add(e.len.div_ceil(sec)))
    }

    /// Validates internal continuity, non-overlap, coalescing, and total byte coverage invariants.
    pub fn validate(&self) -> IoResult<()> {
        if self.sector_size == 0 {
            return Err(IoError::InvalidMapfile {
                reason: String::from("sector_size cannot be 0"),
            });
        }
        let mut expected_offset = 0u64;
        let mut prev_state: Option<SectorState> = None;

        for ext in &self.extents {
            if ext.len == 0 {
                return Err(IoError::InvalidMapfile {
                    reason: format!("zero-length extent at offset {}", ext.offset),
                });
            }
            if ext.offset != expected_offset {
                return Err(IoError::InvalidMapfile {
                    reason: format!(
                        "discontinuity at offset {}: expected {}",
                        ext.offset, expected_offset
                    ),
                });
            }
            if prev_state == Some(ext.state) {
                return Err(IoError::InvalidMapfile {
                    reason: format!("unmerged adjacent extents of state {:?}", ext.state),
                });
            }
            expected_offset =
                expected_offset
                    .checked_add(ext.len)
                    .ok_or_else(|| IoError::InvalidMapfile {
                        reason: String::from("extent length sum overflow"),
                    })?;
            prev_state = Some(ext.state);
        }

        if expected_offset != self.total_size_bytes {
            return Err(IoError::InvalidMapfile {
                reason: format!(
                    "extents cover {expected_offset} bytes, expected total_size_bytes={}",
                    self.total_size_bytes
                ),
            });
        }

        Ok(())
    }

    /// Serializes this [`Mapfile`] to pretty JSON on disk.
    pub fn save_json(&self, path: &Path) -> IoResult<()> {
        self.validate()?;
        let encoded = serde_json::to_string_pretty(self)?;
        fs::write(path, encoded)?;
        Ok(())
    }

    /// Loads and validates a [`Mapfile`] from JSON on disk.
    pub fn load_json(path: &Path) -> IoResult<Self> {
        let content = fs::read_to_string(path)?;
        let mut mapfile: Self = serde_json::from_str(&content)?;
        // Coalesce if an externally edited JSON had adjacent identical states, then validate continuity.
        let mut coalesced = Vec::with_capacity(mapfile.extents.len());
        for ext in mapfile.extents.drain(..) {
            Self::push_coalesced(&mut coalesced, ext);
        }
        mapfile.extents = coalesced;
        mapfile.validate()?;
        Ok(mapfile)
    }
}
