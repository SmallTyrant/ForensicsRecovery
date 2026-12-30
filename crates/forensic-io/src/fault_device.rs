#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex};

use forensic_core::{BlockDevice, ByteRange, CoreResult, ForensicError, ReadStatus};

/// Pure in-memory read-only [`BlockDevice`] useful for deterministic unit/integration testing without touching physical disks.
#[derive(Debug, Clone)]
pub struct MemoryBlockDevice {
    device_id: String,
    sector_size: u32,
    data: Arc<Vec<u8>>,
}

impl MemoryBlockDevice {
    pub fn new(device_id: impl Into<String>, sector_size: u32, data: Vec<u8>) -> CoreResult<Self> {
        if sector_size == 0 {
            return Err(ForensicError::InvalidParameter {
                reason: String::from("sector_size must be greater than zero"),
            });
        }
        Ok(Self {
            device_id: device_id.into(),
            sector_size,
            data: Arc::new(data),
        })
    }
}

impl BlockDevice for MemoryBlockDevice {
    fn size_bytes(&self) -> u64 {
        self.data.len() as u64
    }

    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn device_id(&self) -> &str {
        &self.device_id
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> CoreResult<ReadStatus> {
        let total = self.size_bytes();
        if offset >= total {
            return Ok(ReadStatus::Eof);
        }
        if buf.is_empty() {
            return Ok(ReadStatus::Full);
        }

        let available = (total - offset) as usize;
        let to_copy = available.min(buf.len());
        let start = offset as usize;
        buf[..to_copy].copy_from_slice(&self.data[start..start + to_copy]);

        if to_copy == buf.len() {
            Ok(ReadStatus::Full)
        } else {
            Ok(ReadStatus::Partial {
                bytes_read: to_copy,
            })
        }
    }
}

/// Fault behavior injected for a specific byte/sector range in [`FaultInjectBlockDevice`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FaultMode {
    /// Always fails with `ReadStatus::BadSector` on every read overlapping this range.
    Permanent,
    /// Fails for the first `remaining_failures` overlapping reads, then succeeds cleanly on subsequent retries.
    TransientAttempts { remaining_failures: u32 },
    /// Fails whenever the caller's read buffer is larger than `max_succeed_read_bytes`
    /// (e.g. `max_succeed_read_bytes: 512` fails 1 MiB Pass 1 and 4 KiB Pass 2 probes, then succeeds on 512B sector retry).
    RecoverableAtMaxReadSize { max_succeed_read_bytes: usize },
}

#[derive(Debug, Clone)]
struct FaultRuleState {
    range: ByteRange,
    mode: FaultMode,
    triggered_count: u64,
    recovered_count: u64,
}

/// Snapshot of fault-injection counters for verification in tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FaultTelemetry {
    pub total_fault_triggers: u64,
    pub total_recovered_reads: u64,
}

/// Read-only [`BlockDevice`] decorator that injects permanent or transient bad-sector faults
/// into configured byte or sector ranges without ever touching real physical hardware.
pub struct FaultInjectBlockDevice {
    inner: Box<dyn BlockDevice>,
    rules: Mutex<Vec<FaultRuleState>>,
}

impl FaultInjectBlockDevice {
    pub fn new(inner: Box<dyn BlockDevice>) -> Self {
        Self {
            inner,
            rules: Mutex::new(Vec::new()),
        }
    }

    /// Injects a fault over an explicit byte range `[offset, offset + len)`.
    pub fn add_byte_fault(&self, offset: u64, len: u64, mode: FaultMode) -> CoreResult<()> {
        if len == 0 {
            return Err(ForensicError::InvalidRange {
                offset,
                len,
                reason: String::from("fault range length must be greater than zero"),
            });
        }
        let mut guard = self.rules.lock().map_err(|_| {
            ForensicError::Io(std::io::Error::other(
                "FaultInjectBlockDevice mutex poisoned",
            ))
        })?;
        guard.push(FaultRuleState {
            range: ByteRange::new(offset, len),
            mode,
            triggered_count: 0,
            recovered_count: 0,
        });
        Ok(())
    }

    /// Injects a fault over `[start_sector * sector_size, (start_sector + sector_count) * sector_size)`.
    pub fn add_sector_fault(
        &self,
        start_sector: u64,
        sector_count: u64,
        mode: FaultMode,
    ) -> CoreResult<()> {
        let sector_bytes = u64::from(self.inner.sector_size());
        let offset = start_sector.saturating_mul(sector_bytes);
        let len = sector_count.saturating_mul(sector_bytes);
        self.add_byte_fault(offset, len, mode)
    }

    pub fn inject_permanent_bad_sectors(
        &self,
        start_sector: u64,
        sector_count: u64,
    ) -> CoreResult<()> {
        self.add_sector_fault(start_sector, sector_count, FaultMode::Permanent)
    }

    pub fn inject_transient_bad_sectors(
        &self,
        start_sector: u64,
        sector_count: u64,
        failures_before_recovery: u32,
    ) -> CoreResult<()> {
        self.add_sector_fault(
            start_sector,
            sector_count,
            FaultMode::TransientAttempts {
                remaining_failures: failures_before_recovery,
            },
        )
    }

    pub fn inject_512b_recoverable_bad_sectors(
        &self,
        start_sector: u64,
        sector_count: u64,
    ) -> CoreResult<()> {
        self.add_sector_fault(
            start_sector,
            sector_count,
            FaultMode::RecoverableAtMaxReadSize {
                max_succeed_read_bytes: 512,
            },
        )
    }

    pub fn telemetry(&self) -> CoreResult<FaultTelemetry> {
        let guard = self.rules.lock().map_err(|_| {
            ForensicError::Io(std::io::Error::other(
                "FaultInjectBlockDevice mutex poisoned",
            ))
        })?;
        let mut triggers = 0u64;
        let mut recovered = 0u64;
        for rule in guard.iter() {
            triggers = triggers.saturating_add(rule.triggered_count);
            recovered = recovered.saturating_add(rule.recovered_count);
        }
        Ok(FaultTelemetry {
            total_fault_triggers: triggers,
            total_recovered_reads: recovered,
        })
    }
}

pub(crate) fn merge_byte_ranges(mut ranges: Vec<ByteRange>) -> Vec<ByteRange> {
    ranges.retain(|r| r.len > 0);
    if ranges.len() <= 1 {
        return ranges;
    }
    ranges.sort_by_key(|r| (r.offset, r.len));
    let mut merged: Vec<ByteRange> = Vec::with_capacity(ranges.len());
    for r in ranges {
        if let Some(last) = merged.last_mut() {
            if r.offset <= last.end_exclusive() {
                let new_end = last.end_exclusive().max(r.end_exclusive());
                last.len = new_end.saturating_sub(last.offset);
                continue;
            }
        }
        merged.push(r);
    }
    merged
}

impl BlockDevice for FaultInjectBlockDevice {
    fn size_bytes(&self) -> u64 {
        self.inner.size_bytes()
    }

    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }

    fn device_id(&self) -> &str {
        self.inner.device_id()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> CoreResult<ReadStatus> {
        let total_size = self.inner.size_bytes();
        if offset >= total_size {
            return Ok(ReadStatus::Eof);
        }
        if buf.is_empty() {
            return Ok(ReadStatus::Full);
        }

        let requested_len = buf.len();
        let inner_status = self.inner.read_at(offset, buf)?;
        let (actual_len, mut bad_ranges) = match inner_status {
            ReadStatus::Eof => return Ok(ReadStatus::Eof),
            ReadStatus::Full => (requested_len, Vec::new()),
            ReadStatus::Partial { bytes_read } => (bytes_read, Vec::new()),
            ReadStatus::BadSector {
                readable_bytes,
                bad_ranges,
            } => {
                let bad_sum: usize = bad_ranges.iter().map(|r| r.len as usize).sum();
                (
                    readable_bytes.saturating_add(bad_sum).min(requested_len),
                    bad_ranges,
                )
            }
        };

        if actual_len == 0 {
            return Ok(ReadStatus::Eof);
        }

        let read_window = ByteRange::new(offset, actual_len as u64);
        let mut guard = self.rules.lock().map_err(|_| {
            ForensicError::Io(std::io::Error::other(
                "FaultInjectBlockDevice mutex poisoned",
            ))
        })?;

        for rule in guard.iter_mut() {
            if !read_window.overlaps(&rule.range) {
                continue;
            }

            let should_fail = match &mut rule.mode {
                FaultMode::Permanent => true,
                FaultMode::TransientAttempts { remaining_failures } => {
                    if *remaining_failures > 0 {
                        *remaining_failures -= 1;
                        true
                    } else {
                        false
                    }
                }
                FaultMode::RecoverableAtMaxReadSize {
                    max_succeed_read_bytes,
                } => requested_len > *max_succeed_read_bytes,
            };

            if should_fail {
                rule.triggered_count = rule.triggered_count.saturating_add(1);
                let overlap_start = read_window.offset.max(rule.range.offset);
                let overlap_end = read_window.end_exclusive().min(rule.range.end_exclusive());
                let overlap_len = overlap_end.saturating_sub(overlap_start);
                if overlap_len > 0 {
                    let local_start = (overlap_start - offset) as usize;
                    let local_end = local_start.saturating_add(overlap_len as usize);
                    buf[local_start..local_end].fill(0x00);
                    bad_ranges.push(ByteRange::new(overlap_start, overlap_len));
                }
            } else {
                rule.recovered_count = rule.recovered_count.saturating_add(1);
            }
        }
        drop(guard);

        let merged_bad = merge_byte_ranges(bad_ranges);
        if merged_bad.is_empty() {
            if actual_len == requested_len {
                Ok(ReadStatus::Full)
            } else {
                Ok(ReadStatus::Partial {
                    bytes_read: actual_len,
                })
            }
        } else {
            let total_bad_bytes: usize = merged_bad.iter().map(|r| r.len as usize).sum();
            let readable_bytes = actual_len.saturating_sub(total_bad_bytes);
            Ok(ReadStatus::BadSector {
                readable_bytes,
                bad_ranges: merged_bad,
            })
        }
    }
}
