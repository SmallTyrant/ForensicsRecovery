use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::sync::Arc;

use forensic_core::{
    BlockDevice, CoreResult, FileReadOutcome, FileSystemAdapter, ForensicError, PhysicalExtent,
    ReadStatus, ScannedEntry, TimestampEntry,
};
use forensic_io::Mapfile;

use crate::common::{
    decode_unix_epoch_utc, push_coalesced_extent, stream_entry_with_mapfile, ATTR_ERROR_CODE,
    ATTR_FORENSIC_NOTES, ATTR_UNRECOVERABLE_RUN,
};

const EXT4_SUPER_MAGIC: u16 = 0xEF53;
const EXT4_EXTENT_MAGIC: u16 = 0xF30A;
const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_INCOMPAT_64BIT: u32 = 0x0080;

const EXT4_ROOT_INO: u32 = 2;
const EXT4_GOOD_OLD_FIRST_INO: u32 = 11;

const S_IFMT: u16 = 0xF000;
const S_IFREG: u16 = 0x8000;
const S_IFDIR: u16 = 0x4000;

const MAX_EXT4_INODES_SCAN: u32 = 2_000_000;
const MAX_EXT4_GDT_BYTES: usize = 64 * 1024 * 1024;
const MAX_EXTENT_TREE_DEPTH: u16 = 5;

#[derive(Debug, Clone)]
struct Ext4Superblock {
    inodes_count: u32,
    total_blocks: u64,
    block_size: u64,
    inodes_per_group: u32,
    inode_size: usize,
    desc_size: usize,
    first_non_reserved_ino: u32,
    group_count: u32,
}

impl Ext4Superblock {
    fn parse(sb: &[u8; 1024], device_size: u64) -> Option<Self> {
        let magic = u16::from_le_bytes([sb[56], sb[57]]);
        if magic != EXT4_SUPER_MAGIC {
            return None;
        }

        let inodes_count = u32::from_le_bytes([sb[0], sb[1], sb[2], sb[3]]);
        let blocks_lo = u32::from_le_bytes([sb[4], sb[5], sb[6], sb[7]]);
        let first_data_block = u32::from_le_bytes([sb[20], sb[21], sb[22], sb[23]]);
        let log_block_size = u32::from_le_bytes([sb[24], sb[25], sb[26], sb[27]]);
        let blocks_per_group = u32::from_le_bytes([sb[32], sb[33], sb[34], sb[35]]);
        let inodes_per_group = u32::from_le_bytes([sb[40], sb[41], sb[42], sb[43]]);
        let rev_level = u32::from_le_bytes([sb[76], sb[77], sb[78], sb[79]]);
        let first_ino_raw = u32::from_le_bytes([sb[84], sb[85], sb[86], sb[87]]);
        let inode_size_raw = u16::from_le_bytes([sb[88], sb[89]]);
        let feature_incompat = u32::from_le_bytes([sb[96], sb[97], sb[98], sb[99]]);
        let desc_size_raw = u16::from_le_bytes([sb[254], sb[255]]);
        let blocks_hi = u32::from_le_bytes([sb[336], sb[337], sb[338], sb[339]]);

        if log_block_size > 6 || inodes_count == 0 || blocks_per_group == 0 || inodes_per_group == 0
        {
            return None;
        }
        let block_size = 1024u64 << log_block_size;

        let is_64bit = (feature_incompat & EXT4_INCOMPAT_64BIT) != 0;
        let total_blocks = u64::from(blocks_lo)
            | if is_64bit {
                u64::from(blocks_hi) << 32
            } else {
                0
            };
        if total_blocks < 4 {
            return None;
        }

        let vol_bytes = total_blocks.checked_mul(block_size)?;
        if vol_bytes > device_size {
            return None;
        }

        let inode_size = if rev_level == 0 {
            128usize
        } else {
            let sz = inode_size_raw as usize;
            if sz < 128 || !sz.is_power_of_two() || (sz as u64) > block_size {
                return None;
            }
            sz
        };

        let desc_size = if is_64bit && desc_size_raw >= 64 {
            let ds = desc_size_raw as usize;
            if ds > 1024 || !ds.is_power_of_two() {
                return None;
            }
            ds
        } else {
            32usize
        };

        let first_non_reserved_ino = if rev_level == 0 || first_ino_raw == 0 {
            EXT4_GOOD_OLD_FIRST_INO
        } else {
            first_ino_raw
        };

        let group_count = total_blocks
            .saturating_sub(u64::from(first_data_block))
            .div_ceil(u64::from(blocks_per_group)) as u32;
        if group_count == 0 {
            return None;
        }

        Some(Self {
            inodes_count,
            total_blocks,
            block_size,
            inodes_per_group,
            inode_size,
            desc_size,
            first_non_reserved_ino,
            group_count,
        })
    }

    const fn gdt_start_offset(&self) -> u64 {
        if self.block_size == 1024 {
            2048
        } else {
            self.block_size
        }
    }

    const fn is_valid_block(&self, blk: u64) -> bool {
        blk > 0 && blk < self.total_blocks
    }
}

#[derive(Debug, Clone)]
struct ParsedExt4Inode {
    mode: u16,
    links_count: u16,
    size_bytes: u64,
    dtime: u32,
    flags: u32,
    i_block: [u8; 60],
    timestamps_utc: BTreeMap<String, TimestampEntry>,
}

impl ParsedExt4Inode {
    const fn is_regular_file(&self) -> bool {
        (self.mode & S_IFMT) == S_IFREG
    }

    const fn is_directory(&self) -> bool {
        (self.mode & S_IFMT) == S_IFDIR
    }

    const fn is_deleted(&self) -> bool {
        self.dtime != 0 || self.links_count == 0
    }
}

/// Unlinked `ext2` directory slack entry whose `inode` field was zeroed (`s_ino == 0`) on `unlink`,
/// retaining its filename and neighboring active inode numbers (`prev_ino`, `next_ino`).
#[derive(Debug, Clone)]
struct ZeroInoSlackEntry {
    full_path: String,
    file_name: String,
    prev_ino: u32,
    next_ino: u32,
    claimed: bool,
}

/// Pure-Rust read-only ext4 [`FileSystemAdapter`] supporting 32B/64B Block Group Descriptors,
/// Extent Trees (`EXT4_EXTENTS_FL`), Direct/Indirect block pointers, and Deleted Inode scanning.
#[derive(Default)]
pub struct Ext4Adapter {
    mapfile: Option<(Arc<Mapfile>, u64)>,
}

impl Ext4Adapter {
    pub const fn new() -> Self {
        Self { mapfile: None }
    }

    pub fn with_mapfile(mapfile: Arc<Mapfile>, partition_base_offset: u64) -> Self {
        Self {
            mapfile: Some((mapfile, partition_base_offset)),
        }
    }

    fn read_superblock(device: &dyn BlockDevice) -> CoreResult<Option<Ext4Superblock>> {
        if device.size_bytes() < 2048 {
            return Ok(None);
        }
        let mut sb = [0u8; 1024];
        match device.read_at(1024, &mut sb)? {
            ReadStatus::Full => Ok(Ext4Superblock::parse(&sb, device.size_bytes())),
            _ => Ok(None),
        }
    }

    fn read_exact_ok(device: &dyn BlockDevice, offset: u64, dst: &mut [u8]) -> CoreResult<bool> {
        if offset.saturating_add(dst.len() as u64) > device.size_bytes() {
            return Ok(false);
        }
        match device.read_at(offset, dst)? {
            ReadStatus::Full => Ok(true),
            ReadStatus::BadSector {
                readable_bytes,
                bad_ranges,
            } => {
                let bad_sum: usize = bad_ranges.iter().map(|r| r.len as usize).sum();
                Ok(readable_bytes.saturating_add(bad_sum) == dst.len())
            }
            _ => Ok(false),
        }
    }

    /// Reads the Block Group Descriptor Table (32-byte or 64-byte descriptors) and returns
    /// the starting physical block of each block group's Inode Table.
    fn load_inode_table_blocks(
        device: &dyn BlockDevice,
        sb: &Ext4Superblock,
    ) -> CoreResult<Vec<u64>> {
        let total_gdt_bytes = (sb.group_count as usize).saturating_mul(sb.desc_size);
        if total_gdt_bytes == 0 || total_gdt_bytes > MAX_EXT4_GDT_BYTES {
            return Err(ForensicError::CorruptedMetadata {
                reason: format!(
                    "ext4 Block Group Descriptor Table size ({total_gdt_bytes} bytes) exceeds 64 MiB safety limit"
                ),
            });
        }
        let mut gdt_buf = vec![0u8; total_gdt_bytes];
        if !Self::read_exact_ok(device, sb.gdt_start_offset(), &mut gdt_buf)? {
            return Err(ForensicError::CorruptedMetadata {
                reason: String::from("unable to read ext4 Block Group Descriptor Table"),
            });
        }

        let mut inode_tables = Vec::with_capacity(sb.group_count as usize);
        for g in 0..(sb.group_count as usize) {
            let desc = &gdt_buf[g * sb.desc_size..(g + 1) * sb.desc_size];
            let lo = u32::from_le_bytes([desc[8], desc[9], desc[10], desc[11]]);
            let hi = if sb.desc_size >= 64 {
                u32::from_le_bytes([desc[40], desc[41], desc[42], desc[43]])
            } else {
                0
            };
            let blk = u64::from(lo) | (u64::from(hi) << 32);
            inode_tables.push(blk);
        }

        Ok(inode_tables)
    }

    fn read_inode(
        device: &dyn BlockDevice,
        sb: &Ext4Superblock,
        inode_table_blocks: &[u64],
        ino: u32,
    ) -> CoreResult<Option<ParsedExt4Inode>> {
        if ino == 0 || ino > sb.inodes_count {
            return Ok(None);
        }
        let group = ((ino - 1) / sb.inodes_per_group) as usize;
        let index_in_group = u64::from((ino - 1) % sb.inodes_per_group);
        let Some(&table_blk) = inode_table_blocks.get(group) else {
            return Ok(None);
        };
        if !sb.is_valid_block(table_blk) {
            return Ok(None);
        }

        let phys_off = table_blk
            .saturating_mul(sb.block_size)
            .saturating_add(index_in_group.saturating_mul(sb.inode_size as u64));

        let mut raw = vec![0u8; sb.inode_size];
        if !Self::read_exact_ok(device, phys_off, &mut raw)? {
            return Ok(None);
        }

        let mode = u16::from_le_bytes([raw[0], raw[1]]);
        if mode == 0 {
            return Ok(None);
        }

        let size_lo = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let atime = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let ctime = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let mtime = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
        let dtime = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
        let links_count = u16::from_le_bytes([raw[26], raw[27]]);
        let flags = u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]]);
        let size_hi = u32::from_le_bytes([raw[108], raw[109], raw[110], raw[111]]);

        let size_bytes = if (mode & S_IFMT) == S_IFREG {
            u64::from(size_lo) | (u64::from(size_hi) << 32)
        } else {
            u64::from(size_lo)
        };

        let mut i_block = [0u8; 60];
        i_block.copy_from_slice(&raw[40..100]);

        let mut timestamps_utc = BTreeMap::new();
        if let Some(ts) = decode_unix_epoch_utc(i64::from(mtime)) {
            timestamps_utc.insert(String::from("modified"), ts);
        }
        if let Some(ts) = decode_unix_epoch_utc(i64::from(atime)) {
            timestamps_utc.insert(String::from("accessed"), ts);
        }
        if let Some(ts) = decode_unix_epoch_utc(i64::from(ctime)) {
            timestamps_utc.insert(String::from("inode_changed"), ts);
        }
        if dtime != 0 {
            if let Some(ts) = decode_unix_epoch_utc(i64::from(dtime)) {
                timestamps_utc.insert(String::from("deleted"), ts);
            }
        }
        if raw.len() >= 152 {
            let extra_isize = u16::from_le_bytes([raw[128], raw[129]]) as usize;
            if 128 + extra_isize >= 148 {
                let crtime = u32::from_le_bytes([raw[144], raw[145], raw[146], raw[147]]);
                if let Some(ts) = decode_unix_epoch_utc(i64::from(crtime)) {
                    timestamps_utc.insert(String::from("created"), ts);
                }
            }
        }

        Ok(Some(ParsedExt4Inode {
            mode,
            links_count,
            size_bytes,
            dtime,
            flags,
            i_block,
            timestamps_utc,
        }))
    }

    fn parse_extent_node_recursive(
        device: &dyn BlockDevice,
        sb: &Ext4Superblock,
        node_bytes: &[u8],
        visited_blocks: &mut BTreeSet<u64>,
        out_extents: &mut Vec<PhysicalExtent>,
        notes: &mut Vec<String>,
    ) -> CoreResult<()> {
        if node_bytes.len() < 12 {
            return Ok(());
        }
        let magic = u16::from_le_bytes([node_bytes[0], node_bytes[1]]);
        if magic != EXT4_EXTENT_MAGIC {
            notes.push(format!(
                "EXT4_EXTENT_BAD_MAGIC: expected 0xF30A, found 0x{magic:04X}"
            ));
            return Ok(());
        }
        let eh_entries = u16::from_le_bytes([node_bytes[2], node_bytes[3]]) as usize;
        let eh_depth = u16::from_le_bytes([node_bytes[6], node_bytes[7]]);
        if eh_depth > MAX_EXTENT_TREE_DEPTH {
            notes.push(format!("EXT4_EXTENT_DEPTH_INVALID: depth={eh_depth}"));
            return Ok(());
        }

        let max_fit = (node_bytes.len() - 12) / 12;
        let count = eh_entries.min(max_fit);

        if eh_depth == 0 {
            for i in 0..count {
                let rec = &node_bytes[12 + i * 12..24 + i * 12];
                let raw_len = u16::from_le_bytes([rec[4], rec[5]]);
                let start_hi = u16::from_le_bytes([rec[6], rec[7]]);
                let start_lo = u32::from_le_bytes([rec[8], rec[9], rec[10], rec[11]]);

                // `raw_len > 32768` denotes an unwritten/preallocated extent of `raw_len - 32768` blocks
                let blk_len = if raw_len > 32_768 {
                    u64::from(raw_len - 32_768)
                } else {
                    u64::from(raw_len)
                };
                if blk_len == 0 {
                    continue;
                }
                let start_blk = u64::from(start_lo) | (u64::from(start_hi) << 32);
                if !sb.is_valid_block(start_blk)
                    || start_blk.saturating_add(blk_len) > sb.total_blocks
                {
                    notes.push(format!(
                        "EXT4_EXTENT_OUT_OF_RANGE: block {start_blk} len {blk_len}"
                    ));
                    continue;
                }
                push_coalesced_extent(
                    out_extents,
                    start_blk * sb.block_size,
                    blk_len * sb.block_size,
                );
            }
        } else {
            let mut block_buf = vec![0u8; sb.block_size as usize];
            for i in 0..count {
                let idx_rec = &node_bytes[12 + i * 12..24 + i * 12];
                let leaf_lo = u32::from_le_bytes([idx_rec[4], idx_rec[5], idx_rec[6], idx_rec[7]]);
                let leaf_hi = u16::from_le_bytes([idx_rec[8], idx_rec[9]]);
                let child_blk = u64::from(leaf_lo) | (u64::from(leaf_hi) << 32);

                if !sb.is_valid_block(child_blk) || !visited_blocks.insert(child_blk) {
                    continue;
                }
                if Self::read_exact_ok(device, child_blk * sb.block_size, &mut block_buf)? {
                    Self::parse_extent_node_recursive(
                        device,
                        sb,
                        &block_buf,
                        visited_blocks,
                        out_extents,
                        notes,
                    )?;
                }
            }
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_indirect_blocks_recursive(
        device: &dyn BlockDevice,
        sb: &Ext4Superblock,
        ptr_block: u32,
        indirection_level: u8,
        max_blocks: usize,
        visited_ind: &mut BTreeSet<u32>,
        collected_blocks: &mut Vec<u64>,
    ) -> CoreResult<()> {
        if ptr_block == 0
            || !sb.is_valid_block(u64::from(ptr_block))
            || collected_blocks.len() >= max_blocks
        {
            return Ok(());
        }
        if indirection_level == 0 {
            collected_blocks.push(u64::from(ptr_block));
            return Ok(());
        }
        if !visited_ind.insert(ptr_block) {
            return Ok(());
        }

        let mut buf = vec![0u8; sb.block_size as usize];
        if !Self::read_exact_ok(device, u64::from(ptr_block) * sb.block_size, &mut buf)? {
            return Ok(());
        }

        for word in buf.as_chunks::<4>().0 {
            if collected_blocks.len() >= max_blocks {
                break;
            }
            let child = u32::from_le_bytes(*word);
            if child == 0 {
                continue;
            }
            if indirection_level == 1 {
                if sb.is_valid_block(u64::from(child)) {
                    collected_blocks.push(u64::from(child));
                }
            } else {
                Self::collect_indirect_blocks_recursive(
                    device,
                    sb,
                    child,
                    indirection_level - 1,
                    max_blocks,
                    visited_ind,
                    collected_blocks,
                )?;
            }
        }

        Ok(())
    }

    fn resolve_inode_extents(
        device: &dyn BlockDevice,
        sb: &Ext4Superblock,
        inode: &ParsedExt4Inode,
    ) -> CoreResult<(Vec<PhysicalExtent>, Vec<String>)> {
        let mut extents = Vec::new();
        let mut notes = Vec::new();

        if (inode.flags & EXT4_EXTENTS_FL) != 0 {
            let mut visited = BTreeSet::new();
            Self::parse_extent_node_recursive(
                device,
                sb,
                &inode.i_block,
                &mut visited,
                &mut extents,
                &mut notes,
            )?;
        } else {
            // Classic Direct (0..12) + Single (12) + Double (13) + Triple (14) Indirect block pointers
            let max_blocks = if inode.size_bytes > 0 {
                (inode.size_bytes.div_ceil(sb.block_size) as usize).max(1)
            } else {
                12usize // Still probe residual direct pointers on deleted inodes whose i_size was wiped!
            };

            let mut ptrs = [0u32; 15];
            for (i, w) in inode.i_block.as_chunks::<4>().0.iter().enumerate() {
                ptrs[i] = u32::from_le_bytes(*w);
            }

            let mut blocks = Vec::new();
            for &direct in &ptrs[0..12] {
                if blocks.len() >= max_blocks {
                    break;
                }
                if direct != 0 && sb.is_valid_block(u64::from(direct)) {
                    blocks.push(u64::from(direct));
                }
            }

            let mut visited_ind = BTreeSet::new();
            if blocks.len() < max_blocks && ptrs[12] != 0 {
                Self::collect_indirect_blocks_recursive(
                    device,
                    sb,
                    ptrs[12],
                    1,
                    max_blocks,
                    &mut visited_ind,
                    &mut blocks,
                )?;
            }
            if blocks.len() < max_blocks && ptrs[13] != 0 {
                Self::collect_indirect_blocks_recursive(
                    device,
                    sb,
                    ptrs[13],
                    2,
                    max_blocks,
                    &mut visited_ind,
                    &mut blocks,
                )?;
            }
            if blocks.len() < max_blocks && ptrs[14] != 0 {
                Self::collect_indirect_blocks_recursive(
                    device,
                    sb,
                    ptrs[14],
                    3,
                    max_blocks,
                    &mut visited_ind,
                    &mut blocks,
                )?;
            }

            for b in blocks {
                push_coalesced_extent(&mut extents, b * sb.block_size, sb.block_size);
            }
        }

        Ok((extents, notes))
    }

    fn read_directory_content(
        device: &dyn BlockDevice,
        extents: &[PhysicalExtent],
        max_bytes: u64,
    ) -> CoreResult<Vec<u8>> {
        let cap = max_bytes.min(4 * 1024 * 1024) as usize;
        let mut out = Vec::with_capacity(cap);
        let mut rem = cap;
        for ext in extents {
            if rem == 0 {
                break;
            }
            let take = (ext.length_bytes as usize).min(rem);
            let mut buf = vec![0u8; take];
            if Self::read_exact_ok(device, ext.physical_offset, &mut buf)? {
                out.extend_from_slice(&buf);
                rem -= take;
            } else {
                break;
            }
        }
        Ok(out)
    }

    /// Walks the active ext4 directory tree from Root Inode `2` to map `(ino -> full_path)`
    /// (including slack-space unlinked directory entries hiding inside widened `rec_len` records!).
    #[allow(clippy::too_many_arguments)]
    fn walk_directory_paths(
        device: &dyn BlockDevice,
        sb: &Ext4Superblock,
        inode_tables: &[u64],
        dir_ino: u32,
        dir_path: &str,
        visited_dirs: &mut BTreeSet<u32>,
        ino_paths: &mut BTreeMap<u32, (String, String, bool)>,
        zero_ino_slacks: &mut Vec<ZeroInoSlackEntry>,
    ) -> CoreResult<()> {
        if !visited_dirs.insert(dir_ino) {
            return Ok(());
        }
        let Some(dir_inode) = Self::read_inode(device, sb, inode_tables, dir_ino)? else {
            return Ok(());
        };
        if !dir_inode.is_directory() {
            return Ok(());
        }

        let (dir_extents, _) = Self::resolve_inode_extents(device, sb, &dir_inode)?;
        let dir_bytes = Self::read_directory_content(
            device,
            &dir_extents,
            dir_inode.size_bytes.max(sb.block_size),
        )?;

        let mut subdirs_to_visit = Vec::new();

        for block_slice in dir_bytes.chunks(sb.block_size as usize) {
            let mut pos = 0usize;
            while pos + 8 <= block_slice.len() {
                let entry_ino = u32::from_le_bytes([
                    block_slice[pos],
                    block_slice[pos + 1],
                    block_slice[pos + 2],
                    block_slice[pos + 3],
                ]);
                let rec_len =
                    u16::from_le_bytes([block_slice[pos + 4], block_slice[pos + 5]]) as usize;
                let name_len = block_slice[pos + 6] as usize;
                let file_type = block_slice[pos + 7];

                if rec_len < 8 || !rec_len.is_multiple_of(4) || pos + rec_len > block_slice.len() {
                    break;
                }

                if entry_ino > 0
                    && entry_ino <= sb.inodes_count
                    && name_len > 0
                    && 8 + name_len <= rec_len
                {
                    let name = String::from_utf8_lossy(&block_slice[pos + 8..pos + 8 + name_len])
                        .to_string();
                    if name != "." && name != ".." {
                        let full = if dir_path == "/" {
                            format!("/{name}")
                        } else {
                            format!("{dir_path}/{name}")
                        };
                        ino_paths
                            .entry(entry_ino)
                            .or_insert_with(|| (full.clone(), name.clone(), false));

                        if file_type == 2 {
                            subdirs_to_visit.push((entry_ino, full));
                        }
                    }
                }

                let next_entry_ino = if pos + rec_len + 4 <= block_slice.len() {
                    u32::from_le_bytes([
                        block_slice[pos + rec_len],
                        block_slice[pos + rec_len + 1],
                        block_slice[pos + rec_len + 2],
                        block_slice[pos + rec_len + 3],
                    ])
                } else {
                    0
                };

                // Forensic slack scan inside widened `rec_len` for unlinked `ext2/3/4` directory records!
                let actual_used = (8 + name_len).div_ceil(4) * 4;
                let mut slack_pos = pos + actual_used;
                while slack_pos + 8 < pos + rec_len {
                    let s_ino = u32::from_le_bytes([
                        block_slice[slack_pos],
                        block_slice[slack_pos + 1],
                        block_slice[slack_pos + 2],
                        block_slice[slack_pos + 3],
                    ]);
                    let s_rec_len = u16::from_le_bytes([
                        block_slice[slack_pos + 4],
                        block_slice[slack_pos + 5],
                    ]) as usize;
                    let s_name_len = block_slice[slack_pos + 6] as usize;
                    let s_file_type = block_slice[slack_pos + 7];

                    if s_name_len > 0
                        && s_rec_len >= 8 + s_name_len
                        && s_rec_len.is_multiple_of(4)
                        && slack_pos + 8 + s_name_len <= pos + rec_len
                    {
                        let raw_name = &block_slice[slack_pos + 8..slack_pos + 8 + s_name_len];
                        if s_ino >= sb.first_non_reserved_ino
                            && s_ino <= sb.inodes_count
                            && raw_name.iter().all(|&b| b >= 0x20 && b != b'/')
                        {
                            let s_name = String::from_utf8_lossy(raw_name).to_string();
                            let s_full = if dir_path == "/" {
                                format!("/{s_name}")
                            } else {
                                format!("{dir_path}/{s_name}")
                            };
                            ino_paths.entry(s_ino).or_insert((s_full, s_name, true));
                        } else if s_ino == 0 && matches!(s_file_type, 0 | 1) {
                            if let Ok(s_name) = std::str::from_utf8(raw_name) {
                                if !s_name.is_empty()
                                    && s_name != "."
                                    && s_name != ".."
                                    && s_name.chars().all(|c| !c.is_control() && c != '/')
                                {
                                    let s_full = if dir_path == "/" {
                                        format!("/{s_name}")
                                    } else {
                                        format!("{dir_path}/{s_name}")
                                    };
                                    zero_ino_slacks.push(ZeroInoSlackEntry {
                                        full_path: s_full,
                                        file_name: String::from(s_name),
                                        prev_ino: entry_ino,
                                        next_ino: next_entry_ino,
                                        claimed: false,
                                    });
                                }
                            }
                        }
                    }
                    let step = if s_rec_len >= 8 && s_rec_len.is_multiple_of(4) {
                        s_rec_len
                    } else {
                        4
                    };
                    slack_pos += step;
                }

                pos += rec_len;
            }
        }

        for (sub_ino, sub_path) in subdirs_to_visit {
            Self::walk_directory_paths(
                device,
                sb,
                inode_tables,
                sub_ino,
                &sub_path,
                visited_dirs,
                ino_paths,
                zero_ino_slacks,
            )?;
        }

        Ok(())
    }
}

impl FileSystemAdapter for Ext4Adapter {
    fn name(&self) -> &'static str {
        "ext4"
    }

    fn probe(&self, device: &dyn BlockDevice) -> CoreResult<bool> {
        Ok(Self::read_superblock(device)?.is_some())
    }

    fn scan_entries(&self, device: &dyn BlockDevice) -> CoreResult<Vec<ScannedEntry>> {
        let sb =
            Self::read_superblock(device)?.ok_or_else(|| ForensicError::UnsupportedFileSystem {
                reason: String::from("device does not contain a valid ext4 superblock at +1024"),
            })?;

        let inode_tables = Self::load_inode_table_blocks(device, &sb)?;

        // Pass 1: Walk directory tree from Root Inode 2 (including slack deleted entries)
        let mut visited_dirs = BTreeSet::new();
        let mut ino_paths: BTreeMap<u32, (String, String, bool)> = BTreeMap::new();
        let mut zero_ino_slacks: Vec<ZeroInoSlackEntry> = Vec::new();
        Self::walk_directory_paths(
            device,
            &sb,
            &inode_tables,
            EXT4_ROOT_INO,
            "/",
            &mut visited_dirs,
            &mut ino_paths,
            &mut zero_ino_slacks,
        )?;

        // Pass 2: Sweep Inode Table (`1..=min(inodes_count, MAX_EXT4_INODES_SCAN)`) to catalog
        // both directory-linked files AND orphaned/deleted regular-file inodes (`dtime != 0`, `links_count == 0`).
        let max_ino = sb.inodes_count.min(MAX_EXT4_INODES_SCAN);
        let mut entries = Vec::new();

        for ino in 1..=max_ino {
            if ino < sb.first_non_reserved_ino && !ino_paths.contains_key(&ino) {
                continue;
            }
            let Some(parsed) = Self::read_inode(device, &sb, &inode_tables, ino)? else {
                continue;
            };
            if !parsed.is_regular_file() {
                continue;
            }

            let path_info = ino_paths.get(&ino);
            let is_deleted =
                parsed.is_deleted() || path_info.is_some_and(|(_, _, slack_del)| *slack_del);

            // Skip completely blank never-allocated inodes that have no mode/timestamps/links/path
            if !is_deleted && path_info.is_none() && parsed.links_count == 0 {
                continue;
            }

            let (original_path, file_name) = match path_info {
                Some((full, name, _)) => (full.clone(), name.clone()),
                None => (
                    format!("/[OrphanInode]/inode_{ino}"),
                    format!("inode_{ino}.bin"),
                ),
            };

            let (mut extents, mut notes) = Self::resolve_inode_extents(device, &sb, &parsed)?;
            let mut size_bytes = parsed.size_bytes;

            let mut extra_attributes = BTreeMap::new();
            extra_attributes.insert(String::from("inode_number"), ino.to_string());
            extra_attributes.insert(String::from("links_count"), parsed.links_count.to_string());
            extra_attributes.insert(String::from("dtime_epoch"), parsed.dtime.to_string());
            extra_attributes.insert(
                String::from("storage_layout"),
                String::from(if (parsed.flags & EXT4_EXTENTS_FL) != 0 {
                    "extent_tree"
                } else {
                    "direct_indirect"
                }),
            );

            if is_deleted {
                if !extents.is_empty() && size_bytes == 0 {
                    // Residual extents survived in inode while `i_size` was cleared to 0: report residual extent span!
                    let residual_bytes: u64 = extents.iter().map(|e| e.length_bytes).sum();
                    size_bytes = residual_bytes;
                    notes.push(format!(
                        "EXT4_DELETED_RESIDUAL_EXTENTS: inode #{ino} (dtime={}, links={}) had i_size=0 but retained {residual_bytes} bytes of residual extents",
                        parsed.dtime, parsed.links_count
                    ));
                } else if extents.is_empty() {
                    // Typical Linux `ext4_evict_inode` cleared extents/block pointers upon deletion
                    if size_bytes == 0 {
                        // Ensure non-zero logical expectation or explicit unrecoverable flag so status becomes `Failed`!
                        size_bytes = 0;
                    }
                    extents.clear();
                    extra_attributes
                        .insert(String::from(ATTR_UNRECOVERABLE_RUN), String::from("true"));
                    extra_attributes.insert(
                        String::from(ATTR_ERROR_CODE),
                        String::from("EXT4_DELETED_EXTENTS_WIPED"),
                    );
                    notes.push(format!(
                        "EXT4_DELETED_EXTENTS_WIPED: deleted inode #{ino} (dtime={}, links_count={}) had extents/block pointers zeroed on unlink; file carving recommended",
                        parsed.dtime, parsed.links_count
                    ));
                } else {
                    notes.push(format!(
                        "EXT4_DELETED_INODE_INTACT: recovered residual extents ({size_bytes} bytes) from deleted inode #{ino} (dtime={}, links_count={})",
                        parsed.dtime, parsed.links_count
                    ));
                }
            }

            if !notes.is_empty() {
                extra_attributes.insert(String::from(ATTR_FORENSIC_NOTES), notes.join("; "));
            }

            entries.push(ScannedEntry {
                entry_id: format!("EXT4-INO-{ino:06}"),
                discovery_method: String::from(if is_deleted {
                    "ext4_Deleted"
                } else {
                    "ext4_Active"
                }),
                original_path,
                file_name,
                size_bytes,
                is_deleted,
                physical_extents: extents,
                timestamps_utc: parsed.timestamps_utc,
                extra_attributes,
            });
        }

        // Pass 3: Correlate unlinked ext2 directory slack entries (`s_ino == 0`) to orphaned deleted
        // inodes strictly when uniquely bracketed by adjacent directory inodes (`prev < ino < next`)
        // or uniquely 1-to-1 in the volume (zero ambiguous guessing).
        if !zero_ino_slacks.is_empty() {
            let mut orphan_slots: Vec<(usize, u32)> = entries
                .iter()
                .enumerate()
                .filter_map(|(idx, e)| {
                    if e.is_deleted && e.original_path.starts_with("/[OrphanInode]/") {
                        e.extra_attributes
                            .get("inode_number")
                            .and_then(|s| s.parse::<u32>().ok())
                            .map(|ino| (idx, ino))
                    } else {
                        None
                    }
                })
                .collect();

            // 3A. Exact neighbor-inode bracket matching (`prev_ino < orphan_ino < next_ino`)
            let mut matched_orphans = BTreeSet::new();
            for &(entry_idx, ino) in &orphan_slots {
                let mut candidates: Vec<usize> = zero_ino_slacks
                    .iter()
                    .enumerate()
                    .filter_map(|(s_idx, s)| {
                        if s.claimed || s.prev_ino == 0 || s.next_ino == 0 {
                            return None;
                        }
                        let lo = s.prev_ino.min(s.next_ino);
                        let hi = s.prev_ino.max(s.next_ino);
                        if lo < ino && ino < hi {
                            Some(s_idx)
                        } else {
                            None
                        }
                    })
                    .collect();
                if candidates.len() == 1 {
                    let s_idx = candidates.remove(0);
                    zero_ino_slacks[s_idx].claimed = true;
                    matched_orphans.insert(entry_idx);
                    let slack = &zero_ino_slacks[s_idx];
                    let entry = &mut entries[entry_idx];
                    entry.original_path = slack.full_path.clone();
                    entry.file_name = slack.file_name.clone();
                    let tag = format!(
                        "EXT2_SLACK_NAME_CORRELATED: restored filename '{}' from zeroed-inode directory slack between inodes #{} and #{}",
                        slack.file_name, slack.prev_ino, slack.next_ino
                    );
                    entry
                        .extra_attributes
                        .entry(String::from(ATTR_FORENSIC_NOTES))
                        .and_modify(|existing| {
                            existing.push_str("; ");
                            existing.push_str(&tag);
                        })
                        .or_insert(tag);
                }
            }

            // 3B. Unique 1-to-1 fallback when exactly 1 orphan deleted inode and 1 unclaimed slack entry remain
            orphan_slots.retain(|(idx, _)| !matched_orphans.contains(idx));
            let remaining_slacks: Vec<usize> = zero_ino_slacks
                .iter()
                .enumerate()
                .filter_map(|(i, s)| (!s.claimed).then_some(i))
                .collect();
            if orphan_slots.len() == 1 && remaining_slacks.len() == 1 {
                let (entry_idx, _) = orphan_slots[0];
                let s_idx = remaining_slacks[0];
                let slack = &zero_ino_slacks[s_idx];
                let entry = &mut entries[entry_idx];
                entry.original_path = slack.full_path.clone();
                entry.file_name = slack.file_name.clone();
                let tag = format!(
                    "EXT2_SLACK_NAME_CORRELATED: restored filename '{}' via unique 1-to-1 volume directory slack match",
                    slack.file_name
                );
                entry
                    .extra_attributes
                    .entry(String::from(ATTR_FORENSIC_NOTES))
                    .and_modify(|existing| {
                        existing.push_str("; ");
                        existing.push_str(&tag);
                    })
                    .or_insert(tag);
            }
        }

        Ok(entries)
    }

    fn read_file(
        &self,
        device: &dyn BlockDevice,
        entry: &ScannedEntry,
        writer: &mut dyn Write,
    ) -> CoreResult<FileReadOutcome> {
        let mf_ctx = self.mapfile.as_ref().map(|(mf, base)| (mf.as_ref(), *base));
        stream_entry_with_mapfile(device, entry, mf_ctx, writer)
    }
}
