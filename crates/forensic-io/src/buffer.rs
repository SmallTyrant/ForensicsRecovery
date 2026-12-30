use crate::error::{IoError, IoResult};

/// Required memory alignment in bytes for OS raw / direct disk I/O.
pub const PAGE_ALIGNMENT: usize = 4096;

/// Minimum recommended reusable streaming buffer size (1 MiB).
pub const MIN_STREAM_BUFFER_SIZE: usize = 1024 * 1024;

/// Default reusable streaming buffer size for multi-pass acquisition (1 MiB).
pub const DEFAULT_STREAM_BUFFER_SIZE: usize = 1024 * 1024;

/// Maximum recommended reusable streaming buffer size (4 MiB).
pub const MAX_STREAM_BUFFER_SIZE: usize = 4 * 1024 * 1024;

#[repr(C, align(4096))]
#[derive(Clone, Copy)]
struct AlignedPage([u8; PAGE_ALIGNMENT]);

/// Reusable 4096-byte-aligned memory buffer designed for OS direct/raw disk I/O and 1 MiB ~ 4 MiB streaming.
#[derive(Clone)]
pub struct AlignedBuffer {
    pages: Vec<AlignedPage>,
    len: usize,
}

impl AlignedBuffer {
    /// Allocates a zero-initialized buffer of `size_bytes` backed by 4096-byte-aligned pages.
    pub fn new(size_bytes: usize) -> IoResult<Self> {
        if size_bytes == 0 {
            return Err(IoError::InvalidBufferSize {
                requested: 0,
                reason: String::from("buffer size must be greater than zero"),
            });
        }

        let page_count = size_bytes.div_ceil(PAGE_ALIGNMENT);
        let pages = vec![AlignedPage([0u8; PAGE_ALIGNMENT]); page_count];
        Ok(Self {
            pages,
            len: size_bytes,
        })
    }

    /// Allocates a 4096-byte-aligned streaming buffer enforcing the 1 MiB ..= 4 MiB reusable window
    /// and exact 4096-byte multiple sizing.
    pub fn new_streaming(size_bytes: usize) -> IoResult<Self> {
        if !(MIN_STREAM_BUFFER_SIZE..=MAX_STREAM_BUFFER_SIZE).contains(&size_bytes) {
            return Err(IoError::InvalidBufferSize {
                requested: size_bytes,
                reason: format!(
                    "streaming buffer size must be between {MIN_STREAM_BUFFER_SIZE} (1 MiB) and {MAX_STREAM_BUFFER_SIZE} (4 MiB)"
                ),
            });
        }
        if !size_bytes.is_multiple_of(PAGE_ALIGNMENT) {
            return Err(IoError::InvalidBufferSize {
                requested: size_bytes,
                reason: format!("streaming buffer size must be a multiple of {PAGE_ALIGNMENT}"),
            });
        }
        Self::new(size_bytes)
    }

    /// Allocates a 1 MiB 4096-byte-aligned reusable buffer.
    pub fn new_1mb() -> IoResult<Self> {
        Self::new(MIN_STREAM_BUFFER_SIZE)
    }

    /// Allocates a 4 MiB 4096-byte-aligned reusable buffer.
    pub fn new_4mb() -> IoResult<Self> {
        Self::new(MAX_STREAM_BUFFER_SIZE)
    }

    /// Logical usable length in bytes (`<= capacity_aligned()`).
    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Underlying 4096-byte-multiple backing capacity in bytes.
    pub fn capacity_aligned(&self) -> usize {
        self.pages.len().saturating_mul(PAGE_ALIGNMENT)
    }

    /// Guaranteed base pointer alignment in bytes (`4096`).
    pub const fn alignment(&self) -> usize {
        PAGE_ALIGNMENT
    }

    /// Verifies at runtime that the backing pointer is 4096-byte aligned.
    pub fn is_aligned(&self) -> bool {
        (self.as_ptr() as usize).is_multiple_of(PAGE_ALIGNMENT)
    }

    pub fn as_ptr(&self) -> *const u8 {
        self.pages.as_ptr().cast::<u8>()
    }

    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.pages.as_mut_ptr().cast::<u8>()
    }

    #[allow(unsafe_code)]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `AlignedPage` is `#[repr(C, align(4096))]` wrapping `[u8; 4096]` with exact
        // size 4096 and no padding. `self.pages` owns `pages.len() * 4096 >= self.len` initialized
        // contiguous `u8` bytes valid for the shared lifetime of `&self`.
        unsafe { std::slice::from_raw_parts(self.as_ptr(), self.len) }
    }

    #[allow(unsafe_code)]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        let len = self.len;
        // SAFETY: `AlignedPage` is `#[repr(C, align(4096))]` wrapping `[u8; 4096]` with exact
        // size 4096 and no padding. `self.pages` uniquely owns `pages.len() * 4096 >= len`
        // initialized contiguous `u8` bytes valid for the exclusive lifetime of `&mut self`.
        unsafe { std::slice::from_raw_parts_mut(self.as_mut_ptr(), len) }
    }

    /// Full 4096B-multiple backing slice (useful when an OS raw sector read must round up to page/sector boundary).
    #[allow(unsafe_code)]
    pub fn full_aligned_mut_slice(&mut self) -> &mut [u8] {
        let cap = self.capacity_aligned();
        // SAFETY: `self.pages` uniquely owns `cap == self.pages.len() * 4096` initialized bytes.
        unsafe { std::slice::from_raw_parts_mut(self.as_mut_ptr(), cap) }
    }

    /// Borrows a mutable prefix `[..sub_len]` from the aligned base pointer (preserving 4096B start alignment).
    pub fn subslice_mut(&mut self, sub_len: usize) -> IoResult<&mut [u8]> {
        if sub_len > self.len {
            return Err(IoError::InvalidBufferSize {
                requested: sub_len,
                reason: format!("requested subslice exceeds buffer length {}", self.len),
            });
        }
        Ok(&mut self.as_mut_slice()[..sub_len])
    }

    /// Zeroes all bytes in the buffer.
    pub fn fill_zero(&mut self) {
        self.full_aligned_mut_slice().fill(0x00);
    }
}

impl std::fmt::Debug for AlignedBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlignedBuffer")
            .field("len", &self.len)
            .field("capacity_aligned", &self.capacity_aligned())
            .field("aligned_4096", &self.is_aligned())
            .finish()
    }
}
