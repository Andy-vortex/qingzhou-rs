//! Raw reads of the system's UDP and TCP endpoint tables
//! (`GetExtendedUdpTable` / `GetExtendedTcpTable`).
//!
//! This module only fetches the bytes; parsing lives in the diagnostics crate. The
//! layout constants below (header size, row sizes) are checked against the
//! `windows-sys` definitions of the `MIB_*` structures in unit tests.
//!
//! The usual pattern is "ask for the size, allocate, call again". The table can grow
//! between the two calls, in which case the API returns `ERROR_INSUFFICIENT_BUFFER`
//! again with the new size; [`RetryPolicy`] bounds how often that is retried, how much
//! headroom is added and how large the buffer may become.
//!
//! The calls are synchronous and normally take well under a millisecond per thousand
//! rows; they do not wait on other processes.

use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, GetExtendedUdpTable};

use crate::error::{ERROR_INSUFFICIENT_BUFFER, Error, ErrorKind, Result};

/// `AF_INET` (IPv4), as passed in `ulAf`.
pub const AF_INET: u32 = 2;
/// `AF_INET6` (IPv6), as passed in `ulAf`.
pub const AF_INET6: u32 = 23;
/// `UDP_TABLE_OWNER_PID`: rows carry the owning process id.
pub const UDP_TABLE_OWNER_PID: i32 = 1;
/// `TCP_TABLE_OWNER_PID_ALL`: all TCP endpoints (listening and connected) with owning
/// process id. Bound-but-unconnected sockets are not included by the system.
pub const TCP_TABLE_OWNER_PID_ALL: i32 = 5;

/// Byte offset of the first row: every table starts with `DWORD dwNumEntries`, and all
/// row types have 4-byte alignment.
pub const TABLE_HEADER_LEN: usize = 4;
/// `size_of::<MIB_UDPROW_OWNER_PID>()`.
pub const UDP4_ROW_LEN: usize = 12;
/// `size_of::<MIB_UDP6ROW_OWNER_PID>()`.
pub const UDP6_ROW_LEN: usize = 28;
/// `size_of::<MIB_TCPROW_OWNER_PID>()`.
pub const TCP4_ROW_LEN: usize = 24;
/// `size_of::<MIB_TCP6ROW_OWNER_PID>()`.
pub const TCP6_ROW_LEN: usize = 56;

/// One of the four endpoint tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PortTable {
    /// `MIB_UDPTABLE_OWNER_PID` (IPv4).
    Udp4,
    /// `MIB_UDP6TABLE_OWNER_PID` (IPv6).
    Udp6,
    /// `MIB_TCPTABLE_OWNER_PID` (IPv4).
    Tcp4,
    /// `MIB_TCP6TABLE_OWNER_PID` (IPv6).
    Tcp6,
}

impl PortTable {
    /// All four tables.
    pub const ALL: [PortTable; 4] = [Self::Udp4, Self::Udp6, Self::Tcp4, Self::Tcp6];

    /// The `ulAf` argument.
    pub const fn address_family(self) -> u32 {
        match self {
            Self::Udp4 | Self::Tcp4 => AF_INET,
            Self::Udp6 | Self::Tcp6 => AF_INET6,
        }
    }

    /// The `TableClass` argument.
    pub const fn table_class(self) -> i32 {
        match self {
            Self::Udp4 | Self::Udp6 => UDP_TABLE_OWNER_PID,
            Self::Tcp4 | Self::Tcp6 => TCP_TABLE_OWNER_PID_ALL,
        }
    }

    /// Size in bytes of one row of this table.
    pub const fn row_len(self) -> usize {
        match self {
            Self::Udp4 => UDP4_ROW_LEN,
            Self::Udp6 => UDP6_ROW_LEN,
            Self::Tcp4 => TCP4_ROW_LEN,
            Self::Tcp6 => TCP6_ROW_LEN,
        }
    }

    /// A short name for logs ("udp4", ...).
    pub const fn name(self) -> &'static str {
        match self {
            Self::Udp4 => "udp4",
            Self::Udp6 => "udp6",
            Self::Tcp4 => "tcp4",
            Self::Tcp6 => "tcp6",
        }
    }

    const fn op(self) -> &'static str {
        match self {
            Self::Udp4 | Self::Udp6 => "GetExtendedUdpTable",
            Self::Tcp4 | Self::Tcp6 => "GetExtendedTcpTable",
        }
    }
}

/// Bounds for the size/allocate/retry loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Total calls to the API, including the initial size query. At least 2 are needed
    /// to read anything.
    pub max_attempts: u32,
    /// Bytes added to the size the system reports, to absorb growth between calls.
    pub headroom: u32,
    /// Largest buffer that will be allocated.
    pub max_bytes: u32,
}

impl Default for RetryPolicy {
    /// 6 calls (1 size query + 5 reads), 4 KiB headroom, 64 MiB cap.
    fn default() -> Self {
        Self {
            max_attempts: 6,
            headroom: 4096,
            max_bytes: 64 * 1024 * 1024,
        }
    }
}

impl RetryPolicy {
    /// The buffer size to allocate after the system reported `required` bytes, or
    /// `None` when that would exceed [`max_bytes`](Self::max_bytes) (or overflow).
    ///
    /// The result is at least `required`, so a table that did not grow always fits.
    pub fn next_size(&self, required: u32) -> Option<u32> {
        if required > self.max_bytes {
            return None;
        }
        Some(required.saturating_add(self.headroom).min(self.max_bytes))
    }
}

/// A table as returned by the system: `buffer_len` bytes, starting with the row count.
///
/// The bytes after the last row are unspecified padding (zero-filled by this crate).
pub struct TableBytes {
    words: Vec<u64>,
    len: usize,
}

impl TableBytes {
    /// The table bytes.
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: `words` holds at least `len` initialised bytes (it was allocated with
        // `len.div_ceil(8)` zeroed u64 words); u8 has no alignment or validity
        // requirements; the borrow is tied to `&self`.
        unsafe { std::slice::from_raw_parts(self.words.as_ptr().cast::<u8>(), self.len) }
    }

    /// The `dwNumEntries` field, or `None` if the buffer is shorter than the header.
    pub fn row_count(&self) -> Option<u32> {
        let b = self.as_bytes().get(..TABLE_HEADER_LEN)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Copies the bytes into a plain vector.
    pub fn into_vec(self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }
}

impl std::fmt::Debug for TableBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Contents are local addresses and process ids; keep them out of logs.
        f.debug_struct("TableBytes")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

/// Whether a buffer of `len` bytes can hold the header plus `rows` rows of `row_len`.
pub fn rows_fit(len: usize, rows: u32, row_len: usize) -> bool {
    (rows as usize)
        .checked_mul(row_len)
        .and_then(|n| n.checked_add(TABLE_HEADER_LEN))
        .is_some_and(|need| need <= len)
}

/// Reads one table with [`RetryPolicy::default`].
pub fn read_table(table: PortTable) -> Result<TableBytes> {
    read_table_with(table, RetryPolicy::default())
}

/// Reads one table with an explicit policy.
///
/// Errors: [`ErrorKind::LimitExceeded`] when the table kept growing past
/// `max_attempts` or beyond `max_bytes`; other kinds as reported by the API.
pub fn read_table_with(table: PortTable, policy: RetryPolicy) -> Result<TableBytes> {
    let op = table.op();
    let mut words: Vec<u64> = Vec::new();
    let mut capacity: u32 = 0;
    for _ in 0..policy.max_attempts {
        let mut size = capacity;
        let ptr = if capacity == 0 {
            std::ptr::null_mut()
        } else {
            words.as_mut_ptr().cast::<core::ffi::c_void>()
        };
        // SAFETY: `ptr` is NULL while `capacity` (= `size`) is 0; otherwise it points to
        // `words`, a live zeroed Vec<u64> (8-byte aligned) of `capacity.div_ceil(8)`
        // elements, i.e. at least `capacity` bytes, not borrowed elsewhere during the call.
        let rc = unsafe { call(table, ptr, &mut size) };
        if rc == 0 && capacity != 0 {
            let table_bytes = TableBytes {
                words,
                len: capacity as usize,
            };
            // The API filled a buffer it was told is `capacity` bytes long; a row count
            // that does not fit means the result cannot be trusted.
            let rows = table_bytes.row_count().unwrap_or(u32::MAX);
            if !rows_fit(table_bytes.len, rows, table.row_len()) {
                return Err(Error::new(ErrorKind::Corrupt, op));
            }
            return Ok(table_bytes);
        }
        if rc != ERROR_INSUFFICIENT_BUFFER && !(rc == 0 && capacity == 0) {
            return Err(Error::win32(op, rc));
        }
        // NULL buffer and an empty-size success are both treated as "tell me the size".
        let required = size.max(TABLE_HEADER_LEN as u32);
        let next =
            policy
                .next_size(required)
                .ok_or(Error::with_code(ErrorKind::LimitExceeded, op, rc))?;
        capacity = next;
        words = vec![0u64; (capacity as usize).div_ceil(8)];
    }
    Err(Error::with_code(
        ErrorKind::LimitExceeded,
        op,
        ERROR_INSUFFICIENT_BUFFER,
    ))
}

/// Calls the API for `table`.
///
/// # Safety
///
/// `buffer` must be NULL with `*size == 0`, or point to a writable allocation of at
/// least `*size` bytes, aligned to at least 4, that is not otherwise accessed during
/// the call.
unsafe fn call(table: PortTable, buffer: *mut core::ffi::c_void, size: &mut u32) -> u32 {
    let af = table.address_family();
    let class = table.table_class();
    match table {
        PortTable::Udp4 | PortTable::Udp6 => {
            // SAFETY: the caller guarantees `buffer`/`*size` (see `# Safety`): NULL for a
            // size query, in which case the API only writes `*size`, or a writable buffer
            // of `*size` bytes. `size` is a valid `&mut u32`. `af`/`class` are documented
            // values; Reserved is 0.
            unsafe { GetExtendedUdpTable(buffer, size, 0, af, class, 0) }
        }
        PortTable::Tcp4 | PortTable::Tcp6 => {
            // SAFETY: as above, for GetExtendedTcpTable.
            unsafe { GetExtendedTcpTable(buffer, size, 0, af, class, 0) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
        MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL as SYS_TCP_ALL,
        UDP_TABLE_OWNER_PID as SYS_UDP_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET as SYS_AF4, AF_INET6 as SYS_AF6};

    #[test]
    fn layout_constants_match_windows_sys() {
        assert_eq!(size_of::<MIB_UDPROW_OWNER_PID>(), UDP4_ROW_LEN);
        assert_eq!(size_of::<MIB_UDP6ROW_OWNER_PID>(), UDP6_ROW_LEN);
        assert_eq!(size_of::<MIB_TCPROW_OWNER_PID>(), TCP4_ROW_LEN);
        assert_eq!(size_of::<MIB_TCP6ROW_OWNER_PID>(), TCP6_ROW_LEN);
        assert_eq!(offset_of!(MIB_UDPTABLE_OWNER_PID, table), TABLE_HEADER_LEN);
        assert_eq!(offset_of!(MIB_UDP6TABLE_OWNER_PID, table), TABLE_HEADER_LEN);
        assert_eq!(offset_of!(MIB_TCPTABLE_OWNER_PID, table), TABLE_HEADER_LEN);
        assert_eq!(offset_of!(MIB_TCP6TABLE_OWNER_PID, table), TABLE_HEADER_LEN);
        assert_eq!(u32::from(SYS_AF4), AF_INET);
        assert_eq!(u32::from(SYS_AF6), AF_INET6);
        assert_eq!(SYS_UDP_PID, UDP_TABLE_OWNER_PID);
        assert_eq!(SYS_TCP_ALL, TCP_TABLE_OWNER_PID_ALL);
    }

    #[test]
    fn next_size_adds_headroom_and_caps() {
        let p = RetryPolicy {
            max_attempts: 3,
            headroom: 100,
            max_bytes: 1000,
        };
        assert_eq!(p.next_size(0), Some(100));
        assert_eq!(p.next_size(500), Some(600));
        assert_eq!(p.next_size(950), Some(1000));
        assert_eq!(p.next_size(1000), Some(1000));
        assert_eq!(p.next_size(1001), None);
        let wide = RetryPolicy {
            max_attempts: 3,
            headroom: u32::MAX,
            max_bytes: u32::MAX,
        };
        assert_eq!(wide.next_size(u32::MAX - 1), Some(u32::MAX));
        assert_eq!(wide.next_size(u32::MAX), Some(u32::MAX));
    }

    #[test]
    fn next_size_is_never_below_required() {
        let p = RetryPolicy::default();
        for required in [0, 1, 4, 4095, 4096, 1 << 20, p.max_bytes] {
            let n = p.next_size(required).unwrap();
            assert!(n >= required && n <= p.max_bytes);
        }
    }

    #[test]
    fn rows_fit_checks_bounds_and_overflow() {
        assert!(rows_fit(4, 0, 12));
        assert!(!rows_fit(3, 0, 12));
        assert!(rows_fit(16, 1, 12));
        assert!(!rows_fit(15, 1, 12));
        assert!(rows_fit(4 + 56 * 3, 3, 56));
        assert!(!rows_fit(usize::MAX, u32::MAX, usize::MAX / 2));
    }

    #[test]
    fn table_bytes_header() {
        let mut words = vec![0u64; 2];
        words[0] = 3;
        let t = TableBytes { words, len: 16 };
        assert_eq!(t.row_count(), Some(3));
        assert_eq!(t.as_bytes().len(), 16);
        let short = TableBytes {
            words: vec![0u64; 1],
            len: 2,
        };
        assert_eq!(short.row_count(), None);
        assert_eq!(format!("{t:?}"), "TableBytes { len: 16, .. }");
    }

    #[test]
    fn table_parameters() {
        assert_eq!(PortTable::Udp6.address_family(), AF_INET6);
        assert_eq!(PortTable::Tcp4.table_class(), TCP_TABLE_OWNER_PID_ALL);
        assert_eq!(PortTable::Udp4.table_class(), UDP_TABLE_OWNER_PID);
        assert_eq!(PortTable::Tcp6.row_len(), TCP6_ROW_LEN);
        assert_eq!(PortTable::ALL.len(), 4);
        assert_eq!(PortTable::Tcp6.name(), "tcp6");
    }
}
