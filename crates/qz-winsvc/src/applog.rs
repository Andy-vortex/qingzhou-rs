//! One entry in the Windows Application event log, for the service's start failures: when the
//! service stops before its own log is open, the reason is still found where administrators look.
//!
//! The entry is written under the event source [`EVENT_SOURCE`] with the text as its only
//! insertion string. Without a registered message file for that source, Event Viewer adds a
//! remark that the description could not be found and still shows the text. Writing needs no
//! registration and no rights beyond the service's own.

use std::ffi::OsStr;
use std::ptr;

use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_ERROR_TYPE, RegisterEventSourceW, ReportEventW,
};

use crate::win::to_wide;

/// The event source the service writes under.
pub const EVENT_SOURCE: &str = "QingzhouService";
/// Event id of a start failure.
pub const START_FAILED_EVENT: u32 = 1;
/// Longest text written, in UTF-16 units (the documented limit is 31 839 characters).
const MAX_TEXT_UNITS: usize = 8 * 1024;

/// Writes `text` as an error entry. Best effort: returns the reason when it could not.
pub fn report_error(event_id: u32, text: &str) -> Result<(), String> {
    let source = to_wide(OsStr::new(EVENT_SOURCE)).map_err(|e| e.to_string())?;
    let mut message: Vec<u16> = text.encode_utf16().take(MAX_TEXT_UNITS).collect();
    message.retain(|&u| u != 0);
    message.push(0);
    // SAFETY: local computer (null server name); `source` is a NUL-terminated wide string.
    let handle = unsafe { RegisterEventSourceW(ptr::null(), source.as_ptr()) };
    if handle.is_null() {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let strings = [message.as_ptr()];
    // SAFETY: `handle` came from RegisterEventSourceW; one insertion string, a valid array of
    // one NUL-terminated wide string; no user SID and no binary data.
    let ok = unsafe {
        ReportEventW(
            handle,
            EVENTLOG_ERROR_TYPE,
            0,
            event_id,
            ptr::null_mut(),
            1,
            0,
            strings.as_ptr(),
            ptr::null(),
        )
    };
    let result = if ok == 0 {
        Err(std::io::Error::last_os_error().to_string())
    } else {
        Ok(())
    };
    // SAFETY: closes the handle opened above, once.
    unsafe { DeregisterEventSource(handle) };
    result
}
