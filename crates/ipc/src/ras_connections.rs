//! The connections RAS lists as up, whoever dialled them, for the service and
//! the desktop alike. Which of them is a line to the Internet is decided in
//! [`mastervpn_core::other_vpn::windows`].
use mastervpn_core::other_vpn::windows::RasConnection;
use std::io;
use windows_sys::{
    Win32::{
        Foundation::NO_ERROR,
        NetworkManagement::Rras::{
            ERROR_BUFFER_TOO_SMALL, HRASCONN, RASCONNW, RasEnumConnectionsW,
        },
    },
    core::GUID,
};

pub struct Listed {
    pub handle: HRASCONN,
    /// The name of its phonebook entry, and that phonebook's path.
    pub entry: String,
    pub phonebook: String,
    pub connection: RasConnection,
}

pub fn read() -> io::Result<Vec<Listed>> {
    let mut size = (4 * size_of::<RASCONNW>()) as u32;
    for _ in 0..3 {
        let entries = (size as usize).div_ceil(size_of::<RASCONNW>()).max(1);
        let mut list = vec![RASCONNW::default(); entries];
        list[0].dwSize = size_of::<RASCONNW>() as u32;
        size = (entries * size_of::<RASCONNW>()) as u32;
        let mut count = 0u32;
        // SAFETY: `list` holds `size` bytes, and its first entry its own size.
        match unsafe { RasEnumConnectionsW(list.as_mut_ptr(), &mut size, &mut count) } {
            NO_ERROR => {
                return Ok(list
                    .iter()
                    .take(count as usize)
                    .map(|connection| Listed {
                        handle: connection.hrasconn,
                        entry: text(&connection.szEntryName),
                        phonebook: text(&connection.szPhonebook),
                        connection: RasConnection {
                            entry: braced(connection.guidEntry),
                            device: text(&connection.szDeviceType),
                        },
                    })
                    .collect());
            }
            ERROR_BUFFER_TOO_SMALL => continue,
            code => return Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
    Err(io::Error::other("the RAS connection list did not fit"))
}

fn text(field: &[u16]) -> String {
    let end = field.iter().position(|unit| *unit == 0);
    String::from_utf16_lossy(&field[..end.unwrap_or(field.len())])
}

/// As Windows names an adapter.
fn braced(guid: GUID) -> String {
    let [a, b, rest @ ..] = guid.data4;
    let rest: String = rest.iter().map(|byte| format!("{byte:02X}")).collect();
    format!(
        "{{{:08X}-{:04X}-{:04X}-{a:02X}{b:02X}-{rest}}}",
        guid.data1, guid.data2, guid.data3
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_guid_reads_as_an_adapters_name_does() {
        let guid = GUID::from_u128(0x0d1c2b3a_0000_4000_8000_00000000000a);
        assert_eq!(braced(guid), "{0D1C2B3A-0000-4000-8000-00000000000A}");
    }
}
