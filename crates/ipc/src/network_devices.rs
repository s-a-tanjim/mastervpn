//! The network devices Windows lists as present, for the service and the
//! desktop alike. What they say of an adapter is decided in
//! [`mastervpn_core::other_vpn::windows`].
//!
//! NDIS registers an interface of class `GUID_DEVINTERFACE_NET` for every
//! miniport, and that leads to the device and its driver's key, whatever setup
//! class the key is under: Wintun and WireGuardNT adapters are software
//! devices, outside the class of network adapters.
use mastervpn_core::other_vpn::windows::{Device, luid};
use std::{collections::BTreeSet, io, ptr};
use windows_sys::Win32::{
    Devices::{
        DeviceAndDriverInstallation::{
            CM_GET_DEVICE_INTERFACE_LIST_PRESENT, CM_Get_Device_Interface_List_SizeW,
            CM_Get_Device_Interface_ListW, CM_Get_Device_Interface_PropertyW,
            CM_LOCATE_DEVNODE_NORMAL, CM_Locate_DevNodeW, CM_Open_DevNode_Key,
            CM_REGISTRY_SOFTWARE, CONFIGRET, CR_BUFFER_SMALL, CR_SUCCESS,
            RegDisposition_OpenExisting,
        },
        Properties::{DEVPKEY_Device_InstanceId, DEVPROP_TYPE_STRING},
    },
    Foundation::ERROR_SUCCESS,
    NetworkManagement::Ndis::GUID_DEVINTERFACE_NET,
    System::Registry::{
        HKEY, KEY_QUERY_VALUE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegCloseKey, RegGetValueW,
    },
};

/// Units of a device instance ID with its NUL (`MAX_DEVICE_ID_LEN`), and more
/// than any value read here needs.
const TEXT: usize = 512;

fn check(what: &str, code: CONFIGRET) -> io::Result<()> {
    if code == CR_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{what} failed with CONFIGRET {code:#x}"
        )))
    }
}

/// Every present network device once. One that cannot be read, as when it is
/// just going away, is listed without what is missing.
pub fn read() -> io::Result<Vec<Device>> {
    let mut unread = Vec::new();
    let mut instances = BTreeSet::new();
    for path in interfaces()? {
        match instance(&path) {
            Some(instance) => {
                instances.insert(instance);
            }
            None => unread.push(Device {
                instance: String::from_utf16_lossy(&path),
                ..Default::default()
            }),
        }
    }
    Ok(instances
        .iter()
        .map(|instance| device(instance))
        .chain(unread)
        .collect())
}

/// The paths of the network interfaces that are enabled, without their NUL.
fn interfaces() -> io::Result<Vec<Vec<u16>>> {
    // The list may grow between the two calls.
    for _ in 0..3 {
        let mut length = 0;
        // SAFETY: `length` is writable; no device ID means every device.
        check("Sizing the list of network devices", unsafe {
            CM_Get_Device_Interface_List_SizeW(
                &mut length,
                &GUID_DEVINTERFACE_NET,
                ptr::null(),
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
            )
        })?;
        let mut list = vec![0u16; length as usize];
        // SAFETY: `list` holds `length` units.
        match unsafe {
            CM_Get_Device_Interface_ListW(
                &GUID_DEVINTERFACE_NET,
                ptr::null(),
                list.as_mut_ptr(),
                length,
                CM_GET_DEVICE_INTERFACE_LIST_PRESENT,
            )
        } {
            CR_BUFFER_SMALL => continue,
            code => check("Listing the network devices", code)?,
        }
        return Ok(list
            .split(|unit| *unit == 0)
            .filter(|path| !path.is_empty())
            .map(<[u16]>::to_vec)
            .collect());
    }
    Err(io::Error::other("the network devices did not fit"))
}

/// The device instance ID behind an interface.
fn instance(path: &[u16]) -> Option<String> {
    let path: Vec<u16> = path.iter().copied().chain([0]).collect();
    let mut kind = 0;
    let mut value = [0u16; TEXT];
    let mut size = size_of_val(&value) as u32;
    // SAFETY: a terminated path, and a buffer of `size` writable bytes.
    let read = unsafe {
        CM_Get_Device_Interface_PropertyW(
            path.as_ptr(),
            &DEVPKEY_Device_InstanceId,
            &mut kind,
            value.as_mut_ptr().cast(),
            &mut size,
            0,
        )
    };
    (read == CR_SUCCESS && kind == DEVPROP_TYPE_STRING).then(|| text(&value, size))
}

fn text(value: &[u16], size: u32) -> String {
    String::from_utf16_lossy(&value[..size as usize / 2])
        .trim_end_matches('\0')
        .to_owned()
}

fn device(instance: &str) -> Device {
    let mut device = Device {
        instance: instance.to_owned(),
        ..Default::default()
    };
    if let Some(key) = DriverKey::open(instance) {
        device.adapter = key.text("NetCfgInstanceId");
        device.luid = key
            .number("*IfType")
            .zip(key.number("NetLuidIndex"))
            .and_then(|(kind, index)| luid(kind, index));
        device.driver = key
            .text("ComponentId")
            .or_else(|| key.text("MatchingDeviceId"));
    }
    device
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// A device's driver key, which only administrators write.
struct DriverKey(HKEY);

impl DriverKey {
    fn open(instance: &str) -> Option<Self> {
        let mut node = 0;
        let mut key = ptr::null_mut();
        // SAFETY: a terminated ID; `node` and then `key` receive the results,
        // and Drop closes the key.
        let opened = unsafe {
            CM_Locate_DevNodeW(&mut node, wide(instance).as_ptr(), CM_LOCATE_DEVNODE_NORMAL)
                == CR_SUCCESS
                && CM_Open_DevNode_Key(
                    node,
                    KEY_QUERY_VALUE,
                    0,
                    RegDisposition_OpenExisting,
                    &mut key,
                    CM_REGISTRY_SOFTWARE,
                ) == CR_SUCCESS
        };
        opened.then_some(Self(key))
    }

    fn text(&self, name: &str) -> Option<String> {
        let mut value = [0u16; TEXT];
        let mut size = size_of_val(&value) as u32;
        // SAFETY: a terminated name, and a buffer of `size` writable bytes.
        let read = unsafe {
            RegGetValueW(
                self.0,
                ptr::null(),
                wide(name).as_ptr(),
                RRF_RT_REG_SZ,
                ptr::null_mut(),
                value.as_mut_ptr().cast(),
                &mut size,
            )
        };
        (read == ERROR_SUCCESS)
            .then(|| text(&value, size))
            .filter(|text| !text.is_empty())
    }

    fn number(&self, name: &str) -> Option<u32> {
        let mut value = 0u32;
        let mut size = size_of::<u32>() as u32;
        // SAFETY: a terminated name, and a buffer of `size` writable bytes.
        let read = unsafe {
            RegGetValueW(
                self.0,
                ptr::null(),
                wide(name).as_ptr(),
                RRF_RT_REG_DWORD,
                ptr::null_mut(),
                (&mut value as *mut u32).cast(),
                &mut size,
            )
        };
        (read == ERROR_SUCCESS).then_some(value)
    }
}

impl Drop for DriverKey {
    fn drop(&mut self) {
        // SAFETY: the handle is ours and closed once.
        unsafe { RegCloseKey(self.0) };
    }
}
