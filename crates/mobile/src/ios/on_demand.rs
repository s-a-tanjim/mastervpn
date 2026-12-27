//! The items for "Connect On Demand" in the keychain. They are in an access
//! group of the app and its extension alone, stay on this device, can be read
//! once it was unlocked after a restart, and are neither synced nor restored
//! to another device from a backup. UNVERIFIED on a device.
use crate::on_demand::{self as shared, Item, NoRequest, Store};
use core_foundation::{
    base::{CFType, CFTypeRef, TCFType},
    boolean::CFBoolean,
    bundle::CFBundle,
    data::CFData,
    dictionary::CFDictionary,
    string::{CFString, CFStringRef},
};
use mastervpn_core::{auto_connect::SignIns, connection::model::ConnectionSnapshot};
use security_framework_sys::{
    access_control::kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
    base::{errSecItemNotFound, errSecSuccess},
    item::{
        kSecAttrAccessGroup, kSecAttrAccount, kSecAttrService, kSecAttrSynchronizable, kSecClass,
        kSecClassGenericPassword, kSecReturnData, kSecValueData,
    },
    keychain_item::{SecItemAdd, SecItemCopyMatching, SecItemDelete, SecItemUpdate},
};
use std::{
    ptr,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

pub use crate::on_demand::{Setting, StoreError, wait_at_most};

unsafe extern "C" {
    /// Of the Security framework; missing in `security_framework_sys`.
    static kSecAttrAccessible: CFStringRef;
}

const SERVICE: &str = "app.mastervpn.on-demand";
/// In both `Info.plist`s; Xcode puts the team before it when it signs.
const GROUP_KEY: &str = "MasterVPNSharedKeychainGroup";
const GROUP: &str = "app.mastervpn.mobile.shared";

struct Keychain;

/// How the sign-ins with the chosen profile went.
pub fn sign_ins() -> Result<Option<SignIns>, StoreError> {
    shared::sign_ins(&Keychain)
}

pub fn store_sign_ins(sign_ins: &SignIns) -> Result<(), StoreError> {
    shared::save_sign_ins(&Keychain, sign_ins)
}

pub async fn heed(setting: &impl Setting) -> Result<(), StoreError> {
    shared::heed(&Keychain, setting).await
}

pub async fn leave(setting: &impl Setting, request: &[u8]) -> Result<(), String> {
    shared::leave(&Keychain, setting, request).await
}

pub fn delete_request() -> Result<(), StoreError> {
    Keychain.delete(Item::Request)
}

pub fn clear() -> Result<(), StoreError> {
    shared::clear(&Keychain)
}

pub async fn pause(setting: &impl Setting) -> Result<(), String> {
    shared::pause(&Keychain, setting).await
}

pub async fn resume(setting: &impl Setting) -> Result<(), String> {
    shared::resume(&Keychain, setting).await
}

pub(super) fn request() -> Result<Zeroizing<Vec<u8>>, NoRequest> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| u64::try_from(time.as_millis()).ok())
        .ok_or_else(|| NoRequest::Failed("The device's clock is not set.".into()))?;
    shared::request(&Keychain, now)
}

pub(super) fn observe(connection: &ConnectionSnapshot) -> Result<(), StoreError> {
    shared::observe(&Keychain, connection)
}

pub(super) fn needs_answer(connection: &ConnectionSnapshot) -> Result<(), StoreError> {
    shared::needs_answer(&Keychain, connection)
}

/// The group with its team. Without one iOS would take the app's own group,
/// which the extension cannot read.
fn group() -> Result<CFString, StoreError> {
    let info = CFBundle::main_bundle().info_dictionary();
    let group = info
        .find(CFString::from_static_string(GROUP_KEY))
        .and_then(|group| group.downcast::<CFString>())
        .ok_or(StoreError::NoGroup)?;
    let team = group.to_string().strip_suffix(GROUP).map(str::len);
    match team {
        Some(length) if length > 0 => Ok(group),
        _ => Err(StoreError::NoGroup),
    }
}

type Pair = (CFString, CFType);

/// # Safety
/// `key` is a constant of the Security framework.
unsafe fn pair(key: CFStringRef, value: &impl TCFType) -> Pair {
    // SAFETY: the caller's promise.
    let key = unsafe { CFString::wrap_under_get_rule(key) };
    (key, value.as_CFType())
}

/// What names one item.
fn place(item: Item) -> Result<Vec<Pair>, StoreError> {
    let account = match item {
        Item::Request => "request",
        Item::SignIns => "sign-ins",
        Item::Paused => "paused",
    };
    let group = group()?;
    // SAFETY: all are constants of the Security framework.
    Ok(unsafe {
        vec![
            pair(
                kSecClass,
                &CFString::wrap_under_get_rule(kSecClassGenericPassword),
            ),
            pair(kSecAttrAccessGroup, &group),
            pair(kSecAttrService, &CFString::from_static_string(SERVICE)),
            pair(kSecAttrAccount, &CFString::from_static_string(account)),
            pair(kSecAttrSynchronizable, &CFBoolean::false_value()),
        ]
    })
}

fn done(status: i32) -> Result<(), StoreError> {
    match status {
        status if status == errSecSuccess => Ok(()),
        status => Err(StoreError::Keychain(status)),
    }
}

impl Store for Keychain {
    fn load(&self, item: Item) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
        let mut query = place(item)?;
        // SAFETY: a constant of the Security framework.
        query.push(unsafe { pair(kSecReturnData, &CFBoolean::true_value()) });
        let query = CFDictionary::from_CFType_pairs(&query);
        let mut found: CFTypeRef = ptr::null();
        // SAFETY: the query lives through the call, and `found` can be written.
        let status = unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut found) };
        if status == errSecItemNotFound {
            return Ok(None);
        }
        done(status)?;
        if found.is_null() {
            return Err(StoreError::Damaged);
        }
        // SAFETY: the caller owns what a successful call found.
        let found = unsafe { CFType::wrap_under_create_rule(found) };
        let data = found.downcast::<CFData>().ok_or(StoreError::Damaged)?;
        // iOS's own copy, which is not ours to write to, stays unwiped.
        Ok(Some(Zeroizing::new(data.bytes().to_vec())))
    }

    fn has(&self, item: Item) -> Result<bool, StoreError> {
        let query = CFDictionary::from_CFType_pairs(&place(item)?);
        // SAFETY: it lives through the call, which may give no result.
        match unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), ptr::null_mut()) } {
            status if status == errSecItemNotFound => Ok(false),
            status => done(status).map(|()| true),
        }
    }

    fn save(&self, item: Item, value: &[u8]) -> Result<(), StoreError> {
        let mut place = place(item)?;
        // Wiped when iOS lets go of it.
        let data = CFData::from_arc(Arc::new(Zeroizing::new(value.to_vec())));
        // SAFETY: all are constants of the Security framework.
        let value = unsafe {
            [
                pair(kSecValueData, &data),
                pair(
                    kSecAttrAccessible,
                    &CFString::wrap_under_get_rule(
                        kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                    ),
                ),
            ]
        };
        let query = CFDictionary::from_CFType_pairs(&place);
        let change = CFDictionary::from_CFType_pairs(&value);
        // SAFETY: both live through the call.
        let status =
            unsafe { SecItemUpdate(query.as_concrete_TypeRef(), change.as_concrete_TypeRef()) };
        if status != errSecItemNotFound {
            return done(status);
        }
        place.extend(value);
        let item = CFDictionary::from_CFType_pairs(&place);
        // SAFETY: it lives through the call, which may give no result.
        done(unsafe { SecItemAdd(item.as_concrete_TypeRef(), ptr::null_mut()) })
    }

    fn delete(&self, item: Item) -> Result<(), StoreError> {
        let query = CFDictionary::from_CFType_pairs(&place(item)?);
        // SAFETY: it lives through the call.
        match unsafe { SecItemDelete(query.as_concrete_TypeRef()) } {
            status if status == errSecItemNotFound => Ok(()),
            status => done(status),
        }
    }
}
