//! System Configuration's dynamic store, read and written as plain Rust
//! values. UNVERIFIED on a real Mac: see the module root.
//!
//! The store handle is not `Send`, so each call opens its own and never holds
//! it across an `.await`. Calls are short IPC round trips to `configd`.
use core_foundation::{
    array::CFArray,
    base::{CFType, TCFType},
    boolean::CFBoolean,
    dictionary::CFDictionary,
    number::CFNumber,
    string::CFString,
};
use std::{collections::BTreeMap, io};
use system_configuration::dynamic_store::{SCDynamicStore, SCDynamicStoreBuilder};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Value {
    Bool(bool),
    Number(i64),
    Text(String),
    List(Vec<Value>),
    Map(BTreeMap<String, Value>),
}

impl Value {
    pub(super) fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Map(map) => map.get(key),
            _ => None,
        }
    }

    pub(super) fn items(&self) -> &[Value] {
        match self {
            Value::List(items) => items,
            _ => &[],
        }
    }
}

fn open() -> io::Result<SCDynamicStore> {
    SCDynamicStoreBuilder::new("mastervpn")
        .build()
        .ok_or_else(|| io::Error::other("The System Configuration store could not be opened."))
}

/// `None` when the key does not exist.
pub(super) fn get(key: &str) -> io::Result<Option<Value>> {
    let store = open()?;
    Ok(store.get(key).and_then(|list| from_cf(&list.as_CFType())))
}

/// The keys that match a regular expression.
pub(super) fn keys(pattern: &str) -> io::Result<Vec<String>> {
    let keys = open()?
        .get_keys(pattern)
        .ok_or_else(|| io::Error::other("The System Configuration store could not be listed."))?;
    Ok(keys.iter().map(|key| key.to_string()).collect())
}

pub(super) fn set(key: &str, value: &BTreeMap<String, Value>) -> io::Result<()> {
    let store = open()?;
    if store.set(key, map_to_cf(value)) {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "The System Configuration store refused {key}."
        )))
    }
}

/// Removing what is already gone is success.
pub(super) fn remove(key: &str) -> io::Result<()> {
    let store = open()?;
    if store.remove(key) || store.get(key).is_none() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "The System Configuration store kept {key}."
        )))
    }
}

/// A Core Foundation property list, such as a connection's status, as a
/// plain value.
pub(super) fn value_of(value: &CFType) -> Option<Value> {
    from_cf(value)
}

fn wrap(reference: *const std::ffi::c_void) -> CFType {
    // SAFETY: `reference` is a CF object owned by the collection it was read
    // from, which outlives this call; the get rule retains it for the wrapper.
    unsafe { CFType::wrap_under_get_rule(reference) }
}

/// Booleans are tested before numbers: they are distinct CF types, and a
/// boolean must never read as 0 or 1.
fn from_cf(value: &CFType) -> Option<Value> {
    if let Some(boolean) = value.downcast::<CFBoolean>() {
        return Some(Value::Bool(boolean.into()));
    }
    if let Some(number) = value.downcast::<CFNumber>() {
        return number.to_i64().map(Value::Number);
    }
    if let Some(text) = value.downcast::<CFString>() {
        return Some(Value::Text(text.to_string()));
    }
    if let Some(array) = value.downcast::<CFArray>() {
        return Some(Value::List(
            array
                .iter()
                .filter_map(|item| from_cf(&wrap(*item)))
                .collect(),
        ));
    }
    if let Some(dictionary) = value.downcast::<CFDictionary>() {
        let (keys, values) = dictionary.get_keys_and_values();
        let map = keys
            .into_iter()
            .zip(values)
            .filter_map(|(key, value)| {
                let key = wrap(key).downcast::<CFString>()?.to_string();
                Some((key, from_cf(&wrap(value))?))
            })
            .collect();
        return Some(Value::Map(map));
    }
    None
}

fn to_cf(value: &Value) -> CFType {
    match value {
        Value::Bool(flag) => CFBoolean::from(*flag).as_CFType(),
        Value::Number(number) => CFNumber::from(*number).as_CFType(),
        Value::Text(text) => CFString::new(text).as_CFType(),
        Value::List(items) => {
            CFArray::from_CFTypes(&items.iter().map(to_cf).collect::<Vec<_>>()).as_CFType()
        }
        Value::Map(map) => map_to_cf(map).as_CFType(),
    }
}

fn map_to_cf(map: &BTreeMap<String, Value>) -> CFDictionary {
    let pairs: Vec<(CFString, CFType)> = map
        .iter()
        .map(|(key, value)| (CFString::new(key), to_cf(value)))
        .collect();
    CFDictionary::from_CFType_pairs(&pairs).into_untyped()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// CF conversion needs no store, so it runs on any Mac without root.
    #[test]
    fn values_survive_a_round_trip_through_core_foundation() {
        let value = Value::Map(BTreeMap::from([
            ("flag".into(), Value::Bool(true)),
            ("zero".into(), Value::Number(0)),
            ("id".into(), Value::Number(100_008)),
            (
                "list".into(),
                Value::List(vec![
                    Value::Text("192.0.2.53".into()),
                    Value::Text(String::new()),
                ]),
            ),
        ]));
        assert_eq!(from_cf(&to_cf(&value)), Some(value.clone()));
        assert_eq!(value.get("flag"), Some(&Value::Bool(true)));
        assert_eq!(value.get("list").map(|l| l.items().len()), Some(2));
        assert!(Value::Number(1).get("x").is_none() && Value::Number(1).items().is_empty());
    }
}
