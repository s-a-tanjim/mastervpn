//! Reads from services on the Linux system bus. Never starts a service that
//! is not running.
use gio::{glib::Variant, prelude::*};

const TIMEOUT_MILLIS: i32 = 500;

/// The well-known socket. `gio::bus_get_sync` would follow
/// `DBUS_SYSTEM_BUS_ADDRESS`.
const BUS: &str = "unix:path=/run/dbus/system_bus_socket";

pub(crate) fn connect() -> Option<gio::DBusConnection> {
    gio::DBusConnection::for_address_sync(
        BUS,
        gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
            | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
        None,
        gio::Cancellable::NONE,
    )
    .ok()
}

pub(crate) fn property(
    bus: &gio::DBusConnection,
    service: &str,
    path: &str,
    interface: &str,
    name: &str,
) -> Option<Variant> {
    call(
        bus,
        service,
        path,
        "org.freedesktop.DBus.Properties",
        "Get",
        &(interface, name).to_variant(),
    )?
    .child_value(0)
    .as_variant()
}

pub(crate) fn call(
    bus: &gio::DBusConnection,
    service: &str,
    path: &str,
    interface: &str,
    method: &str,
    arguments: &Variant,
) -> Option<Variant> {
    let reply = bus
        .call_sync(
            Some(service),
            path,
            interface,
            method,
            Some(arguments),
            None,
            gio::DBusCallFlags::NO_AUTO_START,
            TIMEOUT_MILLIS,
            gio::Cancellable::NONE,
        )
        .ok()?;
    (reply.n_children() == 1).then_some(reply)
}

pub(crate) mod network_manager {
    use super::*;

    const SERVICE: &str = "org.freedesktop.NetworkManager";

    /// The object path of the connection active on an interface.
    pub(crate) fn active_connection(bus: &gio::DBusConnection, interface: &str) -> Option<String> {
        let device = call(
            bus,
            SERVICE,
            "/org/freedesktop/NetworkManager",
            SERVICE,
            "GetDeviceByIpIface",
            &(interface,).to_variant(),
        )?
        .child_value(0);
        let active = property(
            bus,
            SERVICE,
            device.str()?,
            &format!("{SERVICE}.Device"),
            "ActiveConnection",
        )?;
        // "/" stands for none.
        active.str().filter(|path| *path != "/").map(str::to_owned)
    }

    /// A property of an active connection.
    pub(crate) fn connection_property(
        bus: &gio::DBusConnection,
        connection: &str,
        name: &str,
    ) -> Option<Variant> {
        let interface = format!("{SERVICE}.Connection.Active");
        property(bus, SERVICE, connection, &interface, name)
    }

    /// `key-mgmt` of an active Wi-Fi connection: what this computer insists
    /// on, whatever the access point offers. `Some(None)`: no security.
    pub(crate) fn wifi_key_management(
        bus: &gio::DBusConnection,
        connection: &str,
    ) -> Option<Option<String>> {
        let settings = connection_property(bus, connection, "Connection")?;
        let settings = call(
            bus,
            SERVICE,
            settings.str()?,
            &format!("{SERVICE}.Settings.Connection"),
            "GetSettings",
            &().to_variant(),
        )?
        .child_value(0);
        entry(&settings, "802-11-wireless")?;
        Some(
            entry(&settings, "802-11-wireless-security")
                .and_then(|security| entry(&security, "key-mgmt")?.as_variant())
                .and_then(|value| value.str().map(str::to_owned)),
        )
    }

    /// The value under `key` in a dictionary with text keys.
    fn entry(dictionary: &Variant, key: &str) -> Option<Variant> {
        dictionary
            .iter()
            .find(|entry| entry.child_value(0).str() == Some(key))
            .map(|entry| entry.child_value(1))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::collections::HashMap;

        #[test]
        fn finds_nested_settings_and_misses_absent_ones() {
            let security = HashMap::from([("key-mgmt", "sae".to_variant())]);
            let settings = HashMap::from([("802-11-wireless-security", security)]).to_variant();
            let found = entry(&settings, "802-11-wireless-security").unwrap();
            let method = entry(&found, "key-mgmt").unwrap().as_variant().unwrap();
            assert_eq!(method.str(), Some("sae"));
            assert!(entry(&settings, "802-11-wireless").is_none());
            assert!(entry(&found, "psk").is_none());
        }
    }
}
