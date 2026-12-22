//! Reads from services on the Linux system bus. Never starts a service that
//! is not running.
use gio::{glib::Variant, prelude::*};

const TIMEOUT_MILLIS: i32 = 500;

pub(crate) fn connect() -> Option<gio::DBusConnection> {
    gio::bus_get_sync(gio::BusType::System, gio::Cancellable::NONE).ok()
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
}
