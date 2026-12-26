//! Calls to one service on the system bus, whose name must belong to a root
//! process.
use crate::wireguard::dns::{same_namespace, system_bus};
use std::{collections::HashMap, time::Duration};
use zbus::{
    Connection,
    proxy::CacheProperties,
    zvariant::{DynamicType, OwnedValue, Type},
};

const DEADLINE: Duration = Duration::from_secs(3);

pub(super) enum Failure {
    Unavailable,
    /// The service answered with this D-Bus error. Its text may repeat
    /// settings, so only the name is kept.
    Refused(String),
}

pub(super) struct Bus {
    connection: Connection,
    owner: String,
}

impl Bus {
    /// `host_network` when the service must also see this network namespace.
    pub(super) async fn connect(service: &str, host_network: bool) -> Result<Self, Failure> {
        tokio::time::timeout(DEADLINE, async {
            let connection = system_bus().await.map_err(|_| Failure::Unavailable)?;
            let bus = zbus::fdo::DBusProxy::new(&connection)
                .await
                .map_err(|_| Failure::Unavailable)?;
            let owner = bus
                .get_name_owner(service.try_into().map_err(|_| Failure::Unavailable)?)
                .await
                .map_err(|_| Failure::Unavailable)?;
            let user = bus
                .get_connection_unix_user(owner.clone().into())
                .await
                .map_err(|_| Failure::Unavailable)?;
            if user != 0 {
                return Err(Failure::Unavailable);
            }
            if host_network {
                let pid = bus
                    .get_connection_unix_process_id(owner.clone().into())
                    .await
                    .map_err(|_| Failure::Unavailable)?;
                same_namespace(pid, "net").map_err(|_| Failure::Unavailable)?;
            }
            Ok(Self {
                owner: owner.to_string(),
                connection,
            })
        })
        .await
        .map_err(|_| Failure::Unavailable)?
    }

    /// Calls the verified process itself, not whoever holds the name by then.
    pub(super) async fn call<B, R>(
        &self,
        path: &str,
        interface: &str,
        method: &str,
        body: &B,
    ) -> Result<R, Failure>
    where
        B: serde::Serialize + DynamicType,
        R: for<'de> serde::Deserialize<'de> + Type,
    {
        tokio::time::timeout(DEADLINE, async {
            let proxy: zbus::Proxy = zbus::proxy::Builder::new(&self.connection)
                .destination(self.owner.as_str())?
                .path(path)?
                .interface(interface)?
                .cache_properties(CacheProperties::No)
                .build()
                .await?;
            proxy.call(method, body).await
        })
        .await
        .map_err(|_| Failure::Unavailable)?
        .map_err(|error: zbus::Error| match error {
            zbus::Error::MethodError(name, _, _) => Failure::Refused(name.to_string()),
            _ => Failure::Unavailable,
        })
    }

    pub(super) async fn properties(
        &self,
        path: &str,
        interface: &str,
    ) -> Result<HashMap<String, OwnedValue>, Failure> {
        self.call(
            path,
            "org.freedesktop.DBus.Properties",
            "GetAll",
            &(interface,),
        )
        .await
    }
}
