//! The profile that connects automatically, the standing approval for its
//! server-name lookup, and the networks on which it stays off.
use super::{CredentialStore, ProfileStore, database_error};
use crate::network_identity::Identity;
use mastervpn_core::{
    model::{
        AutoConnectInput, AutoConnectSettings, AutoConnectTraffic, ProfileSummary, Protocol,
        TrustedNetwork,
    },
    policy::MAX_DESTINATIONS,
};
use rusqlite::{Connection, OptionalExtension, params};
use std::{collections::BTreeSet, net::IpAddr};

const MAX_TRUSTED_NETWORKS: u32 = 64;
const NONE_CHOSEN: &str = "Choose a profile to connect automatically first.";
const DAMAGED: &str =
    "The stored auto-connect settings are damaged. Choose the profile again in Settings.";

/// `slot` keeps it to one profile; deleting that profile clears the row.
/// `approved_names` is the JSON list the standing approval covers.
pub(super) fn create_tables(db: &Connection) -> Result<(), String> {
    db.execute_batch(
        "CREATE TABLE auto_connect (
            slot INTEGER PRIMARY KEY CHECK(slot = 1),
            profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
            traffic TEXT NOT NULL,
            destinations TEXT NOT NULL,
            allow_lan INTEGER NOT NULL,
            approved_names TEXT,
            stay_off_trusted INTEGER NOT NULL
        );
        CREATE TABLE trusted_networks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            network_id TEXT NOT NULL,
            gateway_mac TEXT NOT NULL,
            UNIQUE(network_id, gateway_mac)
        );
        PRAGMA user_version = 4;",
    )
    .map_err(database_error)
}

/// The server names a connection with this profile looks up, sorted. An
/// automatic OpenVPN connection uses the profile's first server.
fn server_names(summary: &ProfileSummary) -> Vec<String> {
    let used = match summary.protocol {
        Protocol::OpenVPN => 1,
        _ => usize::MAX,
    };
    summary
        .endpoints
        .iter()
        .take(used)
        .filter_map(|endpoint| server_name(endpoint))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// The host of `host`, `host:port` or `host:port (transport)`, unless it is
/// an address.
fn server_name(endpoint: &str) -> Option<String> {
    let endpoint = endpoint.split(" (").next().unwrap_or(endpoint);
    if endpoint.parse::<IpAddr>().is_ok() {
        return None;
    }
    let host = endpoint
        .rsplit_once(':')
        .map_or(endpoint, |(host, _)| host)
        .trim_start_matches('[')
        .trim_end_matches(']');
    host.parse::<IpAddr>()
        .is_err()
        .then(|| host.to_ascii_lowercase())
}

fn encode_names(names: &[String]) -> Result<String, String> {
    serde_json::to_string(names).map_err(|_| "Could not encode the server names.".into())
}

/// Part of saving an edit: an approval does not outlive its server names.
pub(super) fn drop_changed_approval(
    db: &Connection,
    profile_id: &str,
    summary: &ProfileSummary,
) -> Result<(), String> {
    db.execute(
        "UPDATE auto_connect SET approved_names = NULL WHERE profile_id = ?1 AND approved_names IS NOT ?2",
        params![profile_id, encode_names(&server_names(summary))?],
    )
    .map_err(database_error)?;
    Ok(())
}

fn traffic_text(traffic: AutoConnectTraffic) -> &'static str {
    match traffic {
        AutoConnectTraffic::Map => "map",
        AutoConnectTraffic::Profile => "profile",
        AutoConnectTraffic::Full => "full",
        AutoConnectTraffic::Ipv4 => "ipv4",
        AutoConnectTraffic::Selected => "selected",
    }
}

fn traffic_from(text: &str) -> Option<AutoConnectTraffic> {
    use AutoConnectTraffic::*;
    [Map, Profile, Full, Ipv4, Selected]
        .into_iter()
        .find(|traffic| traffic_text(*traffic) == text)
}

/// L2TP and PPTP carry no IPv6; only WireGuard names its own destinations.
fn offered(protocol: &Protocol, traffic: AutoConnectTraffic) -> bool {
    match traffic {
        AutoConnectTraffic::Map | AutoConnectTraffic::Selected => true,
        AutoConnectTraffic::Profile => *protocol == Protocol::WireGuard,
        AutoConnectTraffic::Ipv4 => *protocol != Protocol::WireGuard,
        AutoConnectTraffic::Full => matches!(protocol, Protocol::OpenVPN | Protocol::IKEv2),
    }
}

impl<V: CredentialStore> ProfileStore<V> {
    /// `block` is left for the caller, which knows the platform.
    pub fn auto_connect(&self) -> Result<Option<AutoConnectSettings>, String> {
        type Row = (String, String, String, bool, Option<String>, bool);
        let row: Option<Row> = self
            .db
            .query_row(
                "SELECT profile_id, traffic, destinations, allow_lan, approved_names, stay_off_trusted FROM auto_connect",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()
            .map_err(database_error)?;
        let Some((profile_id, traffic, destinations, allow_lan, approved, stay_off_trusted)) = row
        else {
            return Ok(None);
        };
        let (record, _) = self.metadata(&profile_id)?;
        let server_names = server_names(&record.summary);
        Ok(Some(AutoConnectSettings {
            // Compared again on every read, whatever wrote the profile.
            lookup_approved: approved.as_deref() == Some(encode_names(&server_names)?.as_str()),
            server_names,
            profile_id,
            traffic: traffic_from(&traffic).ok_or(DAMAGED)?,
            destinations: serde_json::from_str(&destinations).map_err(|_| DAMAGED)?,
            allow_lan,
            stay_off_trusted,
            block: None,
        }))
    }

    /// Marks one profile, or none. The approval is kept only while the same
    /// profile stays marked.
    pub fn set_auto_connect(&mut self, input: Option<&AutoConnectInput>) -> Result<(), String> {
        let Some(input) = input else {
            self.db
                .execute("DELETE FROM auto_connect", [])
                .map_err(database_error)?;
            return Ok(());
        };
        let record = self.record(&input.profile_id)?;
        // A session profile is gone after a restart; it has no stored row.
        let (record, _) = self.metadata(&record.id).map_err(
            |_| "Keep this profile in your system keychain to connect it automatically.",
        )?;
        if !offered(&record.summary.protocol, input.traffic) {
            return Err("This profile does not offer that traffic choice.".into());
        }
        let selected = input.traffic == AutoConnectTraffic::Selected;
        if selected == input.destinations.is_empty()
            || input.destinations.len() > MAX_DESTINATIONS
            || input.destinations.iter().any(|cidr| cidr.len() > 64)
        {
            return Err("Choose between 1 and 256 destinations.".into());
        }
        let destinations = serde_json::to_string(&input.destinations)
            .map_err(|_| "Could not encode the destinations.")?;
        self.db
            .execute(
                "INSERT INTO auto_connect VALUES (1, ?1, ?2, ?3, ?4, NULL, 0)
                 ON CONFLICT(slot) DO UPDATE SET
                    approved_names = CASE WHEN profile_id = excluded.profile_id THEN approved_names END,
                    profile_id = excluded.profile_id,
                    traffic = excluded.traffic,
                    destinations = excluded.destinations,
                    allow_lan = excluded.allow_lan",
                params![record.id, traffic_text(input.traffic), destinations, input.allow_lan],
            )
            .map_err(database_error)?;
        Ok(())
    }

    /// The standing approval, for exactly the names the user was shown.
    pub fn approve_lookup(&mut self, profile_id: &str, names: &[String]) -> Result<(), String> {
        let current = self.auto_connect()?.ok_or(NONE_CHOSEN)?;
        if current.profile_id != profile_id || current.server_names != names || names.is_empty() {
            return Err("The server name changed. Review it and allow the lookup again.".into());
        }
        self.db
            .execute(
                "UPDATE auto_connect SET approved_names = ?1",
                [encode_names(names)?],
            )
            .map_err(database_error)?;
        Ok(())
    }

    pub fn set_stay_off_trusted(&mut self, enabled: bool) -> Result<(), String> {
        let changed = self
            .db
            .execute("UPDATE auto_connect SET stay_off_trusted = ?1", [enabled])
            .map_err(database_error)?;
        (changed == 1)
            .then_some(())
            .ok_or_else(|| NONE_CHOSEN.into())
    }

    pub fn trusted_networks(&self) -> Result<Vec<TrustedNetwork>, String> {
        self.db
            .prepare_cached("SELECT id, name FROM trusted_networks ORDER BY name, id")
            .and_then(|mut statement| {
                statement
                    .query_map([], |r| {
                        Ok(TrustedNetwork {
                            id: r.get(0)?,
                            name: r.get(1)?,
                        })
                    })?
                    .collect()
            })
            .map_err(database_error)
    }

    pub fn trust_network(&mut self, network: &Identity) -> Result<(), String> {
        let gateway = network
            .gateway
            .ok_or("This network's router could not be recognised, so it cannot be trusted.")?;
        let count: u32 = self
            .db
            .query_row("SELECT COUNT(*) FROM trusted_networks", [], |r| r.get(0))
            .map_err(database_error)?;
        if count >= MAX_TRUSTED_NETWORKS && !self.is_trusted(network)? {
            return Err("Remove a trusted network before adding another.".into());
        }
        self.db
            .execute(
                "INSERT INTO trusted_networks (name, network_id, gateway_mac) VALUES (?1, ?2, ?3)
                 ON CONFLICT(network_id, gateway_mac) DO UPDATE SET name = excluded.name",
                params![network.name, network.id, gateway.to_string()],
            )
            .map_err(database_error)?;
        Ok(())
    }

    pub fn forget_network(&mut self, id: u32) -> Result<(), String> {
        self.db
            .execute("DELETE FROM trusted_networks WHERE id = ?1", [id])
            .map_err(database_error)?;
        Ok(())
    }

    /// Both the identifier and the gateway's hardware address must match the
    /// same saved network; one that is unknown matches nothing.
    pub fn is_trusted(&self, network: &Identity) -> Result<bool, String> {
        let Some(gateway) = network.gateway else {
            return Ok(false);
        };
        self.db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM trusted_networks WHERE network_id = ?1 AND gateway_mac = ?2)",
                params![network.id, gateway.to_string()],
                |r| r.get(0),
            )
            .map_err(database_error)
    }
}

#[cfg(test)]
mod tests;
