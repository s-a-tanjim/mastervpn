//! What an OpenVPN tunnel on macOS and phones gets of what its server
//! proposes: the user's selection decides, and routes the server names never
//! widen it.
use crate::openvpn_session_config::OpenVpnSession;
use mastervpn_core::{
    connection::model::FailureCode,
    openvpn::{TunPlan, TunPolicyError, abi::TunOffer, remote::TransportTarget},
    policy::{PolicyError, RoutePlan},
};

/// The server's proposal checked against the user's selection, with the
/// user's replacement DNS servers in place of the pushed ones.
pub(crate) fn plan(
    config: &OpenVpnSession,
    offer: &TunOffer,
    target: TransportTarget,
) -> Result<TunPlan, FailureCode> {
    let plan = TunPlan::compile_with_dns(
        offer,
        config.routes.destinations(),
        target.address().ip(),
        &config.dns_servers,
    )
    .map_err(|error| match error {
        TunPolicyError::Policy(PolicyError::DnsRequired) => {
            crate::log_error!(
                "engine",
                "The server assigned no DNS server the tunnel carries."
            );
            FailureCode::DnsMissing
        }
        error => {
            crate::log_error!(
                "engine",
                "The server's tunnel settings were refused: {error}"
            );
            FailureCode::PolicyVerificationFailed
        }
    })?;
    if let Some(note) = plan.unoffered() {
        crate::log_warn!("engine", "{note}");
    }
    Ok(plan)
}

/// The selection, less a family the tunnel does not carry (still blocked by
/// the guard), plus the resolvers' host routes.
pub(crate) fn carried_routes(
    config: &OpenVpnSession,
    plan: &TunPlan,
) -> Result<RoutePlan, FailureCode> {
    config
        .routes
        .clone()
        .carried_by(plan.carries(true), plan.carries(false))
        .and_then(|routes| routes.with_resolvers(plan.dns().servers()))
        .map_err(|error| {
            crate::log_error!(
                "engine",
                "The server's tunnel settings were refused: {error}"
            );
            FailureCode::PolicyVerificationFailed
        })
}
