use super::{Device, EngineError, backend::LinuxBackend, journal::Journal};
use mastervpn_core::config::{MAX_PROFILE_BYTES, parse_profile};
use mastervpn_core::policy::{DnsPlan, RoutePlan, RouteSelection};
use std::{
    error::Error,
    fs,
    io::{Read, Write},
    path::Path,
    time::Duration,
};
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::watch,
};
use zeroize::Zeroizing;

pub(super) const JOURNAL: &str = "/run/mastervpn-wireguard-lab";

pub(crate) fn require_isolation() -> Result<(), Box<dyn Error>> {
    super::super::linux::require_root()?;
    for namespace in ["net", "mnt"] {
        if fs::read_link(format!("/proc/thread-self/ns/{namespace}"))?
            == fs::read_link(format!("/proc/1/ns/{namespace}"))?
        {
            return Err("Refusing to run outside isolated network and mount namespaces. Use scripts/linux/wireguard-smoke.sh on a disposable VM.".into());
        }
    }
    Ok(())
}

/// Recovery needs no profile or wg; current records require nft and resolved.
pub async fn recover_lab() -> Result<(), Box<dyn Error>> {
    require_isolation()?;
    let journal = Journal::open(Path::new(JOURNAL))?;
    let (_sender, cancelled) = watch::channel(false);
    let mut device = Device::new(LinuxBackend::for_recovery(cancelled)?, journal);
    device.stop().await?;
    emit(serde_json::json!({ "event": "recovered" }))?;
    Ok(())
}

/// Isolated network-policy experiment. The normal controller never invokes it.
pub async fn run_lab(retry_control: bool) -> Result<(), Box<dyn Error>> {
    require_isolation()?;
    let journal = Journal::open(Path::new(JOURNAL))?;
    let mut source = Zeroizing::new(String::with_capacity(MAX_PROFILE_BYTES + 1));
    std::io::stdin()
        .lock()
        .take((MAX_PROFILE_BYTES + 1) as u64)
        .read_to_string(&mut source)?;
    let profile = parse_profile(source)?;
    let routes = RoutePlan::compile(&profile.wireguard, RouteSelection::Profile)?;
    DnsPlan::compile(&profile.wireguard, &routes)?;
    let endpoints: Vec<_> = profile
        .wireguard
        .peers()
        .iter()
        .map(|peer| {
            peer.endpoint()
                .socket_addr()
                .ok_or(EngineError::InvalidConfiguration)
        })
        .collect::<Result<_, _>>()?;
    let config = profile.wireguard;
    drop(profile.source);
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut retry_signal = retry_control
        .then(|| signal(SignalKind::user_defined1()))
        .transpose()?;
    let (cancel, cancelled) = watch::channel(false);
    let notification = tokio::spawn(async move {
        tokio::select! { _ = terminate.recv() => {}, _ = interrupt.recv() => {} }
        let _ = cancel.send(true);
    });
    let backend = match LinuxBackend::new(cancelled.clone()) {
        Ok(backend) => backend,
        Err(error) => {
            notification.abort();
            return Err(error.into());
        }
    };
    let mut device = Device::new(backend, journal);
    let result = async {
        if device.creation_attempted {
            if device.guard.is_some() { return Err(EngineError::ProtectionRetained); }
            device.stop().await?;
            emit(serde_json::json!({ "event": "recovered" }))?;
        }
        device.start(&config, &endpoints, Some(&routes)).await?;
        let config = retry_control.then_some(config);
        emit_ready(&device, &routes)?;
        let mut awaiting_retry = false;
        let mut retry_complete = false;
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        let mut cancelled = cancelled.clone();
        let deadline = tokio::time::sleep(Duration::from_secs(60));
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                _ = &mut deadline => break,
                _ = cancelled.changed() => break,
                _ = interval.tick(), if !awaiting_retry => {
                    let stats = device.statistics().await?;
                    emit(serde_json::json!({ "event": "statistics", "stats": stats }))?;
                }
                _ = async { retry_signal.as_mut().unwrap().recv().await }, if retry_control && !retry_complete => {
                    // Operations are awaited in this loop: no older mutation runs alongside cleanup.
                    if !awaiting_retry {
                        device.reconcile(false).await?;
                        awaiting_retry = true;
                        emit(serde_json::json!({ "event": "retry-ready" }))?;
                    } else {
                        device.prepare(config.as_ref().unwrap(), &endpoints, Some(&routes), true).await?;
                        device.arm().await?;
                        device.start_prepared().await?;
                        awaiting_retry = false;
                        retry_complete = true;
                        emit_ready(&device, &routes)?;
                    }
                }
            }
        }
        Ok::<(), EngineError>(())
    }.await;
    let release = result.is_ok() || matches!(result, Err(EngineError::Cancelled));
    let cleanup = if matches!(
        result,
        Err(EngineError::ProtectionRetained | EngineError::DnsUncertain)
    ) {
        Ok(())
    } else {
        device.reconcile(release).await
    };
    notification.abort();
    if cleanup.is_err() {
        return Err(EngineError::CleanupIncomplete.into());
    }
    match result {
        Ok(()) | Err(EngineError::Cancelled) => emit(serde_json::json!({ "event": "stopped" }))?,
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

pub(super) fn emit_ready<B: super::Backend>(
    device: &Device<B>,
    routes: &RoutePlan,
) -> Result<(), EngineError> {
    emit(
        serde_json::json!({ "event": "ready", "interface": device.name, "ifindex": device.index, "routingTable": super::routing::table_id(device.id).get(), "firewallTable": super::firewall::table_name(device.id), "fullTunnelRoutes": routes.is_full_tunnel(), "scope": "isolated-protection-test" }),
    )
}

pub(super) fn emit(value: serde_json::Value) -> Result<(), EngineError> {
    // Do not panic on a closed output pipe and skip the explicit cleanup path.
    writeln!(std::io::stdout().lock(), "{value}").map_err(|_| EngineError::HelperFailed)
}
