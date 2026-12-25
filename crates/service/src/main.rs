#[cfg(desktop)]
use mastervpn_service::Controller;
use std::error::Error;
use std::process::ExitCode;

fn main() -> ExitCode {
    mastervpn_ipc::crash::disable_dumps();
    #[cfg(target_os = "linux")]
    if mastervpn_service::openconnect_report::is_requested() {
        return mastervpn_service::openconnect_report::main();
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["--build-info"] => println!(
            "{}",
            serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "protocolVersion": mastervpn_ipc::PROTOCOL_VERSION,
                "serveMode": "readOnly",
                "networkProtocols": network_protocols(),
                "maintenanceProtocol": maintenance_protocol(),
            })
        ),
        ["doctor"] => {
            println!(
                "{}",
                serde_json::to_string_pretty(&mastervpn_core::readiness::host_checks())?
            );
        }
        ["status"] => {
            let status = runtime()?.block_on(mastervpn_ipc::client::status())?;
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        ["logs"] | ["logs", "--follow"] => runtime()?.block_on(print_logs(args.len() == 2))?,
        [
            "connect",
            "--profile-id",
            id,
            "--revision",
            revision,
            options @ ..,
        ] => {
            use std::io::Read;
            let (destinations, dns, domains) = connect_options(options)?;
            let revision = revision.parse()?;
            mastervpn_core::connection::ProfileRef::new(id, revision)?;
            let mut source = zeroize::Zeroizing::new(String::new());
            std::io::stdin()
                .lock()
                .take((mastervpn_core::config::MAX_PROFILE_BYTES + 1) as u64)
                .read_to_string(&mut source)?;
            if source.len() > mastervpn_core::config::MAX_PROFILE_BYTES {
                return Err("The profile exceeds the 256 KiB limit.".into());
            }
            let status = runtime()?.block_on(mastervpn_ipc::client::request(
                mastervpn_ipc::Command::Connect {
                    dns,
                    profile_id: (*id).into(),
                    profile_revision: revision,
                    source,
                    allow_bootstrap_dns: false,
                    destinations,
                    allow_lan: false,
                    other_vpns: Vec::new(),
                    app_rules: None,
                    apps: Vec::new(),
                    domains,
                },
            ))?;
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        [
            "connect-openvpn",
            "--profile-id",
            id,
            "--revision",
            revision,
        ] => {
            use std::io::Read;
            let revision = revision.parse()?;
            mastervpn_core::connection::ProfileRef::new(id, revision)?;
            let mut input = zeroize::Zeroizing::new(String::new());
            let limit = mastervpn_ipc::frame::MAX_MESSAGE_BYTES;
            std::io::stdin()
                .lock()
                .take((limit + 1) as u64)
                .read_to_string(&mut input)?;
            if input.len() > limit {
                return Err("The OpenVPN input exceeds the message limit.".into());
            }
            let configuration =
                serde_json::from_str(&input).map_err(|_| "Invalid OpenVPN input JSON.")?;
            let status = runtime()?.block_on(mastervpn_ipc::client::request(
                mastervpn_ipc::Command::ConnectOpenVpn {
                    profile_id: (*id).into(),
                    profile_revision: revision,
                    configuration,
                },
            ))?;
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        [
            "connect-remote-access",
            "--profile-id",
            id,
            "--revision",
            revision,
        ] => {
            use std::io::Read;
            let revision = revision.parse()?;
            mastervpn_core::connection::ProfileRef::new(id, revision)?;
            let mut input = zeroize::Zeroizing::new(String::new());
            let limit = mastervpn_ipc::frame::MAX_MESSAGE_BYTES;
            std::io::stdin()
                .lock()
                .take((limit + 1) as u64)
                .read_to_string(&mut input)?;
            if input.len() > limit {
                return Err("The remote-access input exceeds the message limit.".into());
            }
            let configuration =
                serde_json::from_str(&input).map_err(|_| "Invalid remote-access input JSON.")?;
            let status = runtime()?.block_on(mastervpn_ipc::client::request(
                mastervpn_ipc::Command::ConnectRemoteAccess {
                    profile_id: (*id).into(),
                    profile_revision: revision,
                    configuration,
                },
            ))?;
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        ["authentication", "--session", id] => {
            let prompt =
                runtime()?.block_on(mastervpn_ipc::client::authentication((*id).into()))?;
            println!("{}", serde_json::to_string_pretty(&prompt)?);
        }
        [
            "answer-authentication",
            "--session",
            id,
            "--challenge",
            challenge,
        ] => {
            use std::io::Read;
            let mut response = zeroize::Zeroizing::new(String::new());
            std::io::stdin()
                .lock()
                .take(4097)
                .read_to_string(&mut response)?;
            if response.len() > 4096 {
                return Err("The response exceeds 4 KiB.".into());
            }
            let response =
                zeroize::Zeroizing::new(response.trim_end_matches(['\r', '\n']).to_owned());
            let status = runtime()?.block_on(mastervpn_ipc::client::request(
                mastervpn_ipc::Command::AnswerAuthentication {
                    session_id: (*id).into(),
                    challenge_id: (*challenge).into(),
                    response,
                },
            ))?;
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        ["disconnect", "--session", id] => {
            let status = runtime()?.block_on(mastervpn_ipc::client::request(
                mastervpn_ipc::Command::Disconnect {
                    session_id: (*id).into(),
                },
            ))?;
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        ["wireguard-lab"] | ["wireguard-lab", "--retry"] => {
            #[cfg(target_os = "linux")]
            runtime()?.block_on(mastervpn_service::wireguard::run_lab(args.len() == 2))?;
            #[cfg(not(target_os = "linux"))]
            return Err("The isolated WireGuard experiment requires Linux.".into());
        }
        ["wireguard-lab", "--recover"] => {
            #[cfg(target_os = "linux")]
            runtime()?.block_on(mastervpn_service::wireguard::recover_lab())?;
            #[cfg(not(target_os = "linux"))]
            return Err("The isolated WireGuard experiment requires Linux.".into());
        }
        ["openvpn-transport-lab", "--recover", "--owner", uid] => {
            #[cfg(target_os = "linux")]
            runtime()?.block_on(mastervpn_service::openvpn::recover_lab(uid.parse()?))?;
            #[cfg(not(target_os = "linux"))]
            {
                let _ = uid;
                return Err("The isolated OpenVPN transport experiment requires Linux.".into());
            }
        }
        ["wireguard-session-lab", "--owner", uid] => {
            #[cfg(target_os = "linux")]
            runtime()?.block_on(mastervpn_service::wireguard::run_session_lab(uid.parse()?))?;
            #[cfg(not(target_os = "linux"))]
            {
                let _ = uid;
                return Err("The isolated WireGuard experiment requires Linux.".into());
            }
        }
        #[cfg(desktop)]
        ["serve", "--allow-uid", uid] => {
            let controller = Controller::new(uid.parse()?)?;
            #[cfg(target_os = "linux")]
            {
                mastervpn_service::linux::require_root()?;
                runtime()?.block_on(mastervpn_service::linux::serve(controller))?;
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = controller;
                return Err(
                    "The system controller is currently implemented for Linux only.".into(),
                );
            }
        }
        ["serve-network", options @ ..]
            if matches!(
                options,
                [] | ["--lab"] | ["--allow-uid", _] | ["--lab", "--allow-uid", _]
            ) =>
        {
            #[cfg(target_os = "linux")]
            {
                use mastervpn_service::wireguard::Deployment;
                let deployment = if options.first() == Some(&"--lab") {
                    Deployment::Lab
                } else {
                    Deployment::System
                };
                let allowed_uid = match options {
                    [.., "--allow-uid", uid] => Some(uid.parse()?),
                    _ => None,
                };
                runtime()?.block_on(mastervpn_service::linux::serve_network(
                    allowed_uid,
                    deployment,
                ))?;
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = options;
                return Err("The networking controller requires Linux.".into());
            }
        }
        ["serve-lab", "--allow-uid", uid] => {
            #[cfg(target_os = "linux")]
            runtime()?.block_on(mastervpn_service::linux::serve_lab(uid.parse()?))?;
            #[cfg(not(target_os = "linux"))]
            {
                let _ = uid;
                return Err("The isolated controller experiment requires Linux.".into());
            }
        }
        // UNVERIFIED Windows entry point; see docs/windows.md. Started by the
        // Service Control Manager, never interactively.
        #[cfg(windows)]
        ["windows-service"] => mastervpn_service::windows::service::run_dispatcher()?,
        // UNVERIFIED: releases MasterVPN's retained traffic filters. For the
        // uninstaller, which adds the option, and administrators; needs an
        // elevated prompt.
        #[cfg(windows)]
        ["windows-restore-networking", options @ ..] if matches!(options, [] | ["--uninstall"]) => {
            use mastervpn_service::windows::{Reason, restore_networking};
            restore_networking(if options.is_empty() {
                Reason::Recovery
            } else {
                Reason::Uninstall
            })?;
            println!("MasterVPN traffic protection was released.");
        }
        // UNVERIFIED macOS entry points; see docs/macos.md. The daemon is
        // started by launchd; "restore" is for administrators and the uninstaller.
        #[cfg(target_os = "macos")]
        ["macos-service"] => mastervpn_service::macos::service::run()?,
        #[cfg(target_os = "macos")]
        ["macos-restore-networking"] => {
            mastervpn_service::macos::service::restore_networking()?;
            println!("MasterVPN traffic protection was released.");
        }
        // For the installer: 0 idle, 1 a session holds networking, 2 unknown.
        #[cfg(target_os = "macos")]
        ["macos-session-active"] => match mastervpn_service::macos::service::session_active() {
            Ok(false) => {}
            Ok(true) => std::process::exit(1),
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(2);
            }
        },
        ["lockdown", "on" | "off", options @ ..] if matches!(options, [] | ["--allow-lan"]) => {
            let enabled = args[1] == "on";
            let status = runtime()?.block_on(mastervpn_ipc::client::request(
                mastervpn_ipc::Command::SetLockdown {
                    enabled,
                    allow_lan: !options.is_empty(),
                },
            ));
            match status {
                Ok(status) => println!("{}", serde_json::to_string_pretty(&status.lockdown)?),
                // No controller to ask: an administrator turns it off directly.
                #[cfg(target_os = "linux")]
                Err(mastervpn_ipc::client::ClientError::NotRunning) if !enabled => {
                    mastervpn_service::linux::require_root()?;
                    runtime()?.block_on(mastervpn_service::wireguard::lockdown::turn_off(
                        std::path::Path::new(mastervpn_service::lockdown::STATE_DIRECTORY),
                    ))?;
                    println!("Blocking traffic without VPN is off.");
                }
                Err(error) => return Err(error.into()),
            }
        }
        // For an administrator at a root terminal.
        #[cfg(target_os = "linux")]
        ["restore-host-network"] => {
            use mastervpn_ipc::{HostNetworkRequest, client};
            mastervpn_service::linux::require_root()?;
            let request = HostNetworkRequest::RestoreOriginal {};
            let missing = match runtime()?.block_on(client::host_network(request)) {
                Ok(state) => state.not_restored,
                Err(client::ClientError::NotRunning) => {
                    runtime()?.block_on(mastervpn_service::linux::restore_host_network())?
                }
                Err(error) => return Err(error.into()),
            };
            if missing.is_empty() {
                println!("The connections' original settings were restored.");
            } else {
                println!("The original settings were restored except for the connections below.");
                for name in missing {
                    println!("Not restored: {name}");
                }
            }
        }
        // For package removal.
        #[cfg(target_os = "linux")]
        ["restore-host-network", "--unkept"] => {
            runtime()?.block_on(mastervpn_service::linux::revert_unkept_host_change())?;
            println!("The network change that was not kept was reverted.");
        }
        ["lockdown", "pause", seconds] => {
            let seconds: u32 = seconds
                .parse()
                .map_err(|_| "Give the pause in whole seconds, at most 300.")?;
            let status = runtime()?.block_on(mastervpn_ipc::client::request(
                mastervpn_ipc::Command::PauseLockdown { seconds },
            ))?;
            println!("{}", serde_json::to_string_pretty(&status.lockdown)?);
        }
        // For mastervpn-lockdown.service, before any network is up.
        #[cfg(target_os = "linux")]
        ["lockdown", "restore"] => {
            mastervpn_service::linux::require_root()?;
            if runtime()?.block_on(mastervpn_service::wireguard::lockdown::restore(
                std::path::Path::new(mastervpn_service::lockdown::STATE_DIRECTORY),
            ))? {
                println!("Blocking traffic without VPN.");
            }
        }
        // For package removal: the controller is already stopped.
        #[cfg(target_os = "linux")]
        ["lockdown", "off", "--offline"] => {
            mastervpn_service::linux::require_root()?;
            runtime()?.block_on(mastervpn_service::wireguard::lockdown::turn_off(
                std::path::Path::new(mastervpn_service::lockdown::STATE_DIRECTORY),
            ))?;
        }
        ["--help"] | ["-h"] => println!(
            "mastervpn-service --build-info\nmastervpn-service doctor\nmastervpn-service status\nmastervpn-service logs [--follow]\nmastervpn-service connect --profile-id <uuid> --revision <number> [--destination <network>]... [--tunnel-name <pattern>]... [--direct-name <pattern>]... [--split-dns] [--block-app-dns] < profile.conf\nmastervpn-service connect-openvpn --profile-id <uuid> --revision <number> < private-input.json\nmastervpn-service connect-remote-access --profile-id <uuid> --revision <number> < private-input.json\nmastervpn-service authentication --session <uuid>\nmastervpn-service answer-authentication --session <uuid> --challenge <id> < response\nmastervpn-service disconnect --session <uuid>\nmastervpn-service lockdown on [--allow-lan]\nmastervpn-service lockdown off\nmastervpn-service lockdown pause <seconds>\nmastervpn-service restore-host-network\nmastervpn-service serve --allow-uid <ordinary-user-uid>\nmastervpn-service serve-network [--lab] [--allow-uid <ordinary-user-uid>]\nmastervpn-service serve-lab --allow-uid <ordinary-test-uid>\nmastervpn-service wireguard-lab [--retry] < isolated-test-profile.conf\nmastervpn-service wireguard-lab --recover\nmastervpn-service openvpn-transport-lab --recover --owner <ordinary-test-uid>\nmastervpn-service wireguard-session-lab --owner <ordinary-test-uid> < isolated-test-profile.conf\n\nNormal serve is read-only. serve-network changes this computer's real devices, routes, DNS and firewall for connections that authorized users request: without --allow-uid, polkit action app.mastervpn.network-control decides (by default, users at the active local session), and any authorized user may disconnect a shared session; --lab restricts it to isolated namespaces. The lab entry points change devices, routes, DNS, and firewall rules only inside isolated namespaces; use the disposable-VM test script. WireGuard serve-lab and the separately linked OpenVPN --serve lab accept connection commands from their selected ordinary UID. Connect reads the secret profile from stdin. --retry accepts two SIGUSR1 signals: retain protection, then rebuild the tunnel. --recover explicitly releases journaled protection. lockdown blocks all traffic outside a connected session until turned off, across restarts; pause lets traffic through for at most 300 seconds (0 blocks again); with no controller running, lockdown off run as root removes it directly on Linux. restore-host-network, run as root on Linux, puts back the connection settings from before the first edit."
        ),
        _ => {
            return Err(
                "Use doctor, status, serve --allow-uid <ordinary-user-uid>, or wireguard-lab. See --help.".into(),
            );
        }
    }
    Ok(())
}

/// Prints the controller's log; `follow` keeps printing new records.
async fn print_logs(follow: bool) -> Result<(), Box<dyn Error>> {
    let mut after = None;
    loop {
        let batch = mastervpn_ipc::client::logs(after).await?;
        if batch.missed && after.is_some() {
            println!("… older records were dropped before they could be read …");
        }
        for record in &batch.records {
            println!(
                "{} {:<5} {}: {}",
                mastervpn_service::logging::utc_time(record.unix_millis.parse().unwrap_or(0)),
                record.level.label(),
                record.source,
                record.message
            );
        }
        after = batch.next.parse().ok();
        if batch.more {
            continue;
        }
        if !follow {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
}

fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

fn network_protocols() -> Vec<&'static str> {
    let mut protocols = Vec::new();
    if cfg!(target_os = "linux") {
        protocols.push("WireGuard");
    }
    if cfg!(any(windows, target_os = "macos")) {
        protocols.push("WireGuard");
    }
    // Windows loads the engine at run time, like wireguard.dll; Status
    // reports whether it loaded.
    if cfg!(any(
        all(target_os = "linux", feature = "openvpn-native"),
        windows
    )) {
        protocols.push("OpenVPN");
    }
    protocols
}

fn maintenance_protocol() -> u32 {
    #[cfg(target_os = "linux")]
    {
        mastervpn_service::linux::MAINTENANCE_PROTOCOL
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// `connect`'s optional routing and DNS choices, as the desktop sends them.
#[allow(clippy::type_complexity)]
fn connect_options(
    options: &[&str],
) -> Result<
    (
        Option<Vec<String>>,
        Option<mastervpn_core::model::DnsChoice>,
        Option<mastervpn_ipc::DomainSelection>,
    ),
    Box<dyn Error>,
> {
    let mut destinations: Option<Vec<String>> = None;
    let mut dns: Option<mastervpn_core::model::DnsChoice> = None;
    let mut domains: Option<mastervpn_ipc::DomainSelection> = None;
    let mut rest = options.iter();
    while let Some(option) = rest.next() {
        let mut value = || {
            rest.next()
                .map(|value| (*value).to_owned())
                .ok_or_else(|| format!("{option} needs a value."))
        };
        match *option {
            "--destination" => destinations.get_or_insert_default().push(value()?),
            "--tunnel-name" => domains.get_or_insert_default().tunnel.push(value()?),
            "--direct-name" => domains.get_or_insert_default().direct.push(value()?),
            "--split-dns" => dns.get_or_insert_default().split = true,
            "--block-app-dns" => dns.get_or_insert_default().block_app_dns = true,
            _ => return Err(format!("Unknown option {option}.").into()),
        }
    }
    Ok((destinations, dns, domains))
}
