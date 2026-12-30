//! Opt-in host-policy integration, linked to the ordinary native adapter.
use mastervpn_core::{connection::ProfileRef, openvpn::profile::OpenVpnProfile, policy::RoutePlan};
use mastervpn_service::{
    openvpn::{self, GuardedTransport},
    wireguard::EngineError,
};
use serde::Deserialize;
use std::{
    error::Error,
    io::Read,
    time::{Duration, SystemTime},
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Input {
    profile: Zeroizing<String>,
    destinations: Vec<String>,
    #[serde(default)]
    remote: usize,
    #[serde(default)]
    username: Zeroizing<String>,
    #[serde(default)]
    password: Zeroizing<String>,
    #[serde(default)]
    response: Zeroizing<String>,
    /// Domain rules; honoured only by `--session`.
    #[serde(default)]
    domains: Option<mastervpn_ipc::DomainSelection>,
    /// The next fields are honoured only by `--session`. Overrides `remote`:
    /// the profile's `remote-random` chooses.
    #[serde(default)]
    random_remote: bool,
    #[serde(default)]
    allow_proxy_basic: bool,
    #[serde(default)]
    proxy_username: Zeroizing<String>,
    #[serde(default)]
    proxy_password: Zeroizing<String>,
}
use mastervpn_service::openvpn::native;
use native::Native;

async fn run(args: &[String]) -> Result<(), Box<dyn Error>> {
    if args == ["--help"] {
        println!(
            "Usage: openvpn_guard_lab [--negotiate-tun | --hold-tunnel | --session] --owner UID --profile-id UUID --revision N\nRead bounded JSON profile/credentials, remote index and explicit destinations from stdin.\nQueues one socket approval after verified host protection, then joins and cleans up.\n--negotiate-tun continues to one negotiated TUN approval with verified addresses, routes and DNS.\n--hold-tunnel keeps verifying negotiated policy for up to two minutes, until SIGINT or failure.\n--session runs the shared lifecycle executor with guarded retries and snapshots for up to two minutes; SIGINT/SIGTERM disconnect. Static challenge responses are single-use and disable retries; dynamic server challenges are unsupported.\nAuthenticated controller: openvpn_guard_lab --serve --owner UID (no stdin input)\nRecovery: openvpn_guard_lab --recover --owner UID\nRequires root in isolated network/mount namespaces on a disposable VM. Live qualification remains pending."
        );
        return Ok(());
    }
    openvpn::require_isolation()?;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    if let ["--serve", "--owner", uid] = args.as_slice() {
        return openvpn::serve_lab(uid.parse()?, Native::configured).await;
    }
    if let ["--recover", "--owner", uid] = args.as_slice() {
        openvpn::recover_lab(uid.parse()?).await?;
        println!("{{\"event\":\"protection-released\"}}");
        return Ok(());
    }
    let (negotiate_tun, hold_tunnel, session, args) = match args.as_slice() {
        ["--negotiate-tun", rest @ ..] => (true, false, false, rest),
        ["--hold-tunnel", rest @ ..] => (true, true, false, rest),
        ["--session", rest @ ..] => (false, false, true, rest),
        rest => (false, false, false, rest),
    };
    let ["--owner", uid, "--profile-id", id, "--revision", revision] = args else {
        return Err("Invalid arguments. See --help.".into());
    };
    let owner: u32 = uid.parse()?;
    let profile_ref = ProfileRef::new(id, revision.parse()?)?;
    let mut source = Zeroizing::new(String::new());
    std::io::stdin()
        .lock()
        .take(1_048_577)
        .read_to_string(&mut source)?;
    if source.len() > 1_048_576 {
        return Err("Lab input exceeds 1 MiB.".into());
    }
    let mut input: Input = serde_json::from_str(&source).map_err(|_| "Invalid lab JSON input.")?;
    drop(source);
    if session {
        let config = openvpn::Configuration::parse(mastervpn_ipc::OpenVpnInput {
            dns: None,
            source: input.profile,
            remote: if input.random_remote {
                None
            } else {
                Some(input.remote.try_into()?)
            },
            allow_bootstrap_dns: false,
            allow_legacy_crypto: false,
            destinations: input.destinations,
            allow_lan: false,
            allow_incoming: false,
            other_vpns: Vec::new(),
            app_rules: None,
            apps: Vec::new(),
            username: input.username,
            password: input.password,
            response: input.response,
            domains: input.domains,
            allow_proxy_basic: input.allow_proxy_basic,
            web_sign_in: None,
            proxy_username: input.proxy_username,
            proxy_password: input.proxy_password,
        })?;
        return openvpn::run_session_lab(owner, profile_ref, config, Native::configured).await;
    }
    let profile = OpenVpnProfile::parse(std::mem::take(&mut input.profile))?;
    profile.validate_at(SystemTime::now())?;
    let target = profile
        .remotes()
        .get(input.remote)
        .and_then(|remote| remote.numeric_target())
        .ok_or("Select a numeric remote from the profile.")?;
    if input.destinations.is_empty()
        || input.destinations.len() > mastervpn_core::policy::MAX_DESTINATIONS
    {
        return Err("Choose one to 256 destination networks.".into());
    }
    let destinations = input
        .destinations
        .iter()
        .map(|value| value.parse())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "Invalid destination network.")?;
    let routes = RoutePlan::from_destinations(&destinations)?;
    let pinned = target.to_abi();
    let engine = Native::new(
        &profile,
        &pinned,
        &input.username,
        &input.password,
        &input.response,
        true,
    )?;
    drop(input);
    drop(profile);
    let (cancel, cancellation) = tokio::sync::watch::channel(false);
    let notification = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = cancel.send(true);
        }
    });
    let result = async {
        let mut host =
            GuardedTransport::begin_lab(engine, owner, &profile_ref, target, routes, cancellation)
                .await?;
        let mut deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let mut transport_reported = false;
        let mut established_reported = false;
        loop {
            let result = async {
                if host.approve_pending().await? {
                    if !transport_reported {
                        println!("{{\"event\":\"transport-approval-queued\"}}");
                        transport_reported = true;
                    }
                    if !negotiate_tun {
                        return Ok(true);
                    }
                }
                if negotiate_tun && host.approve_tunnel().await? {
                    println!("{{\"event\":\"tun-approval-queued\"}}");
                    if !hold_tunnel {
                        return Ok(true);
                    }
                    deadline = tokio::time::Instant::now() + Duration::from_secs(120);
                }
                if hold_tunnel && host.observe().await?.connected() && !established_reported {
                    println!("{{\"event\":\"tunnel-established\"}}");
                    established_reported = true;
                }
                Ok(false)
            }
            .await;
            match result {
                Ok(true) => break,
                Ok(false) => {}
                Err(EngineError::Cancelled) => {
                    host.finish().await?;
                    println!("{{\"event\":\"protection-released\"}}");
                    return if hold_tunnel {
                        Ok(())
                    } else {
                        Err(EngineError::Cancelled)
                    };
                }
                Err(error) => return Err(error),
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(EngineError::Timeout);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        host.finish().await?;
        println!("{{\"event\":\"protection-released\"}}");
        Ok::<(), EngineError>(())
    }
    .await;
    notification.abort();
    result.map_err(Into::into)
}
fn main() -> std::process::ExitCode {
    let result = (|| -> Result<(), Box<dyn Error>> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(run(&std::env::args().skip(1).collect::<Vec<_>>()))
    })();
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}
