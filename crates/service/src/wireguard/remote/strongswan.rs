//! A private charon-systemd per session, driven over VICI: IKEv2 on a
//! route-based xfrm link, and L2TP's IKEv1 transport-mode SA.
use super::{
    Configuration, EngineError, FailureCode, Report, Session,
    helpers::{self, HOOK, Helper},
};
pub(super) use crate::strongswan_vici::classify;
use crate::strongswan_vici::{Vici, ViciFailure};
use crate::wireguard::{backend::trusted_program, journal::ChildRecord};
use mastervpn_core::remote_access::{
    Ikev2Auth, RemoteAccessProfile, RemoteProtocol, pem::KeyKind, vici::Message,
};
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

impl From<ViciFailure> for EngineError {
    fn from(failure: ViciFailure) -> Self {
        match failure {
            ViciFailure::NotRunning => Self::NotRunning,
            ViciFailure::Encode => Self::InvalidConfiguration,
        }
    }
}

const CONNECTION: &str = "mvpn";
const SYSTEM_CAS: &str = "/etc/ssl/certs/ca-certificates.crt";
/// Plugins charon loads, instead of its build's list. Missing ones are
/// skipped; the ones marked `!` are required. `resolve` is never loaded: it
/// would rewrite the system's resolver configuration.
const PLUGINS: &str = "random nonce aes des sha1 sha2 md4 md5 hmac gcm chapoly \
    curve25519 x509 revocation constraints pubkey pkcs1 pkcs8 pem openssl \
    gmp kdf xcbc cmac kernel-netlink! socket-default! vici! updown! \
    eap-identity eap-mschapv2";

pub(super) const CHARON: &[&str] = &["/usr/sbin/charon-systemd", "/usr/lib/ipsec/charon-systemd"];
/// The EAP plugins IKEv2's username sign-in needs; Debian and Ubuntu ship
/// them apart from charon.
pub(super) const EAP_MSCHAPV2: &[&str] = &["/usr/lib/ipsec/plugins/libstrongswan-eap-mschapv2.so"];
pub(super) const EAP_IDENTITY: &[&str] = &["/usr/lib/ipsec/plugins/libstrongswan-eap-identity.so"];

pub(super) fn charon() -> Result<PathBuf, EngineError> {
    trusted_program(CHARON)
}

/// strongswan.conf for one session: its own VICI socket, no routes or
/// virtual addresses of its own, random local ports so a system strongSwan
/// can run alongside, and its sockets marked to leave the tunnel.
pub(super) fn configuration(dir: &Path, mark: u32) -> String {
    let dir = dir.display();
    format!(
        "charon-systemd {{
  load = {PLUGINS}
  port = 0
  port_nat_t = 0
  install_routes = no
  install_virtual_ip = no
  routing_table = 0
  retransmit_tries = 3
  retransmit_timeout = 2.0
  close_ike_on_child_failure = yes
  plugins {{
    vici {{
      socket = unix://{dir}/charon.vici
    }}
    socket-default {{
      fwmark = {mark}
    }}
    kernel-netlink {{
      fwmark = !{mark}
    }}
    updown {{
      dns_handler = yes
    }}
  }}
}}
"
    )
}

/// What `load-conn` defines, credentials aside.
pub(super) fn connection(
    profile: &RemoteAccessProfile,
    server: IpAddr,
    session: &Session<'_>,
    username: &str,
) -> Message {
    let (ike, esp) = profile.proposals();
    let mark = session.mark.to_string();
    let common = |message: Message| {
        message
            .list("remote_addrs", [server.to_string()])
            .list("proposals", ike.iter())
            .text("encap", "yes")
            .text("mobike", "no")
            .text("dpd_delay", "10s")
            .text("keyingtries", "1")
            .text("unique", "never")
    };
    let child = |message: Message| {
        message
            .list("esp_proposals", esp.iter())
            .text("reqid", &mark)
            .text("set_mark_out", &mark)
            .text("start_action", "none")
            .text("dpd_action", "clear")
            .text("close_action", "none")
            .text("rekey_time", "1h")
            .text("life_time", "66m")
    };
    let conn = match profile.protocol() {
        RemoteProtocol::Ikev2 => {
            let ikev2 = profile.ikev2().expect("checked at parse");
            let local_id = ikev2
                .local_id
                .clone()
                .unwrap_or_else(|| username.to_owned());
            let local = match ikev2.auth {
                Ikev2Auth::EapMschapv2 => Message::new()
                    .text("auth", "eap-mschapv2")
                    .text("id", &local_id)
                    .text("eap_id", username),
                Ikev2Auth::Certificate => {
                    let mut local = Message::new().text("auth", "pubkey");
                    if let Some(certificate) = profile.client_certificate() {
                        local = local.list("certs", [certificate]);
                    }
                    match &ikev2.local_id {
                        Some(id) => local.text("id", id),
                        None => local,
                    }
                }
                Ikev2Auth::Psk => {
                    let local = Message::new().text("auth", "psk");
                    match &ikev2.local_id {
                        Some(id) => local.text("id", id),
                        None => local,
                    }
                }
            };
            let mut remote = Message::new()
                .text(
                    "auth",
                    if ikev2.auth == Ikev2Auth::Psk {
                        "psk"
                    } else {
                        "pubkey"
                    },
                )
                .text("id", profile.remote_identity());
            if ikev2.auth != Ikev2Auth::Psk {
                remote = remote.text("revocation", "relaxed");
                if !profile.ca_certificates().is_empty() {
                    // Only the profile's authorities vouch for this server.
                    remote = remote.list(
                        "cacerts",
                        profile.ca_certificates().iter().map(Vec::as_slice),
                    );
                }
            }
            let children = Message::new().section(
                CONNECTION,
                child(
                    Message::new()
                        .list("local_ts", ["dynamic"])
                        .list("remote_ts", ["0.0.0.0/0", "::/0"])
                        .text("mode", "tunnel")
                        .text("if_id_in", &mark)
                        .text("if_id_out", &mark)
                        .text("updown", format!("{HOOK} {}", session.dir.display())),
                ),
            );
            common(Message::new())
                .text("version", "2")
                .list("vips", ["0.0.0.0", "::"])
                .text("fragmentation", "yes")
                .text("rekey_time", "4h")
                .section("local-1", local)
                .section("remote-1", remote)
                .section("children", children)
        }
        // The others have no IPsec; `credentials` refuses them.
        RemoteProtocol::L2tp | RemoteProtocol::Pptp | RemoteProtocol::Sstp => {
            let children = Message::new().section(
                CONNECTION,
                child(
                    Message::new()
                        .list("local_ts", ["dynamic[udp/1701]"])
                        .list("remote_ts", ["dynamic[udp/1701]"])
                        .text("mode", "transport"),
                ),
            );
            common(Message::new())
                .text("version", "1")
                .text("aggressive", "no")
                .text("rekey_time", "0")
                .text("reauth_time", "8h")
                .section("local-1", Message::new().text("auth", "psk"))
                .section("remote-1", Message::new().text("auth", "psk"))
                .section("children", children)
        }
    };
    Message::new().section(CONNECTION, conn)
}

/// The secrets and certificates to load before the connection, in order.
fn credentials(
    profile: &RemoteAccessProfile,
    username: &str,
    password: &str,
) -> Result<Vec<(&'static str, Message)>, EngineError> {
    let mut requests = Vec::new();
    let shared = |kind: &str, data: &str, owners: Option<&str>| {
        let message = Message::new()
            .text("type", kind)
            .bytes("data", data.as_bytes());
        match owners {
            Some(owner) => message.list("owners", [owner]),
            None => message,
        }
    };
    match profile.protocol() {
        RemoteProtocol::Ikev2 => {
            let ikev2 = profile.ikev2().expect("checked at parse");
            if ikev2.auth != Ikev2Auth::Psk && profile.ca_certificates().is_empty() {
                // No authority of its own: the system's trusted ones vouch.
                for der in system_authorities()? {
                    requests.push((
                        "load-cert",
                        Message::new()
                            .text("type", "X509")
                            .text("flag", "CA")
                            .bytes("data", &der),
                    ));
                }
            }
            match ikev2.auth {
                Ikev2Auth::EapMschapv2 => {
                    requests.push(("load-shared", shared("EAP", password, Some(username))));
                }
                Ikev2Auth::Certificate => {
                    let key = profile
                        .client_key()
                        .ok_or(EngineError::InvalidConfiguration)?;
                    let kind = match key.kind {
                        KeyKind::Pkcs8 => "any",
                        KeyKind::Rsa => "rsa",
                        KeyKind::Ec => "ecdsa",
                    };
                    requests.push((
                        "load-key",
                        Message::new().text("type", kind).bytes("data", &key.der),
                    ));
                }
                Ikev2Auth::Psk => {
                    let psk = ikev2
                        .psk
                        .as_ref()
                        .ok_or(EngineError::InvalidConfiguration)?;
                    requests.push(("load-shared", shared("IKE", psk, None)));
                }
            }
        }
        RemoteProtocol::L2tp => {
            let psk = profile
                .l2tp_psk()
                .ok_or(EngineError::InvalidConfiguration)?;
            requests.push(("load-shared", shared("IKE", psk, None)));
        }
        RemoteProtocol::Pptp | RemoteProtocol::Sstp => {
            return Err(EngineError::InvalidConfiguration);
        }
    }
    Ok(requests)
}

/// The DER of every certificate in the system's bundle.
fn system_authorities() -> Result<Vec<Vec<u8>>, EngineError> {
    use base64::Engine as _;
    let text = std::fs::read_to_string(SYSTEM_CAS).map_err(|_| EngineError::HelperUnavailable)?;
    let mut authorities = Vec::new();
    let mut body: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            body = Some(String::new());
        } else if line == "-----END CERTIFICATE-----" {
            if let Some(encoded) = body.take()
                && let Ok(der) = base64::engine::general_purpose::STANDARD.decode(encoded)
            {
                authorities.push(der);
            }
        } else if let Some(encoded) = &mut body {
            encoded.push_str(line);
        }
        if authorities.len() > 1024 {
            break;
        }
    }
    if authorities.is_empty() {
        return Err(EngineError::HelperUnavailable);
    }
    Ok(authorities)
}

/// charon for one session, with its connection loaded and initiated in the
/// background.
pub(super) struct Charon {
    profile: RemoteAccessProfile,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
    helper: Option<Helper>,
    initiated: Option<oneshot::Receiver<Result<(), FailureCode>>>,
    established: bool,
}

impl Charon {
    pub fn new(config: &Configuration) -> Result<Self, EngineError> {
        charon()?;
        if config.protocol() == RemoteProtocol::Ikev2 {
            trusted_program(&[HOOK])?;
        }
        Ok(Self {
            profile: RemoteAccessProfile::parse_with(
                config.profile.source().clone(),
                !config.profile.legacy_algorithms().is_empty(),
            )
            .map_err(|_| EngineError::InvalidConfiguration)?,
            username: config.username.clone(),
            password: config.password.clone(),
            helper: None,
            initiated: None,
            established: false,
        })
    }

    pub async fn start(&mut self, session: &Session<'_>) -> Result<ChildRecord, EngineError> {
        let conf = helpers::write_private(
            session.dir,
            "strongswan.conf",
            configuration(session.dir, session.mark).as_bytes(),
        )?;
        let helper = helpers::spawn(
            &charon()?,
            &[],
            &[("STRONGSWAN_CONF", conf.as_os_str())],
            true,
        )?;
        let record = helper.record;
        self.helper = Some(helper);
        let socket = session.dir.join("charon.vici");
        let mut vici = Vici::connect(&socket, Duration::from_secs(10)).await?;
        for (command, message) in credentials(&self.profile, &self.username, &self.password)? {
            let answer = vici.request(command, &message, |_, _| {}).await?;
            if !answer.succeeded() {
                crate::log_error!("engine", "charon refused the session's credentials.");
                return Err(EngineError::RemoteFailure(
                    FailureCode::UnsupportedConfiguration,
                ));
            }
        }
        let server = session.server;
        let answer = vici
            .request(
                "load-conn",
                &connection(&self.profile, server, session, &self.username),
                |_, _| {},
            )
            .await?;
        if !answer.succeeded() {
            crate::log_error!(
                "engine",
                "charon refused the connection: {}",
                answer.str("errmsg").unwrap_or_default()
            );
            return Err(EngineError::RemoteFailure(
                FailureCode::UnsupportedConfiguration,
            ));
        }
        vici.register("control-log").await?;
        let (sender, receiver) = oneshot::channel();
        self.initiated = Some(receiver);
        tokio::spawn(async move {
            let mut log = Vec::new();
            let request = Message::new()
                .text("child", CONNECTION)
                .text("ike", CONNECTION)
                .text("timeout", "40000")
                .text("loglevel", "1");
            let answer = vici
                .request("initiate", &request, |name, event| {
                    if name == "control-log"
                        && let Some(line) = event.str("msg")
                        && log.len() < 256
                    {
                        log.push(line.to_owned());
                    }
                })
                .await;
            let result = match answer {
                Ok(answer) if answer.succeeded() => Ok(()),
                Ok(_) => {
                    for line in log.iter().rev().take(4) {
                        crate::log_warn!("engine", "charon: {line}");
                    }
                    Err(classify(&log))
                }
                Err(_) => Err(FailureCode::EngineFailed),
            };
            let _ = sender.send(result);
        });
        Ok(record)
    }

    /// `Ok(true)` once the SA is up. An exit of charon is the end of it.
    pub fn poll(&mut self) -> Result<bool, EngineError> {
        if self
            .helper
            .as_mut()
            .ok_or(EngineError::NotRunning)?
            .exited()
            .is_some()
        {
            return Err(EngineError::RemoteFailure(if self.established {
                FailureCode::Transport
            } else {
                FailureCode::EngineFailed
            }));
        }
        if self.established {
            return Ok(true);
        }
        let Some(receiver) = &mut self.initiated else {
            return Err(EngineError::NotRunning);
        };
        match receiver.try_recv() {
            Ok(Ok(())) => {
                self.established = true;
                self.initiated = None;
                Ok(true)
            }
            Ok(Err(code)) => Err(EngineError::RemoteFailure(code)),
            Err(oneshot::error::TryRecvError::Empty) => Ok(false),
            Err(oneshot::error::TryRecvError::Closed) => {
                Err(EngineError::RemoteFailure(FailureCode::EngineFailed))
            }
        }
    }

    /// charon deletes its SAs and policies on SIGTERM.
    pub async fn stop(&mut self) {
        self.initiated = None;
        if let Some(helper) = &mut self.helper {
            helper.stop(Duration::from_secs(5)).await;
        }
    }
}

/// IKEv2: charon alone; the hook reports the virtual addresses and DNS.
pub(in crate::wireguard) struct Ikev2 {
    charon: Charon,
    dir: Option<PathBuf>,
    up: bool,
}

impl Ikev2 {
    pub fn new(config: &Configuration) -> Result<Self, EngineError> {
        Ok(Self {
            charon: Charon::new(config)?,
            dir: None,
            up: false,
        })
    }

    pub async fn start(&mut self, session: &Session<'_>) -> Result<Vec<ChildRecord>, EngineError> {
        self.dir = Some(session.dir.to_path_buf());
        Ok(vec![self.charon.start(session).await?])
    }

    pub async fn poll(&mut self) -> Result<Option<Report>, EngineError> {
        if !self.charon.poll()? {
            return Ok(None);
        }
        let dir = self.dir.as_deref().ok_or(EngineError::NotRunning)?;
        if helpers::read_report(dir, "down")?.is_some() {
            return Err(EngineError::RemoteFailure(FailureCode::Transport));
        }
        let report = helpers::read_report(dir, "up")?;
        if report.is_none() && self.up {
            return Err(EngineError::RemoteFailure(FailureCode::Transport));
        }
        self.up |= report.is_some();
        Ok(report)
    }

    pub async fn stop(&mut self) {
        self.charon.stop().await;
    }
}
