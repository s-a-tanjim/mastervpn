use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

// A 256 KiB profile can expand sixfold when JSON uses Unicode escapes.
pub const MAX_MESSAGE_BYTES: usize = 2 * 1024 * 1024;
/// A request where only Status is answered.
pub const MAX_STATUS_BYTES: usize = 16 * 1024;
/// Every reply but `Command::Logs`. What a server, a network or other
/// software can put into Status is bounded in the controller, whose tests
/// hold the largest one against this.
pub const MAX_REPLY_BYTES: usize = 128 * 1024;
/// A reply to `Command::Logs`; the controller keeps each batch under
/// `mastervpn_core::logs::BATCH_BYTES`.
pub const MAX_LOG_BYTES: usize = 256 * 1024;

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("The controller connection was interrupted.")]
    Io(#[from] std::io::Error),
    #[error("The controller message exceeds the size limit.")]
    TooLarge,
    #[error("The controller message is malformed.")]
    Malformed,
}

pub fn checked_length(header: [u8; 4]) -> Result<usize, FrameError> {
    match u32::from_be_bytes(header) as usize {
        0 => Err(FrameError::Malformed),
        n if n > MAX_MESSAGE_BYTES => Err(FrameError::TooLarge),
        n => Ok(n),
    }
}

/// A message without the length before it, where the system carries whole
/// messages (iOS). [`decode`] reads it.
pub fn encode_body<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>, FrameError> {
    let body = Zeroizing::new(serde_json::to_vec(value).map_err(|_| FrameError::Malformed)?);
    if body.is_empty() || body.len() > MAX_MESSAGE_BYTES {
        return Err(FrameError::TooLarge);
    }
    Ok(body)
}

pub fn encode<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>, FrameError> {
    let body = encode_body(value)?;
    let mut message = Zeroizing::new(Vec::with_capacity(4 + body.len()));
    message.extend_from_slice(&(body.len() as u32).to_be_bytes());
    message.extend_from_slice(&body);
    Ok(message)
}

pub fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, FrameError> {
    if body.len() > MAX_MESSAGE_BYTES {
        return Err(FrameError::TooLarge);
    }
    serde_json::from_slice(body).map_err(|_| FrameError::Malformed)
}

pub async fn read<T: DeserializeOwned>(
    stream: &mut (impl AsyncRead + Unpin),
) -> Result<T, FrameError> {
    read_bounded(stream, MAX_MESSAGE_BYTES).await
}

pub async fn read_bounded<T: DeserializeOwned>(
    stream: &mut (impl AsyncRead + Unpin),
    limit: usize,
) -> Result<T, FrameError> {
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    // Validate the declared length before allocating or waiting for its body.
    let length = checked_length(header)?;
    if length > limit {
        return Err(FrameError::TooLarge);
    }
    let mut body = Zeroizing::new(vec![0; length]);
    stream.read_exact(&mut body).await?;
    decode(&body)
}

pub async fn write<T: Serialize>(
    stream: &mut (impl AsyncWrite + Unpin),
    value: &T,
) -> Result<(), FrameError> {
    stream.write_all(&encode(value)?).await?;
    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PROTOCOL_VERSION, Request};

    #[tokio::test]
    async fn authentication_frames_are_private_bounded_and_strict() {
        let prompt = mastervpn_core::model::AuthenticationPrompt {
            session_id: "5be67ac8-94ea-4adf-ade0-86165d7a0c2e".into(),
            challenge_id: "b770e411-ef81-4768-9108-c76a1a16232c".into(),
            prompt: "\"".repeat(1024).into(),
            echo: true,
            response_required: false,
            expires_in_millis: 120_000,
        };
        let value = crate::Response {
            protocol_version: PROTOCOL_VERSION,
            request_id: 22,
            result: Ok(crate::Reply::Authentication(prompt)),
        };
        let frame = encode(&value).unwrap();
        assert!(frame.len() < MAX_STATUS_BYTES);
        let decoded: crate::Response = read_bounded(&mut frame.as_slice(), MAX_STATUS_BYTES)
            .await
            .unwrap();
        let crate::Reply::Authentication(prompt) = decoded.result.unwrap() else {
            panic!("wrong reply")
        };
        assert_eq!(prompt.prompt.len(), 1024);
        let mut request = serde_json::json!({"protocolVersion": PROTOCOL_VERSION, "requestId": 22, "command": {
            "type": "answerAuthentication", "sessionId": prompt.session_id,
            "challengeId": prompt.challenge_id, "response": "\t".repeat(4096)
        }});
        let encoded = encode(&request).unwrap();
        let decoded: Request = read(&mut encoded.as_slice()).await.unwrap();
        let crate::Command::AnswerAuthentication { response, .. } = decoded.command else {
            panic!("wrong command")
        };
        assert_eq!(response.len(), 4096);
        for field in ["cookie", "uid", "profile", "expiresInMillis"] {
            request["command"][field] = "must be refused".into();
            assert!(decode::<Request>(&serde_json::to_vec(&request).unwrap()).is_err());
            request["command"].as_object_mut().unwrap().remove(field);
        }
        let mut reply = serde_json::to_value(&value).unwrap();
        reply["result"]["Ok"]["data"]["cookie"] = "must stay native".into();
        assert!(decode::<crate::Response>(&serde_json::to_vec(&reply).unwrap()).is_err());
        reply["result"]["Ok"]["data"]
            .as_object_mut()
            .unwrap()
            .remove("cookie");
        reply["result"]["Ok"]["type"] = "status".into();
        assert!(decode::<crate::Response>(&serde_json::to_vec(&reply).unwrap()).is_err());
    }

    #[tokio::test]
    async fn statistics_preserve_u64_precision_within_the_status_frame_limit() {
        use mastervpn_core::connection::model::{
            ConnectionHistory, ConnectionPhase, ConnectionSnapshot, ConnectionTransition,
            DirectTrafficStatistics, FailureCode, HandshakeStatistics, LatencyStatistics,
            ProtectionState, TrafficStatistics,
        };
        let statistics = TrafficStatistics {
            sequence: u64::MAX.to_string(),
            elapsed_millis: u64::MAX.to_string(),
            connected_millis: u64::MAX.to_string(),
            received_bytes: u64::MAX.to_string(),
            sent_bytes: "9007199254740993".into(),
            download_bytes_per_second: Some(u64::MAX.to_string()),
            upload_bytes_per_second: None,
            totals_complete: false,
            current: false,
            handshake: Some(HandshakeStatistics {
                handshaken_peers: 64,
                peer_count: 64,
                latest_unix_seconds: Some(u64::MAX.to_string()),
            }),
            latency: Some(LatencyStatistics {
                round_trip_micros: Some(u32::MAX),
            }),
            direct: Some(DirectTrafficStatistics {
                received_bytes: u64::MAX.to_string(),
                sent_bytes: u64::MAX.to_string(),
                download_bytes_per_second: Some(u64::MAX.to_string()),
                upload_bytes_per_second: Some(u64::MAX.to_string()),
                totals_complete: false,
            }),
        };
        let history = ConnectionHistory {
            truncated: true,
            events: (0..mastervpn_core::connection::MAX_TRANSITIONS)
                .map(|_| ConnectionTransition {
                    sequence: u64::MAX.to_string(),
                    elapsed_millis: u64::MAX.to_string(),
                    unix_millis: Some(u64::MAX.to_string()),
                    phase: ConnectionPhase::Disconnecting,
                    protection: ProtectionState::Enforcing,
                    cleanup_required: true,
                    retry_count: u32::MAX,
                    failure: Some(FailureCode::UnsupportedConfiguration),
                })
                .collect(),
        };
        let mut checks = mastervpn_core::readiness::host_checks();
        checks.retain(|check| check.id != "controller-startup");
        checks.push(mastervpn_core::readiness::check(
            "controller-startup",
            "Controller startup",
            mastervpn_core::model::CheckState::Blocked,
            "Controller startup is paused for maintenance. Wait for the package manager to finish. If installation was interrupted, ask an administrator to repair or reinstall the controller package.",
        ));
        let response = crate::Response {
            protocol_version: PROTOCOL_VERSION,
            request_id: 42,
            result: Ok(crate::Reply::Status(Box::new(crate::ControllerStatus {
                network_changes: 0,
                version: "test".into(),
                app_rules: None,
                tunnel_available: true,
                supported_protocols: vec![mastervpn_core::model::Protocol::WireGuard],
                unavailable_protocols: Vec::new(),
                supported_features: Vec::new(),
                checks,
                connection: ConnectionSnapshot {
                    routing: Some(mastervpn_core::connection::model::SessionRouting {
                        domains: None,
                        dns: None,
                        mode: mastervpn_core::model::RoutingMode::Split,
                        destination_count: 256,
                        local_networks_excluded: false,
                        incoming_allowed: false,
                        other_vpns: Vec::new(),
                    }),
                    history: history.clone(),
                    statistics: Some(statistics.clone()),
                    ..ConnectionSnapshot::default()
                },
                lockdown: Some(crate::LockdownStatus {
                    enabled: true,
                    allow_lan: true,
                    paused_seconds: Some(300),
                    enforced: true,
                    setting_lost: false,
                }),
            }))),
        };
        let encoded = encode(&response).unwrap();
        assert!(encoded.len() < MAX_STATUS_BYTES);
        let decoded: crate::Response = read_bounded(&mut encoded.as_slice(), MAX_STATUS_BYTES)
            .await
            .unwrap();
        let status = decoded.result.unwrap().into_status().unwrap();
        assert!(
            status
                .checks
                .iter()
                .any(|check| check.id == "controller-startup"
                    && check.state == mastervpn_core::model::CheckState::Blocked)
        );
        let connection = status.connection;
        assert_eq!(connection.statistics, Some(statistics));
        assert_eq!(connection.history, history);
        assert_eq!(connection.routing.unwrap().destination_count, 256);
    }

    #[tokio::test]
    async fn bounded_secret_profiles_round_trip_but_readonly_rejects_large_headers() {
        let source = "\0".repeat(mastervpn_core::config::MAX_PROFILE_BYTES);
        let request = Request {
            protocol_version: PROTOCOL_VERSION,
            request_id: 9,
            command: crate::Command::Connect {
                domains: None,
                dns: None,
                profile_id: "5be67ac8-94ea-4adf-ade0-86165d7a0c2e".into(),
                profile_revision: 2,
                source: Zeroizing::new(source.clone()),
                allow_bootstrap_dns: false,
                destinations: None,
                allow_lan: false,
                allow_incoming: false,
                other_vpns: Vec::new(),
                app_rules: None,
                apps: Vec::new(),
            },
        };
        let encoded = encode(&request).unwrap();
        assert!(encoded.len() > 6 * mastervpn_core::config::MAX_PROFILE_BYTES);
        let decoded: Request = read(&mut encoded.as_slice()).await.unwrap();
        match decoded.command {
            crate::Command::Connect {
                source: decoded,
                profile_revision,
                ..
            } => {
                assert_eq!(decoded.as_str(), source);
                assert_eq!(profile_revision, 2);
            }
            _ => panic!("wrong command"),
        }
        // No body is provided: the small transport rejects the declaration first.
        assert!(matches!(
            read_bounded::<Request>(&mut &encoded[..4], MAX_STATUS_BYTES).await,
            Err(FrameError::TooLarge)
        ));
        for body in [
            r#"{"protocolVersion":14,"requestId":1,"command":{"type":"connect","profileId":"id","profileRevision":1,"source":"secret","uid":1000}}"#,
            r#"{"protocolVersion":14,"requestId":1,"command":{"type":"disconnect","sessionId":"id","force":true}}"#,
        ] {
            assert!(decode::<Request>(body.as_bytes()).is_err());
        }
    }

    #[tokio::test]
    async fn round_trips_fragmented_messages_without_sockets() {
        let (mut writer, mut reader) = tokio::io::duplex(2);
        let writing = tokio::spawn(async move {
            write(&mut writer, &Request::status(42)).await.unwrap();
        });
        let request: Request = read(&mut reader).await.unwrap();
        writing.await.unwrap();
        assert_eq!(request.request_id, 42);
        assert_eq!(request.protocol_version, PROTOCOL_VERSION);
    }

    #[test]
    fn wireguard_destination_override_round_trips_and_rejects_wrong_types() {
        let base = serde_json::json!({"protocolVersion": PROTOCOL_VERSION, "requestId": 1,
            "command": {"type": "connect", "profileId": "id", "profileRevision": 1, "source": "private"}});
        let parsed: Request = serde_json::from_value(base.clone()).unwrap();
        assert!(matches!(
            parsed.command,
            crate::Command::Connect {
                destinations: None,
                ..
            }
        ));
        for selected in [
            serde_json::Value::Null,
            serde_json::json!(["10.8.0.0/24", "fd00::/64"]),
        ] {
            let mut value = base.clone();
            value["command"]["destinations"] = selected.clone();
            let parsed: Request = serde_json::from_value(value).unwrap();
            assert_eq!(
                serde_json::to_value(parsed).unwrap()["command"]["destinations"],
                selected
            );
        }
        for invalid in [
            serde_json::json!(true),
            serde_json::json!("10.8.0.0/24"),
            serde_json::json!([32]),
        ] {
            let mut value = base.clone();
            value["command"]["destinations"] = invalid;
            assert!(serde_json::from_value::<Request>(value).is_err());
        }
    }

    #[test]
    fn bootstrap_dns_permission_defaults_to_false_and_requires_a_boolean() {
        let value = serde_json::json!({ "protocolVersion": PROTOCOL_VERSION, "requestId": 1, "command": { "type": "connect", "profileId": "id", "profileRevision": 1, "source": "private" } });
        for approved in [None, Some(false), Some(true)] {
            let mut value = value.clone();
            if let Some(approved) = approved {
                value["command"]["allowBootstrapDns"] = approved.into();
            }
            let request: Request = serde_json::from_value(value).unwrap();
            assert!(
                matches!(request.command, crate::Command::Connect { allow_bootstrap_dns, .. } if allow_bootstrap_dns == approved.unwrap_or(false))
            );
        }
        let mut invalid = value;
        invalid["command"]["allowBootstrapDns"] = "true".into();
        assert!(serde_json::from_value::<Request>(invalid).is_err());
    }

    #[tokio::test]
    async fn openvpn_input_round_trips_with_strict_secret_and_policy_fields() {
        let value = Request {
            protocol_version: PROTOCOL_VERSION,
            request_id: 17,
            command: crate::Command::ConnectOpenVpn {
                profile_id: "5be67ac8-94ea-4adf-ade0-86165d7a0c2e".into(),
                profile_revision: 3,
                configuration: crate::OpenVpnInput {
                    domains: None,
                    dns: None,
                    source: "client\n<key>synthetic-private-key</key>".to_owned().into(),
                    remote: Some(2),
                    allow_bootstrap_dns: false,
                    allow_legacy_crypto: false,
                    destinations: vec!["10.0.0.0/8".into(), "fd00::/8".into()],
                    allow_lan: false,
                    allow_incoming: false,
                    other_vpns: Vec::new(),
                    app_rules: None,
                    apps: Vec::new(),
                    username: "synthetic-user".to_owned().into(),
                    password: "synthetic-password".to_owned().into(),
                    response: "synthetic-code".to_owned().into(),
                    allow_proxy_basic: false,
                    web_sign_in: None,
                    proxy_username: Default::default(),
                    proxy_password: Default::default(),
                },
            },
        };
        let encoded = encode(&value).unwrap();
        let decoded: Request = read(&mut encoded.as_slice()).await.unwrap();
        let crate::Command::ConnectOpenVpn {
            configuration,
            profile_revision,
            ..
        } = decoded.command
        else {
            panic!("wrong command")
        };
        assert_eq!(profile_revision, 3);
        assert_eq!(configuration.remote, Some(2));
        assert!(!configuration.allow_bootstrap_dns);
        assert_eq!(configuration.username.as_str(), "synthetic-user");
        assert_eq!(configuration.password.as_str(), "synthetic-password");
        assert_eq!(configuration.response.as_str(), "synthetic-code");
        let original: serde_json::Value = serde_json::from_slice(&encoded[4..]).unwrap();
        for approval in [None, Some(false), Some(true)] {
            let mut value = original.clone();
            let fields = value["command"]["configuration"].as_object_mut().unwrap();
            fields.remove("allowBootstrapDns");
            if let Some(approval) = approval {
                fields.insert("allowBootstrapDns".into(), approval.into());
            }
            let request: Request = serde_json::from_value(value).unwrap();
            let crate::Command::ConnectOpenVpn { configuration, .. } = request.command else {
                panic!("wrong command")
            };
            assert_eq!(configuration.allow_bootstrap_dns, approval.unwrap_or(false));
        }
        let mut invalid = original.clone();
        invalid["command"]["configuration"]["allowBootstrapDns"] = "true".into();
        assert!(serde_json::from_value::<Request>(invalid).is_err());
        for field in [
            "uid",
            "dynamicChallengeCookie",
            "privateKeyPath",
            "script",
            "mark",
        ] {
            let mut changed = original.clone();
            changed["command"]["configuration"][field] = serde_json::json!("forbidden");
            assert!(decode::<Request>(&serde_json::to_vec(&changed).unwrap()).is_err());
        }
    }

    #[tokio::test]
    async fn rejects_oversized_header_without_waiting_for_body() {
        let (mut writer, mut reader) = tokio::io::duplex(4);
        writer.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(100),
            read::<Request>(&mut reader),
        )
        .await
        .unwrap();
        assert!(matches!(result, Err(FrameError::TooLarge)));
    }

    #[tokio::test]
    async fn rejects_truncated_stream_and_unknown_operations() {
        let mut truncated: &[u8] = &[0, 0, 0, 10, b'{'];
        assert!(matches!(
            read::<Request>(&mut truncated).await,
            Err(FrameError::Io(_))
        ));
        for value in [
            r#"{"protocolVersion":2,"requestId":1,"command":{"type":"shell","program":"secret"}}"#,
            r#"{"protocolVersion":2,"requestId":1,"command":{"type":"status"},"uid":0}"#,
            r#"{"protocolVersion":2,"requestId":1,"command":{"type":"status","extra":true}}"#,
        ] {
            assert!(decode::<Request>(value.as_bytes()).is_err());
        }
        assert!(checked_length([0, 0, 0, 0]).is_err());
    }
}
