use super::*;
use crate::{Controller, executor::Executor};
use mastervpn_core::{connection::model::ConnectionPhase, model::AuthenticationPrompt};
use mastervpn_ipc::{
    Command, ErrorCode, OpenVpnInput, PROTOCOL_VERSION, Reply, Request, Response, frame,
};
use std::time::Duration;

async fn exchange(controller: &Controller, uid: u32, version: u16, command: Command) -> Response {
    let message = frame::encode(&Request {
        protocol_version: version,
        request_id: 41,
        command,
    })
    .unwrap();
    let request = frame::read(&mut message.as_slice()).await.unwrap();
    let reply = controller.handle(uid, request).await;
    let encoded = frame::encode(&reply).unwrap();
    let reply: Response = frame::read_bounded(&mut encoded.as_slice(), frame::MAX_REPLY_BYTES)
        .await
        .unwrap();
    assert_eq!(
        (reply.protocol_version, reply.request_id),
        (PROTOCOL_VERSION, 41)
    );
    reply
}

async fn read(controller: &Controller, session: &str) -> AuthenticationPrompt {
    let reply = exchange(
        controller,
        1000,
        PROTOCOL_VERSION,
        Command::Authentication {
            session_id: session.into(),
        },
    )
    .await;
    let Reply::Authentication(prompt) = reply.result.unwrap() else {
        panic!("wrong reply kind")
    };
    prompt.validate_for(session).unwrap();
    prompt
}

fn answer(session: &str, challenge: &str, response: &str) -> Command {
    Command::AnswerAuthentication {
        session_id: session.into(),
        challenge_id: challenge.into(),
        response: response.to_owned().into(),
    }
}

#[tokio::test]
async fn authenticated_framed_challenge_exchange_is_private_single_use_and_session_bound() {
    let directory = Directory::new();
    let (mut host, observed, _cancel) = fixture(&directory);
    let next = Rc::new(RefCell::new(Observed {
        offer: observed.borrow().offer,
        tun_offer: tun_offer(&host.target),
        connect_on_tun: true,
        predecessor: Some(Rc::downgrade(&observed)),
        ..Default::default()
    }));
    observed.borrow_mut().continuation = Some(next.clone());
    let mut source = host.engine.take();
    drop(host);
    let (platform, manager) = super::super::controller::ControllerPlatform::new(
        1000,
        FakeBackend::default(),
        Journal::open_transport(&directory.path).unwrap(),
        move |_: &Configuration| Ok(source.take().expect("never replay initial credentials")),
    )
    .await
    .unwrap();
    let (handle, executor) = Executor::with_manager(1000, platform, manager).unwrap();
    let mut controller = Controller::new(1000).unwrap();
    controller.networks.openvpn = Some(handle);
    let controls = async {
        let profile = profile_ref();
        let config = configuration();
        let input = OpenVpnInput {
            dns: None,
            domains: None,
            source: config.profile().source().as_str().to_owned().into(),
            remote: Some(0),
            allow_bootstrap_dns: false,
            allow_legacy_crypto: false,
            destinations: vec!["0.0.0.0/0".into(), "::/0".into()],
            allow_lan: false,
            allow_incoming: false,
            other_vpns: Vec::new(),
            app_rules: None,
            apps: Vec::new(),
            username: "synthetic-user".to_owned().into(),
            password: "synthetic-password".to_owned().into(),
            response: Default::default(),
            allow_proxy_basic: false,
            web_sign_in: None,
            proxy_username: Default::default(),
            proxy_password: Default::default(),
        };
        let accepted = exchange(
            &controller,
            1000,
            PROTOCOL_VERSION,
            Command::ConnectOpenVpn {
                profile_id: profile.id(),
                profile_revision: profile.revision(),
                configuration: input,
            },
        )
        .await
        .result
        .unwrap()
        .into_status()
        .unwrap();
        let session = accepted.connection.session.unwrap().id;
        let Some(handle) = &controller.networks.openvpn else {
            unreachable!()
        };
        session::phase(handle, ConnectionPhase::Authenticating).await;
        authentication::challenge(&observed, true);
        session::phase(handle, ConnectionPhase::AwaitingAuthentication).await;
        let prompt = read(&controller, &session).await;
        assert_eq!(prompt.prompt.as_str(), "Private server code");
        tokio::time::sleep(Duration::from_millis(5)).await;
        let again = read(&controller, &session).await;
        assert_eq!(again.challenge_id, prompt.challenge_id);
        assert!(again.expires_in_millis < prompt.expires_in_millis);
        let status = exchange(&controller, 1000, PROTOCOL_VERSION, Command::Status {}).await;
        let json = serde_json::to_string(&status).unwrap();
        for private in [
            &prompt.challenge_id,
            prompt.prompt.as_str(),
            "synthetic-password",
        ] {
            assert!(!json.contains(private));
        }
        assert!(status.result.unwrap().into_status().is_some());
        for uid in [0, 1001] {
            for command in [
                Command::Authentication {
                    session_id: session.clone(),
                },
                answer(&session, &prompt.challenge_id, "synthetic-answer"),
            ] {
                assert!(matches!(
                    exchange(&controller, uid, PROTOCOL_VERSION + 1, command)
                        .await
                        .result,
                    Err(ErrorCode::PermissionDenied)
                ));
            }
        }
        assert!(matches!(
            exchange(
                &controller,
                1000,
                PROTOCOL_VERSION - 1,
                answer(&session, &prompt.challenge_id, "synthetic-answer")
            )
            .await
            .result,
            Err(ErrorCode::UnsupportedVersion)
        ));
        for command in [
            Command::Authentication {
                session_id: Uuid::new_v4().to_string(),
            },
            answer(
                &Uuid::new_v4().to_string(),
                &prompt.challenge_id,
                "synthetic-answer",
            ),
        ] {
            assert!(matches!(
                exchange(&controller, 1000, PROTOCOL_VERSION, command)
                    .await
                    .result,
                Err(ErrorCode::StaleSession)
            ));
        }
        assert!(matches!(
            exchange(
                &controller,
                1000,
                PROTOCOL_VERSION,
                answer(&session, &Uuid::new_v4().to_string(), "synthetic-answer")
            )
            .await
            .result,
            Err(ErrorCode::StaleChallenge)
        ));
        for response in ["".to_owned(), "bad\0response".into(), "x".repeat(4097)] {
            assert!(matches!(
                exchange(
                    &controller,
                    1000,
                    PROTOCOL_VERSION,
                    answer(&session, &prompt.challenge_id, &response)
                )
                .await
                .result,
                Err(ErrorCode::InvalidAuthenticationResponse)
            ));
        }
        assert_eq!(
            read(&controller, &session).await.challenge_id,
            prompt.challenge_id
        );
        assert_eq!(observed.borrow().answers, 0);
        // Discard the first acknowledgement, then retry by the same token.
        drop(
            exchange(
                &controller,
                1000,
                PROTOCOL_VERSION,
                answer(&session, &prompt.challenge_id, "synthetic-answer"),
            )
            .await,
        );
        session::phase(handle, ConnectionPhase::Connected).await;
        let duplicate = exchange(
            &controller,
            1000,
            PROTOCOL_VERSION,
            answer(&session, &prompt.challenge_id, ""),
        )
        .await;
        assert_eq!(
            duplicate
                .result
                .unwrap()
                .into_status()
                .unwrap()
                .connection
                .phase,
            ConnectionPhase::Connected
        );
        assert_eq!(observed.borrow().answers, 1);
        assert_eq!(next.borrow().starts, 1);
        authentication::challenge(&next, true);
        session::phase(handle, ConnectionPhase::AwaitingAuthentication).await;
        let newer = read(&controller, &session).await;
        assert_ne!(newer.challenge_id, prompt.challenge_id);
        assert!(matches!(
            exchange(
                &controller,
                1000,
                PROTOCOL_VERSION,
                answer(&session, &prompt.challenge_id, "")
            )
            .await
            .result,
            Err(ErrorCode::StaleChallenge)
        ));
        exchange(
            &controller,
            1000,
            PROTOCOL_VERSION,
            Command::Disconnect {
                session_id: session.clone(),
            },
        )
        .await
        .result
        .unwrap();
        session::phase(handle, ConnectionPhase::Disconnected).await;
        assert!(matches!(
            exchange(
                &controller,
                1000,
                PROTOCOL_VERSION,
                answer(&session, &newer.challenge_id, "synthetic-answer")
            )
            .await
            .result,
            Err(ErrorCode::StaleSession)
        ));
        drop(controller);
    };
    tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(controls, executor.run())
    })
    .await
    .unwrap();
    assert_eq!(observed.borrow().joins, 1);
    assert_eq!(next.borrow().joins, 1);
    assert!(!directory.path.join("device.json").exists());
}
