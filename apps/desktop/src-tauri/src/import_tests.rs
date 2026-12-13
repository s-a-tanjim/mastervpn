use super::*;
use mastervpn_core::model::MaterialKind;

const FIXTURE: &str = include_str!("../../../../experiments/openvpn/fixture.ovpn");
const CERT: &str = include_str!("../../../../tests/fixtures/openvpn/ed25519.crt");
const KEY: &str = include_str!("../../../../tests/fixtures/openvpn/ed25519.key");
fn source() -> String {
    format!("{FIXTURE}cert private-sentinel.crt\nkey private-sentinel.key\n")
}
fn files(cert: &str) -> Vec<ImportMaterial> {
    vec![
        ImportMaterial {
            kind: MaterialKind::ClientCertificate,
            content: cert.to_owned().into(),
        },
        ImportMaterial {
            kind: MaterialKind::PrivateKey,
            content: KEY.to_owned().into(),
        },
    ]
}
async fn request(app: &tauri::App<tauri::test::MockRuntime>) -> String {
    let step = preview_import(source(), None, app.state()).await.unwrap();
    let public = serde_json::to_string(&step).unwrap();
    assert!(!public.contains("sentinel") && !public.contains("BEGIN") && !public.contains("MIIB"));
    let ImportStep::NeedsMaterial { token, required } = step else {
        panic!("Expected explicit selection")
    };
    assert_eq!(
        required,
        [MaterialKind::ClientCertificate, MaterialKind::PrivateKey]
    );
    token
}

#[test]
fn attachment_request_cannot_save_or_replay_and_completion_requires_a_new_review_token() {
    let app = tests::app();
    tauri::async_runtime::block_on(async {
        let token = request(&app).await;
        assert!(
            save_import(token.clone(), "Premature".into(), false, app.state())
                .await
                .is_err()
        );
        assert!(list_profiles(app.state()).await.unwrap().is_empty());
        assert!(
            complete_import("wrong".into(), files(CERT), app.state())
                .await
                .is_err()
        );
        assert!(
            complete_import(token.clone(), vec![], app.state())
                .await
                .is_err()
        );
        let preview = complete_import(token.clone(), files(CERT), app.state())
            .await
            .unwrap();
        assert_ne!(preview.token, token);
        assert!(
            complete_import(token.clone(), files(CERT), app.state())
                .await
                .is_err()
        );
        assert!(
            complete_import(preview.token.clone(), files(CERT), app.state())
                .await
                .is_err()
        );
        assert!(
            save_import(token, "Old token".into(), false, app.state())
                .await
                .is_err()
        );
        let saved = save_import(
            preview.token,
            "With selected files".into(),
            false,
            app.state(),
        )
        .await
        .unwrap();
        access(app.state::<SharedState>().inner().clone(), move |state| {
            let loaded = state.profiles.load(&saved.id)?;
            assert!(loaded.profile.source().contains("BEGIN PRIVATE KEY"));
            assert!(!loaded.profile.source().contains("sentinel"));
            Ok(())
        })
        .await
        .unwrap();
    });
}

#[test]
fn discarded_expired_replaced_and_other_process_requests_cannot_accept_files() {
    tauri::async_runtime::block_on(async {
        for mode in 0..3 {
            let app = tests::app();
            let token = request(&app).await;
            let other = tests::app();
            assert!(
                complete_import(token.clone(), files(CERT), other.state())
                    .await
                    .is_err()
            );
            match mode {
                0 => discard_import(token.clone(), app.state()).await.unwrap(),
                1 => access(app.state::<SharedState>().inner().clone(), |state| {
                    state.pending.as_mut().unwrap().created =
                        Instant::now() - Duration::from_secs(601);
                    Ok(())
                })
                .await
                .unwrap(),
                _ => {
                    assert!(
                        preview_import("invalid replacement".into(), None, app.state())
                            .await
                            .is_err()
                    );
                }
            }
            assert!(
                complete_import(token, files(CERT), app.state())
                    .await
                    .is_err()
            );
            assert!(list_profiles(app.state()).await.unwrap().is_empty());
        }
    });
}

#[test]
fn selected_expired_material_is_rejected_before_preview_and_can_be_corrected() {
    let app = tests::app();
    tauri::async_runtime::block_on(async {
        let token = request(&app).await;
        let error = complete_import(
            token.clone(),
            files(include_str!(
                "../../../../tests/fixtures/openvpn/expired.crt"
            )),
            app.state(),
        )
        .await
        .unwrap_err();
        assert!(error.contains("expired") && !error.contains("BEGIN"));
        assert!(list_profiles(app.state()).await.unwrap().is_empty());
        assert!(
            complete_import(token, files(CERT), app.state())
                .await
                .is_ok()
        );
    });
}

#[test]
fn unlabeled_files_complete_once_and_require_a_new_review_token() {
    let app = tests::app();
    tauri::async_runtime::block_on(async {
        let token = request(&app).await;
        let missing = complete_import_files(token.clone(), vec![CERT.into()], app.state())
            .await
            .unwrap_err();
        assert_eq!(missing, "Also select the client private key.");
        let preview = complete_import_files(
            token.clone(),
            vec![KEY.into(), "# notes\n".into(), CERT.into()],
            app.state(),
        )
        .await;
        assert!(preview.is_err(), "unrecognized files are refused");
        let preview =
            complete_import_files(token.clone(), vec![KEY.into(), CERT.into()], app.state())
                .await
                .unwrap();
        assert_ne!(preview.token, token);
        assert!(
            complete_import_files(token, vec![KEY.into(), CERT.into()], app.state())
                .await
                .is_err()
        );
        assert!(
            complete_import_files(
                preview.token.clone(),
                vec![KEY.into(), CERT.into()],
                app.state()
            )
            .await
            .is_err()
        );
        let saved = save_import(
            preview.token,
            "Selected together".into(),
            false,
            app.state(),
        )
        .await
        .unwrap();
        assert_eq!(saved.name, "Selected together");
    });
}

#[test]
fn legacy_encryption_needs_consent_and_the_saved_record_keeps_it() {
    let app = tests::app();
    tauri::async_runtime::block_on(async {
        let legacy = format!("cipher AES-128-CBC\nauth SHA1\nresolv-retry infinite\n{FIXTURE}");
        let step = preview_import(legacy.clone(), None, app.state())
            .await
            .unwrap();
        let ImportStep::NeedsLegacyCrypto { algorithms } = step else {
            panic!("Expected a consent step")
        };
        assert_eq!(algorithms, ["AES-128-CBC", "SHA1"]);
        // Nothing is pending, so there is nothing to save.
        assert!(app.state::<SharedState>().lock().unwrap().pending.is_none());

        // Consent never hides an unrelated refusal.
        let unchecked = legacy.replace("remote-cert-tls server\n", "");
        assert!(preview_import(unchecked, None, app.state()).await.is_err());

        let ImportStep::Ready { preview } = preview_import(legacy, Some(true), app.state())
            .await
            .unwrap()
        else {
            panic!("Expected a review step")
        };
        assert!(preview.summary.legacy_crypto);
        assert!(
            preview
                .summary
                .warnings
                .iter()
                .any(|w| w.contains("Legacy encryption"))
        );
        let record = save_import(preview.token, "Legacy".into(), false, app.state())
            .await
            .unwrap();
        assert!(record.summary.legacy_crypto);
        // Stored source reparses with the record's consent.
        assert!(
            profile_settings(record.id.clone(), app.state())
                .await
                .is_ok()
        );

        // Consent on a modern profile does not mark it legacy.
        let ImportStep::Ready { preview } = preview_import(FIXTURE.into(), Some(true), app.state())
            .await
            .unwrap()
        else {
            panic!("Expected a review step")
        };
        assert!(!preview.summary.legacy_crypto);
    });
}
