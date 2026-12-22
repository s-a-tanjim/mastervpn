use super::*;
use mastervpn_core::model::{OpenVpnRemoteSettings, OpenVpnSettings};

fn source(cert: &str) -> Zeroizing<String> {
    format!(
        "{}<cert>\n{cert}</cert>\n<key>\n{}</key>\n",
        include_str!("../../../../experiments/openvpn/fixture.ovpn"),
        include_str!("../../../../tests/fixtures/openvpn/ed25519.key")
    )
    .into()
}

fn edits() -> EditableSettings {
    EditableSettings::OpenVPN(OpenVpnSettings {
        remotes: vec![OpenVpnRemoteSettings {
            endpoint: "[2001:db8::4]:443".into(),
            transport: "tcp6-client".into(),
        }],
        advanced: Default::default(),
    })
}

#[test]
fn openvpn_review_save_preserves_native_material_and_rejects_stale_or_replayed_edits() {
    let app = tests::app();
    tauri::async_runtime::block_on(async {
        let original = source(include_str!(
            "../../../../tests/fixtures/openvpn/ed25519.crt"
        ));
        let ImportStep::Ready { preview } = preview_import(original.to_string(), None, app.state())
            .await
            .unwrap()
        else {
            panic!("Complete inline profile");
        };
        let record = save_import(preview.token, "Office".into(), false, app.state())
            .await
            .unwrap();
        let initial = profile_settings(record.id.clone(), app.state())
            .await
            .unwrap();
        let public = serde_json::to_string(&initial).unwrap();
        assert!(
            !public.contains("BEGIN")
                && !public.contains("MIIB")
                && !public.contains("PRIVATE KEY")
        );
        let preview = preview_profile_edit(record.id.clone(), 1, edits(), app.state())
            .await
            .unwrap();
        assert_eq!(preview.settings, edits());
        assert_eq!(
            preview.summary.endpoints,
            ["[2001:db8::4]:443 (tcp6-client)"]
        );
        assert!(
            save_import(preview.token.clone(), "Copy".into(), false, app.state())
                .await
                .is_err()
        );
        let updated = save_profile_edit(preview.token.clone(), app.state())
            .await
            .unwrap();
        assert_eq!(updated.revision, 2);
        assert!(save_profile_edit(preview.token, app.state()).await.is_err());
        assert!(
            preview_profile_edit(record.id.clone(), 1, edits(), app.state())
                .await
                .is_err()
        );
        let id = record.id.clone();
        access(app.state::<SharedState>().inner().clone(), move |state| {
            let loaded = state.profiles.load(&id)?;
            assert_eq!(loaded.profile.settings(), edits());
            assert_eq!(
                loaded.profile.source().split_once("\n<ca>").unwrap().1,
                parse_import(original)
                    .unwrap()
                    .source()
                    .split_once("\n<ca>")
                    .unwrap()
                    .1
            );
            Ok(())
        })
        .await
        .unwrap();
        let preview = preview_profile_edit(record.id.clone(), 2, edits(), app.state())
            .await
            .unwrap();
        let id = record.id.clone();
        access(app.state::<SharedState>().inner().clone(), move |state| {
            let loaded = state.profiles.load(&id)?;
            state.profiles.update(&id, 2, &loaded.profile)?;
            Ok(())
        })
        .await
        .unwrap();
        assert!(
            save_profile_edit(preview.token, app.state())
                .await
                .unwrap_err()
                .contains("changed")
        );
        let wrong = parse_import(
            include_str!("../../../../tests/fixtures/wireguard-test.conf")
                .to_owned()
                .into(),
        )
        .unwrap()
        .settings();
        assert!(
            preview_profile_edit(record.id, 3, wrong, app.state())
                .await
                .unwrap_err()
                .message
                .contains("protocol")
        );
    });
}

#[test]
fn openvpn_edit_rechecks_certificate_dates_at_both_review_and_save() {
    tauri::async_runtime::block_on(async {
        let app = tests::app();
        let record = access(app.state::<SharedState>().inner().clone(), |state| {
            let expired = parse_import(source(include_str!(
                "../../../../tests/fixtures/openvpn/expired.crt"
            )))
            .unwrap();
            state.profiles.save("Expired", &expired, false)
        })
        .await
        .unwrap();
        // Expiry must not hide settings or prevent rename/delete/recovery.
        assert!(
            profile_settings(record.id.clone(), app.state())
                .await
                .is_ok()
        );
        let error = preview_profile_edit(record.id.clone(), 1, edits(), app.state())
            .await
            .unwrap_err()
            .message;
        assert!(error.contains("expired") && !error.contains("BEGIN"));
        access(app.state::<SharedState>().inner().clone(), move |state| {
            state.pending = Some(PendingImport {
                token: "expired-review".into(),
                created: Instant::now(),
                edit: Some((record.id, 1)),
                profile: ImportDraft::Ready(
                    parse_import(source(include_str!(
                        "../../../../tests/fixtures/openvpn/expired.crt"
                    )))
                    .unwrap(),
                ),
            });
            Ok(())
        })
        .await
        .unwrap();
        assert!(
            save_profile_edit("expired-review".into(), app.state())
                .await
                .unwrap_err()
                .contains("expired")
        );
        assert_eq!(list_profiles(app.state()).await.unwrap()[0].revision, 1);
    });
}
