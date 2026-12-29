//! Android starts the VPN service by itself for "Always-on VPN": after a
//! restart, an update of the app, or when the user turns the setting on. There
//! may be no window then and no Tauri. UNVERIFIED on a device.
use crate::network::{
    ControllerClient,
    automatic::runner::{End, Notice, Phone, run},
};
use jni::{
    JNIEnv,
    objects::{JClass, JString},
    sys::{JNI_FALSE, JNI_TRUE, jboolean, jint},
};
use mastervpn_ipc::{Command, ControllerStatus, client::ClientError};
use mastervpn_mobile::android::system_start;
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
};

/// One start by the system, by Kotlin's number.
struct Held(i32);

impl Phone for Held {
    fn is_held(&self) -> bool {
        system_start::is_held(self.0)
    }
    fn is_online(&self) -> bool {
        system_start::is_online()
    }
    fn is_blocking(&self) -> bool {
        system_start::is_blocking()
    }
    fn network_changes(&self) -> u32 {
        system_start::network_changes()
    }
    fn user_disconnected(&self, session_id: &str) -> bool {
        system_start::user_disconnected(session_id)
    }
    fn show(&self, notice: Notice) {
        let _ = mastervpn_mobile::android::show(notice as i32);
    }
    async fn changed(&self) {
        system_start::changed().await;
    }
}

/// The controller of this process. The user's consent to a VPN is part of
/// turning "Always-on VPN" on; without it the controller refuses.
struct InProcess;

impl ControllerClient for InProcess {
    async fn request(&self, command: Command) -> Result<ControllerStatus, ClientError> {
        mastervpn_ipc::client::request(command).await
    }
}

/// Keeps the chosen profile connected until the system lets go of `start`, the
/// user takes over, or only the user can help.
fn connect(directory: &Path, start: i32) -> End {
    let state = match crate::phone::state(directory) {
        Ok(state) => state,
        Err(error) => {
            eprintln!("The profiles did not open: {error}");
            return End::NeedsUser;
        }
    };
    if let Err(error) = crate::phone::start_controller() {
        eprintln!("{error}");
        return End::NeedsUser;
    }
    tauri::async_runtime::block_on(run(&state, &InProcess, &Held(start)))
}

/// `NativeBridge.systemStarted`: returns when it is over, on a thread that can
/// wait. Says whether the user has to act.
#[unsafe(no_mangle)]
extern "system" fn Java_app_mastervpn_vpn_NativeBridge_systemStarted(
    mut env: JNIEnv,
    _: JClass,
    directory: JString,
    start: jint,
) -> jboolean {
    // A panic must not unwind into Java. Its message is already in the log.
    let end = catch_unwind(AssertUnwindSafe(|| {
        let directory: String = env.get_string(&directory).ok()?.into();
        Some(connect(Path::new(&directory), start))
    }));
    match end {
        Ok(Some(End::Over)) => JNI_FALSE,
        _ => JNI_TRUE,
    }
}
