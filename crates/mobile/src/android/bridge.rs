//! Calls into Kotlin.
use jni::{
    JNIEnv, JavaVM,
    objects::{GlobalRef, JClass, JObject, JString},
};
use std::sync::OnceLock;

/// More than any call here makes.
const LOCAL_REFERENCES: i32 = 16;

/// Kept from the first call out of Java: a thread that Java did not start
/// finds no class of the app by its name.
struct Bridge {
    vm: JavaVM,
    class: GlobalRef,
}

static BRIDGE: OnceLock<Bridge> = OnceLock::new();

#[derive(Debug, thiserror::Error)]
pub enum BridgeError {
    #[error("the Android side is not loaded")]
    NotAttached,
    #[error("Android refused")]
    Refused,
    /// A Java exception, in its own words.
    #[error("{0}")]
    Exception(String),
    #[error(transparent)]
    Jni(#[from] jni::errors::Error),
}

/// Keeps `class` for [`call`]. Later calls change nothing.
pub(super) fn attach(env: &mut JNIEnv, class: &JClass) -> jni::errors::Result<()> {
    if BRIDGE.get().is_none() {
        let bridge = Bridge {
            vm: env.get_java_vm()?,
            class: env.new_global_ref(class)?,
        };
        let _ = BRIDGE.set(bridge);
    }
    Ok(())
}

/// Runs `work` with the Kotlin class, on any thread. No exception is left
/// pending and no local reference survives.
pub(super) fn call<T>(
    work: impl FnOnce(&mut JNIEnv, &JClass) -> jni::errors::Result<T>,
) -> Result<T, BridgeError> {
    let bridge = BRIDGE.get().ok_or(BridgeError::NotAttached)?;
    let mut env = bridge.vm.attach_current_thread()?;
    let class: &JClass = bridge.class.as_obj().into();
    let result = env.with_local_frame(LOCAL_REFERENCES, |env| work(env, class));
    match take_exception(&mut env) {
        Some(words) => Err(BridgeError::Exception(words)),
        None => Ok(result?),
    }
}

/// Clears a pending exception and returns what it says.
fn take_exception(env: &mut JNIEnv) -> Option<String> {
    if !env.exception_check().unwrap_or(false) {
        return None;
    }
    let exception = env.exception_occurred();
    let _ = env.exception_clear();
    let words = exception.and_then(|exception| {
        env.with_local_frame(LOCAL_REFERENCES, |env| {
            let words = env
                .call_method(&exception, "toString", "()Ljava/lang/String;", &[])?
                .l()?;
            text(env, words)
        })
    });
    // `toString` may have thrown too.
    let _ = env.exception_clear();
    Some(
        words
            .ok()
            .flatten()
            .unwrap_or_else(|| "an unreadable Java exception".into()),
    )
}

/// `None` for Java's null.
fn text(env: &mut JNIEnv, object: JObject) -> jni::errors::Result<Option<String>> {
    if object.is_null() {
        return Ok(None);
    }
    let text = JString::from(object);
    let text = env.get_string(&text)?;
    Ok(Some(text.into()))
}

/// What a Kotlin method without arguments says, `None` for null.
pub(super) fn text_of(method: &str) -> Result<Option<String>, BridgeError> {
    call(|env, class| {
        let words = env
            .call_static_method(class, method, "()Ljava/lang/String;", &[])?
            .l()?;
        text(env, words)
    })
}
