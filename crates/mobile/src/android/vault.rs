//! Seals profile secrets with a key that never leaves the Android Keystore
//! (`Vault.kt`): AES-256-GCM with a fresh IV each time.
use super::bridge::{self, BridgeError};
use jni::objects::{JByteArray, JValue};
use zeroize::Zeroizing;

/// `context` names what is sealed, and opening it takes the same name.
pub fn seal(context: &[u8], plain: &[u8]) -> Result<Vec<u8>, BridgeError> {
    bridge::call(|env, class| {
        let context = env.byte_array_from_slice(context)?;
        // Kotlin wipes this copy.
        let plain = env.byte_array_from_slice(plain)?;
        let sealed = env
            .call_static_method(
                class,
                "seal",
                "([B[B)[B",
                &[(&context).into(), (&plain).into()],
            )?
            .l()?;
        env.convert_byte_array(JByteArray::from(sealed))
    })
}

/// Fails unless exactly this was sealed for this `context` on this device.
pub fn open(context: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, BridgeError> {
    bridge::call(|env, class| {
        let context = env.byte_array_from_slice(context)?;
        let sealed = env.byte_array_from_slice(sealed)?;
        let arguments: [JValue; 2] = [(&context).into(), (&sealed).into()];
        let plain = env
            .call_static_method(class, "open", "([B[B)[B", &arguments)?
            .l()?;
        let array = JByteArray::from(plain);
        let plain = Zeroizing::new(env.convert_byte_array(&array)?);
        // Java's copy.
        env.set_byte_array_region(&array, 0, &vec![0; plain.len()])?;
        Ok(plain)
    })
}
