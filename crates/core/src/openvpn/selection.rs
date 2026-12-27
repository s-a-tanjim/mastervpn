//! Which of a profile's servers a session uses, and under which name it is
//! looked up. Chosen once per session, before its one lookup.
use super::{profile::OpenVpnProfile, remote::Remote};

/// Six random bytes in hex and a dot.
pub(super) const PREFIX_BYTES: usize = 13;

/// The server a session uses: the user's choice, or a random one when they
/// left it open and the profile asks for that. `random` must come from a
/// cryptographic generator.
pub fn choose(profile: &OpenVpnProfile, choice: Option<u32>, random: [u8; 4]) -> Option<usize> {
    let count = u32::try_from(profile.remotes().len()).ok()?;
    let index = match choice {
        Some(index) => index,
        None if profile.advanced().remote_random => u32::from_le_bytes(random) % count,
        None => return None,
    };
    (index < count).then_some(index as usize)
}

/// The name to look `remote` up under. With a random hostname a label only this
/// function makes goes before the profile's name, so whoever answers for that
/// name answers for this one: the approval of the profile's name covers it.
pub fn lookup_name(profile: &OpenVpnProfile, remote: &Remote, random: [u8; 6]) -> String {
    let host = remote.endpoint().host();
    if !profile.advanced().random_hostname || remote.endpoint().socket_addr().is_some() {
        return host.to_owned();
    }
    let label: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("{label}.{host}")
}
