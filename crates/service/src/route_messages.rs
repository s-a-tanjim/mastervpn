//! Which messages of macOS' routing socket tell of a change. The kernel sends
//! every such socket also the answers to other programs' questions, and each
//! full check asks some with `/sbin/route -n get`: taken for changes, they
//! would set off the next check without end.

/// `route.h`. The length, version and type begin every message, whichever
/// record follows.
const VERSION: u8 = 5;
const HEADER: usize = 4;
/// The answer to a question, or the question of someone who got none.
const RTM_GET: u8 = 0x4;
/// A lookup found no route. That a route went is a message of its own.
const RTM_MISS: u8 = 0x7;

/// Whether `message`, perhaps cut short, may tell of a change. Whatever cannot
/// be read does.
pub(crate) fn tells_of_change(message: &[u8]) -> bool {
    let Some(&[low, high, version, kind]) = message.first_chunk::<HEADER>() else {
        return true;
    };
    let length = usize::from(u16::from_ne_bytes([low, high]));
    version != VERSION || length < message.len() || !matches!(kind, RTM_GET | RTM_MISS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(kind: u8) -> Vec<u8> {
        let mut message = 92u16.to_ne_bytes().to_vec();
        message.extend([VERSION, kind]);
        message.resize(92, 0);
        message
    }

    #[test]
    fn questions_and_failed_lookups_are_no_change() {
        assert!(!tells_of_change(&message(RTM_GET)));
        assert!(!tells_of_change(&message(RTM_MISS)));
        // Cut short by the reader's buffer.
        assert!(!tells_of_change(&message(RTM_GET)[..40]));
        // Added, deleted, changed, new and deleted address, interface.
        for kind in [0x1, 0x2, 0x3, 0xc, 0xd, 0xe] {
            assert!(tells_of_change(&message(kind)), "{kind:#x}");
        }
    }

    #[test]
    fn what_cannot_be_read_counts_as_a_change() {
        assert!(tells_of_change(&[]));
        assert!(tells_of_change(&message(RTM_GET)[..3]));
        let mut other_version = message(RTM_GET);
        other_version[2] = 6;
        assert!(tells_of_change(&other_version));
        // More follows than the header says.
        let mut longer = message(RTM_GET);
        longer.push(0);
        assert!(tells_of_change(&longer));
    }
}
