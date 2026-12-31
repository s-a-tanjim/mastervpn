//! Untrusted integer-only records for experiments/openvpn/adapter.h, ABI version 17.
//! Check the native ABI version before reading. Counts and flags require validation.
pub const ABI_VERSION: u32 = 17;
/// `pyxis_ovpn_create`: tell the server this client can sign in at a web page.
pub const CREATE_WEB_SIGN_IN: u32 = 1;
/// Buffer size for `pyxis_ovpn_failure_reason` (adapter.h PYXIS_FAILURE_REASON_SIZE).
pub const FAILURE_REASON_SIZE: usize = 128;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Snapshot {
    pub phase: u32,
    pub event: u32,
    pub event_count: u64,
    pub tun_bytes_in: u64,
    pub tun_bytes_out: u64,
    pub transport_bytes_in: u64,
    pub transport_bytes_out: u64,
    pub stats_available: u32,
    pub connected: u32,
    pub connection_generation: u64,
    pub failure: u32,
    pub reserved: u32,
}

/// Prompt metadata only. Native cookies and usernames never enter this record.
/// Display text can still contain identifying information; do not log it.
#[repr(C)]
#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct AuthOffer {
    pub generation: u64,
    pub state: u32,
    pub echo: u32,
    pub response_required: u32,
    pub prompt_length: u32,
    pub prompt: [u8; 1024],
}

impl Default for AuthOffer {
    fn default() -> Self {
        // SAFETY: integer-only C record. Zero means no challenge, never a valid prompt.
        unsafe { std::mem::zeroed() }
    }
}

/// The server's own words while it holds the attempt for a web sign-in. They
/// can carry a one-time code; do not log them.
#[repr(C)]
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct SignInOffer {
    pub state: u32,
    /// How long the server holds the attempt; 0 when it did not say.
    pub timeout_seconds: u32,
    pub length: u32,
    pub text: [u8; 2112],
}

impl Default for SignInOffer {
    fn default() -> Self {
        // SAFETY: integer-only C record. Zero means the server holds no attempt.
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Ip {
    pub family: u32,
    pub bytes: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TransportTarget {
    pub remote: Ip,
    pub port: u32,
    pub protocol: u32,
}

/// `pyxis_proxy`. The credentials are borrowed for the call that takes it.
#[repr(C)]
pub struct Proxy<'a> {
    pub target: TransportTarget,
    pub remote_index: u32,
    pub sign_in: u32,
    pub username: *const u8,
    pub username_length: usize,
    pub password: *const u8,
    pub password_length: usize,
    pub credentials: std::marker::PhantomData<&'a str>,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TransportOffer {
    pub generation: u64,
    pub state: u32,
    pub error: u32,
    pub target: TransportTarget,
    pub mark: u32,
    pub socket_cookie: u64,
    pub namespace_device: u64,
    pub namespace_inode: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Address {
    pub local: Ip,
    pub prefix: u32,
    pub gateway: Ip,
    pub net30: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Route {
    pub network: Ip,
    pub prefix: u32,
    pub metric: i32,
    pub exclude: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Dns {
    pub address: Ip,
    pub priority: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TunOffer {
    pub generation: u64,
    pub state: u32,
    pub error: u32,
    pub mtu: u32,
    pub route_metric: i32,
    pub redirect_ipv4: u32,
    pub redirect_ipv6: u32,
    pub redirect_flags: u32,
    pub allow_ipv4: u32,
    pub allow_ipv6: u32,
    pub allow_local_dns: u32,
    pub remote: Ip,
    pub address_count: u32,
    pub route_count: u32,
    pub dns_count: u32,
    pub addresses: [Address; 2],
    pub routes: [Route; 256],
    pub dns: [Dns; 16],
    pub domain_count: u32,
    /// NUL-terminated search domains the server pushed.
    pub domains: [[u8; 256]; 64],
}

impl Default for TunOffer {
    fn default() -> Self {
        // SAFETY: all members are integers; zero is a valid representation, not a valid offer.
        unsafe { std::mem::zeroed() }
    }
}
