//! The HTTP proxy of a profile and what may be sent to it.
use super::{
    abi,
    remote::{Remote, TransportTarget},
};
use crate::model::ProxySignIn;

/// The longest proxy username or password.
pub const MAX_CREDENTIAL_BYTES: usize = 255;

#[derive(Clone)]
pub struct HttpProxy {
    pub(super) remote: Remote,
    pub(super) sign_in: ProxySignIn,
}

impl HttpProxy {
    /// The proxy as the one endpoint this computer contacts, over TCP.
    pub fn remote(&self) -> &Remote {
        &self.remote
    }
    pub fn sign_in(&self) -> ProxySignIn {
        self.sign_in
    }
    pub fn requires_password(&self) -> bool {
        self.sign_in != ProxySignIn::None
    }
    /// Whether `username` and `password` are what this proxy needs: both, in a
    /// form Basic and Digest headers carry unchanged, or neither.
    pub fn accepts(&self, username: &str, password: &str) -> bool {
        if !self.requires_password() {
            return username.is_empty() && password.is_empty();
        }
        let plain = |value: &str| {
            (1..=MAX_CREDENTIAL_BYTES).contains(&value.len())
                && !value.chars().any(char::is_control)
        };
        plain(username) && plain(password) && !username.contains([':', '"', '\\'])
    }
    /// What the adapter needs to reach server `remote` through this proxy at
    /// `target`, its pinned address.
    pub fn to_abi<'a>(
        &self,
        target: TransportTarget,
        remote: u32,
        username: &'a str,
        password: &'a str,
    ) -> abi::Proxy<'a> {
        abi::Proxy {
            target: target.to_abi(),
            remote_index: remote,
            sign_in: match self.sign_in {
                ProxySignIn::None => 0,
                ProxySignIn::Digest => 1,
                ProxySignIn::Basic => 2,
            },
            username: username.as_ptr(),
            username_length: username.len(),
            password: password.as_ptr(),
            password_length: password.len(),
            credentials: std::marker::PhantomData,
        }
    }
}
