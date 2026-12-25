//! WireGuard's UDP socket, kept out of the tunnel it carries.
use super::TunnelHost;
use gotatun::udp::{
    UdpTransportFactory, UdpTransportFactoryParams,
    socket::{UdpSocket, UdpSocketFactory},
};
use std::{
    io,
    os::fd::{AsFd, AsRawFd},
    sync::Arc,
};

/// Binds sockets the system keeps out of the tunnel. gotatun binds again when
/// the port changes, and sends nothing before `bind` returns, so no datagram
/// leaves on a socket that is not protected.
pub(super) struct ProtectedSockets {
    host: Arc<dyn TunnelHost>,
    sockets: UdpSocketFactory,
}

impl ProtectedSockets {
    pub(super) fn new(host: Arc<dyn TunnelHost>) -> Self {
        Self {
            host,
            sockets: UdpSocketFactory::default(),
        }
    }
}

impl UdpTransportFactory for ProtectedSockets {
    type Send = UdpSocket;
    type Recv = UdpSocket;

    async fn bind(
        &mut self,
        params: &UdpTransportFactoryParams,
    ) -> io::Result<(UdpSocket, UdpSocket)> {
        let (send, receive) = self.sockets.bind(params).await?;
        let host = self.host.clone();
        // Held by the call: its number must not go to another socket meanwhile.
        let socket = send.clone();
        let protected =
            tokio::task::spawn_blocking(move || host.protect(socket.as_fd().as_raw_fd()))
                .await
                .map_err(io::Error::other)?;
        if !protected {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the system did not keep the socket out of the tunnel",
            ));
        }
        Ok((send, receive))
    }
}
