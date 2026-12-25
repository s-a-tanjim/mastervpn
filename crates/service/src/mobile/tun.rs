//! The TUN the system handed over, as gotatun reads and writes it and as the
//! [`pump`](super::pump) does for engines that take packets from a socket.
//!
//! gotatun's own TUN device is not used: it cannot leave the descriptor open
//! between two attempts, and it passes on every packet that a peer's allowed
//! addresses cover, also those of networks the session blocks.
use super::{
    Tun, TunDescriptor,
    names::{Gate, NamesPath, Way, made},
};
use gotatun::{
    packet::{Ip, Packet, PacketBufPool},
    tun::{IpRecv, IpSend, MtuWatcher},
};
use ipnet::IpNet;
use std::{
    fs::File,
    io::{self, IoSlice, IoSliceMut, Read, Write},
    mem::ManuallyDrop,
    os::fd::{AsRawFd, FromRawFd, RawFd},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::io::unix::{AsyncFd, AsyncFdReadyGuard};

/// The address family before each packet of a `utun`, in network byte order.
const FAMILY_HEADER: usize = 4;
/// How long the tasks of a stopped engine may take to let go of the TUN.
const LET_GO: Duration = Duration::from_secs(2);
const LET_GO_POLL: Duration = Duration::from_millis(5);

/// Closes the descriptor on drop only where it is ours.
enum TunFile {
    Owned(File),
    Borrowed(ManuallyDrop<File>),
}

impl TunFile {
    fn new(descriptor: TunDescriptor) -> io::Result<Self> {
        match descriptor {
            TunDescriptor::Owned(descriptor) => Ok(Self::Owned(descriptor.into())),
            TunDescriptor::Borrowed(descriptor) if descriptor < 0 => {
                Err(io::ErrorKind::InvalidInput.into())
            }
            // SAFETY: the host keeps it open until `TunnelHost::release`, which
            // is called after this file is gone, and it is never closed here.
            TunDescriptor::Borrowed(descriptor) => Ok(Self::Borrowed(ManuallyDrop::new(unsafe {
                File::from_raw_fd(descriptor)
            }))),
        }
    }

    fn file(&self) -> &File {
        match self {
            Self::Owned(file) => file,
            Self::Borrowed(file) => file,
        }
    }
}

impl AsRawFd for TunFile {
    fn as_raw_fd(&self) -> RawFd {
        self.file().as_raw_fd()
    }
}

/// The open TUN of a session. It outlives each attempt's engine, so between
/// attempts its networks still lead into it.
pub(super) struct OpenTun {
    file: AsyncFd<TunFile>,
    family_header: bool,
    /// Reading failed: the system took the TUN away.
    ended: AtomicBool,
}

impl OpenTun {
    pub(super) fn new(tun: Tun) -> io::Result<Self> {
        let file = TunFile::new(tun.descriptor)?;
        set_nonblocking(file.as_raw_fd())?;
        // SAFETY: the file is open until it is dropped with the registration,
        // and gives the same descriptor all that time.
        let file = unsafe { AsyncFd::register(file) }?;
        Ok(Self {
            file,
            family_header: tun.family_header,
            ended: AtomicBool::new(false),
        })
    }

    pub(super) fn ended(&self) -> bool {
        self.ended.load(Ordering::Relaxed)
    }

    /// Reading failed, which a TUN in force never does. The next check of the
    /// session finds it ended; nobody may read it again.
    pub(super) fn end(&self, error: &io::Error) {
        crate::log_error!("tunnel", "Reading the TUN failed: {error}");
        self.ended.store(true, Ordering::Relaxed);
    }

    /// Closes the TUN, or gives it back where it is the system's. Returns it
    /// if a task still holds it, so nobody takes it for closed.
    pub(super) async fn close(mut tun: Arc<Self>) -> Result<(), Arc<Self>> {
        let deadline = tokio::time::Instant::now() + LET_GO;
        loop {
            tun = match Arc::try_unwrap(tun) {
                Ok(last) => {
                    drop(last);
                    return Ok(());
                }
                Err(shared) => shared,
            };
            if tokio::time::Instant::now() >= deadline {
                return Err(tun);
            }
            tokio::time::sleep(LET_GO_POLL).await;
        }
    }

    /// One packet, without its family header; 0 for what is too short.
    pub(super) async fn read(&self, packet: &mut [u8]) -> io::Result<usize> {
        loop {
            let ready = self.file.readable().await?;
            if let Some(result) = attempt(ready, |mut file| {
                if !self.family_header {
                    return end_of_file(file.read(packet)?);
                }
                let mut header = [0; FAMILY_HEADER];
                let mut parts = [IoSliceMut::new(&mut header), IoSliceMut::new(packet)];
                let length = end_of_file(file.read_vectored(&mut parts)?)?;
                Ok(length.saturating_sub(FAMILY_HEADER))
            }) {
                return result;
            }
        }
    }

    pub(super) async fn write(&self, packet: &[u8]) -> io::Result<()> {
        loop {
            let ready = self.file.writable().await?;
            if let Some(result) = attempt(ready, |mut file| {
                if !self.family_header {
                    return file.write(packet);
                }
                let header = family(packet)?.to_be_bytes();
                file.write_vectored(&[IoSlice::new(&header), IoSlice::new(packet)])
            }) {
                return result.map(|_| ());
            }
        }
    }
}

/// `None` when the TUN was not ready after all.
fn attempt<T>(
    mut ready: AsyncFdReadyGuard<'_, TunFile>,
    operation: impl FnOnce(&File) -> io::Result<T>,
) -> Option<io::Result<T>> {
    match ready.try_io(|tun| operation(tun.get_ref().file())) {
        Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => None,
        Ok(result) => Some(result),
        Err(_would_block) => None,
    }
}

/// A TUN has no end; one that reports it is gone.
fn end_of_file(length: usize) -> io::Result<usize> {
    if length == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(length)
}

fn family(packet: &[u8]) -> io::Result<u32> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => Ok(libc::AF_INET as u32),
        Some(6) => Ok(libc::AF_INET6 as u32),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

fn set_nonblocking(descriptor: RawFd) -> io::Result<()> {
    // SAFETY: fcntl with integer arguments on an open descriptor.
    let set = unsafe {
        let flags = libc::fcntl(descriptor, libc::F_GETFL);
        flags >= 0 && libc::fcntl(descriptor, libc::F_SETFL, flags | libc::O_NONBLOCK) == 0
    };
    if set {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Packets from the device's apps to gotatun: only those for the networks the
/// session carries. All others are dropped here, so a blocked network's never
/// reach a peer, whatever its allowed addresses are. For a session with names,
/// also the lookups that the controller sends through the tunnel.
pub(super) struct TunReader {
    tun: Arc<OpenTun>,
    carried: Vec<IpNet>,
    mtu: u16,
    names: Option<NamesPath>,
}

impl TunReader {
    pub(super) fn new(
        tun: Arc<OpenTun>,
        carried: Vec<IpNet>,
        mtu: u16,
        names: Option<NamesPath>,
    ) -> Self {
        Self {
            tun,
            carried,
            mtu,
            names,
        }
    }

    fn way(&self, packet: &mut [u8]) -> Way {
        self.names
            .as_ref()
            .map_or(Way::Ordinary, |names| names.gate.outbound(packet))
    }

    fn carries(&self, packet: &Packet<Ip>) -> bool {
        packet.destination().is_some_and(|destination| {
            self.carried
                .iter()
                .any(|network| network.contains(&destination))
        })
    }
}

impl IpRecv for TunReader {
    async fn recv<'a>(
        &'a mut self,
        pool: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        loop {
            let mut packet = pool.get();
            let read = tokio::select! {
                read = self.tun.read(&mut packet) => read,
                made = made(&mut self.names) => {
                    if let Ok(made) = Packet::from_bytes(made.as_slice().into()).try_into_ip() {
                        return Ok(std::iter::once(made));
                    }
                    continue;
                }
            };
            match read {
                Ok(length) => {
                    packet.truncate(length);
                    let way = self.way(&mut packet);
                    if way != Way::Taken
                        && let Ok(packet) = packet.try_into_ip()
                        && (way == Way::Tunnel || self.carries(&packet))
                    {
                        return Ok(std::iter::once(packet));
                    }
                }
                Err(error) => {
                    self.tun.end(&error);
                    // gotatun would ask again at once.
                    std::future::pending::<()>().await;
                }
            }
        }
    }

    fn mtu(&self) -> MtuWatcher {
        MtuWatcher::new(self.mtu)
    }
}

/// Packets from the peers to the device's apps, through the gate of a session
/// with names.
pub(super) struct TunWriter(pub(super) Arc<OpenTun>, pub(super) Option<Arc<Gate>>);

impl IpSend for TunWriter {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        let mut packet = packet.into_bytes();
        if let Some(gate) = &self.1
            && !gate.inbound(&mut packet)
        {
            return Ok(());
        }
        self.0.write(&packet).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::{fd::OwnedFd, unix::net::UnixDatagram};

    /// The apps' end, and the controller's.
    fn pair() -> (UnixDatagram, UnixDatagram) {
        let (apps, controller) = UnixDatagram::pair().unwrap();
        apps.set_nonblocking(true).unwrap();
        (apps, controller)
    }

    fn open(descriptor: TunDescriptor, family_header: bool) -> OpenTun {
        OpenTun::new(Tun {
            descriptor,
            family_header,
        })
        .unwrap()
    }

    #[tokio::test]
    async fn packets_cross_with_and_without_a_family_header() {
        for (family_header, before) in [
            (false, Vec::new()),
            (true, (libc::AF_INET6 as u32).to_be_bytes().to_vec()),
        ] {
            let (apps, controller) = pair();
            let tun = open(
                TunDescriptor::Owned(OwnedFd::from(controller)),
                family_header,
            );
            let packet = [0x60, 1, 2, 3, 4, 5];
            let framed = [before.as_slice(), &packet].concat();
            apps.send(&framed).unwrap();
            let mut read = [0; 64];
            let length = tun.read(&mut read).await.unwrap();
            assert_eq!(read[..length], packet);

            tun.write(&packet).await.unwrap();
            let mut written = [0; 64];
            let length = apps.recv(&mut written).unwrap();
            assert_eq!(written[..length], framed);
        }
    }

    #[tokio::test]
    async fn only_an_owned_tun_is_closed() {
        let (apps, controller) = pair();
        let tun = open(TunDescriptor::Borrowed(controller.as_raw_fd()), true);
        assert!(OpenTun::close(Arc::new(tun)).await.is_ok());
        apps.send(b"still open").unwrap();

        let tun = open(TunDescriptor::Owned(OwnedFd::from(controller)), false);
        assert!(OpenTun::close(Arc::new(tun)).await.is_ok());
        assert!(apps.send(b"closed").is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_tun_in_use_is_not_reported_closed() {
        let (apps, controller) = pair();
        let tun = Arc::new(open(TunDescriptor::Owned(OwnedFd::from(controller)), false));
        let user = tun.clone();
        let Err(tun) = OpenTun::close(tun).await else {
            panic!("a task still holds the TUN");
        };
        apps.send(b"still open").unwrap();
        drop(user);
        assert!(OpenTun::close(tun).await.is_ok());
    }

    #[tokio::test]
    async fn a_descriptor_that_is_none_is_refused() {
        let tun = Tun {
            descriptor: TunDescriptor::Borrowed(-1),
            family_header: true,
        };
        assert!(OpenTun::new(tun).is_err());
    }
}
