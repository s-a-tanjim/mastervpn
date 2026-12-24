//! The accept loop against a stand-in for the pipe: a client takes a listening
//! instance by itself, as in Windows, and finds the pipe busy if there is none.
use super::*;
use crate::slots::{PER_USER, PRIVILEGED_ONLY};
use std::{
    collections::VecDeque,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    sync::oneshot,
    task::JoinHandle,
    time::{Instant, timeout},
};

const SYSTEM: &str = "system";
const UNKNOWN: &str = "unknown";
const HEADER_DEADLINE: Duration = Duration::from_secs(1);
const PANIC: &[u8; 4] = b"boom";
/// Every instance that serves or listens.
const IN_USE: usize = MAX_CLIENTS + LISTENING;

type Client = (&'static str, DuplexStream);

#[derive(Clone, Default)]
struct Pipe {
    listening: Arc<Mutex<VecDeque<oneshot::Sender<Client>>>>,
    /// Existing instances, and the most there ever were.
    instances: Arc<(AtomicUsize, AtomicUsize)>,
    failures: Arc<AtomicUsize>,
    /// Instances that fail as soon as they listen.
    deaf: Arc<AtomicUsize>,
    created: Arc<AtomicUsize>,
}

struct End {
    waiting: Option<oneshot::Receiver<Client>>,
    client: Option<Client>,
    pipe: Pipe,
}

impl Drop for End {
    fn drop(&mut self) {
        self.pipe.instances.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Instance for End {
    async fn connected(&mut self) -> io::Result<()> {
        if self.pipe.deaf.load(Ordering::SeqCst) > 0 {
            self.pipe.deaf.fetch_sub(1, Ordering::SeqCst);
            return Err(io::Error::other("on purpose"));
        }
        let client = self.waiting.take().unwrap().await;
        self.client = Some(client.map_err(|_| io::ErrorKind::BrokenPipe)?);
        Ok(())
    }

    fn caller(&self) -> io::Result<Caller> {
        match self.client.as_ref().unwrap().0 {
            UNKNOWN => Err(io::ErrorKind::PermissionDenied.into()),
            user => Ok(Caller {
                user: user.into(),
                local_system: user == SYSTEM,
            }),
        }
    }
}

impl Pipe {
    fn create(&self) -> io::Result<End> {
        if self.failures.load(Ordering::SeqCst) > 0 {
            self.failures.fetch_sub(1, Ordering::SeqCst);
            return Err(io::Error::other("on purpose"));
        }
        self.created.fetch_add(1, Ordering::SeqCst);
        let (client, waiting) = oneshot::channel();
        self.listening.lock().unwrap().push_back(client);
        let exist = self.instances.0.fetch_add(1, Ordering::SeqCst) + 1;
        self.instances.1.fetch_max(exist, Ordering::SeqCst);
        Ok(End {
            waiting: Some(waiting),
            client: None,
            pipe: self.clone(),
        })
    }

    /// `None`: every instance is busy.
    fn open(&self, user: &'static str) -> Option<DuplexStream> {
        let (ours, theirs) = duplex(64);
        let mut listening = self.listening.lock().unwrap();
        listening.retain(|instance| !instance.is_closed());
        let instance = listening.pop_front()?;
        instance.send((user, theirs)).ok().map(|()| ours)
    }

    /// Opens the pipe and gives the server time to decide.
    async fn open_settled(&self, user: &'static str) -> DuplexStream {
        let client = self.open(user).expect("an instance listens");
        settle().await;
        client
    }

    fn start(&self) -> (watch::Sender<bool>, JoinHandle<()>) {
        let (stop, stopped) = watch::channel(false);
        let pipe = self.clone();
        let first = pipe.create().unwrap();
        let server = tokio::spawn(async move {
            serve(first, || pipe.create(), answer, stopped).await;
        });
        (stop, server)
    }
}

/// Answers with the header it was sent.
async fn answer(mut instance: End, _slot: Slot<String>) {
    let (_, stream) = instance.client.as_mut().unwrap();
    let mut header = [0; 4];
    if let Ok(Ok(_)) = timeout(HEADER_DEADLINE, stream.read_exact(&mut header)).await {
        assert_ne!(&header, PANIC);
        let _ = stream.write_all(&header).await;
    }
}

/// Lets every task run until all of them wait, without time passing.
async fn settle() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
}

/// Whether the server answers, without time passing.
async fn answered(mut client: DuplexStream) -> bool {
    let began = Instant::now();
    let mut reply = [0; 4];
    let done = client.write_all(b"ping").await.is_ok()
        && matches!(
            timeout(HEADER_DEADLINE, client.read_exact(&mut reply)).await,
            Ok(Ok(_))
        );
    done && began.elapsed().is_zero()
}

/// Whether the server has closed the connection.
async fn closed(client: &mut DuplexStream) -> bool {
    let read = timeout(Duration::ZERO, client.read(&mut [0; 1])).await;
    matches!(read, Ok(Ok(0) | Err(_)))
}

#[tokio::test(start_paused = true)]
async fn a_second_client_is_served_while_the_first_is_silent() {
    let pipe = Pipe::default();
    let _server = pipe.start();
    settle().await;
    let mut silent = pipe.open_settled("a").await;
    assert!(answered(pipe.open_settled("a").await).await);
    assert!(answered(pipe.open_settled("b").await).await);
    assert!(!closed(&mut silent).await);
    // The silent one is given up after the header's deadline.
    tokio::time::sleep(HEADER_DEADLINE).await;
    settle().await;
    assert!(closed(&mut silent).await);
}

#[tokio::test(start_paused = true)]
async fn clients_of_the_same_moment_all_find_an_instance() {
    let pipe = Pipe::default();
    let _server = pipe.start();
    settle().await;
    // No task of the server runs between these.
    let clients: Vec<_> = (0..LISTENING).map(|_| pipe.open("a").unwrap()).collect();
    assert!(pipe.open("b").is_none());
    settle().await;
    for client in clients {
        assert!(answered(client).await);
    }
    assert!(answered(pipe.open_settled("b").await).await);
}

#[tokio::test(start_paused = true)]
async fn a_user_at_their_share_costs_the_others_nothing() {
    let pipe = Pipe::default();
    let _server = pipe.start();
    settle().await;
    let mut flood = Vec::new();
    for _ in 0..5 * PER_USER {
        flood.push(pipe.open_settled("a").await);
        assert!(answered(pipe.open_settled("b").await).await);
        assert!(answered(pipe.open_settled(SYSTEM).await).await);
    }
    let mut held = 0;
    for client in &mut flood {
        held += usize::from(!closed(client).await);
    }
    assert_eq!(held, PER_USER);
    // Their own places come back with the deadline.
    tokio::time::sleep(HEADER_DEADLINE).await;
    settle().await;
    assert!(answered(pipe.open_settled("a").await).await);
}

#[tokio::test(start_paused = true)]
async fn at_the_limit_local_system_is_served_and_the_pipe_still_listens() {
    let pipe = Pipe::default();
    let _server = pipe.start();
    settle().await;
    let mut held = Vec::new();
    for user in ["a", "b"] {
        for _ in 0..PER_USER {
            held.push(pipe.open_settled(user).await);
        }
    }
    assert!(!answered(pipe.open_settled("c").await).await);
    for _ in 0..PRIVILEGED_ONLY {
        held.push(pipe.open_settled(SYSTEM).await);
    }
    assert!(!answered(pipe.open_settled(SYSTEM).await).await);
    assert_eq!(pipe.listening.lock().unwrap().len(), LISTENING);
    assert_eq!(pipe.instances.0.load(Ordering::SeqCst), IN_USE);
    assert_eq!(pipe.instances.1.load(Ordering::SeqCst), IN_USE);
    const { assert!(IN_USE < MAX_INSTANCES) };
}

#[tokio::test(start_paused = true)]
async fn a_caller_nobody_can_name_is_closed_at_once() {
    let pipe = Pipe::default();
    let _server = pipe.start();
    settle().await;
    let mut unknown = pipe.open_settled(UNKNOWN).await;
    assert!(closed(&mut unknown).await);
    assert!(answered(pipe.open_settled("a").await).await);
}

#[tokio::test(start_paused = true)]
async fn a_panic_gives_the_place_back() {
    let pipe = Pipe::default();
    let _server = pipe.start();
    settle().await;
    for _ in 0..2 * PER_USER {
        let mut client = pipe.open_settled("a").await;
        client.write_all(PANIC).await.unwrap();
        settle().await;
        assert!(closed(&mut client).await);
    }
    assert!(answered(pipe.open_settled("a").await).await);
}

#[tokio::test(start_paused = true)]
async fn a_failed_instance_is_created_later() {
    let pipe = Pipe::default();
    let _server = pipe.start();
    pipe.failures.store(3, Ordering::SeqCst);
    settle().await;
    assert_eq!(pipe.listening.lock().unwrap().len(), 1);
    assert!(answered(pipe.open_settled("a").await).await);
    tokio::time::sleep(CREATE_RETRY * 4).await;
    settle().await;
    assert_eq!(pipe.listening.lock().unwrap().len(), LISTENING);
}

/// Without a pause this would spin, and starve what the thread serves.
#[tokio::test(start_paused = true)]
async fn instances_that_fail_to_listen_are_replaced_with_a_pause() {
    let pipe = Pipe::default();
    pipe.deaf.store(usize::MAX, Ordering::SeqCst);
    let _server = pipe.start();
    settle().await;
    let at_once = pipe.created.load(Ordering::SeqCst);
    assert!(at_once <= 2 * LISTENING, "{at_once}");
    tokio::time::sleep(CREATE_RETRY * 10).await;
    let later = pipe.created.load(Ordering::SeqCst) - at_once;
    assert!((LISTENING..=11 * 2 * LISTENING).contains(&later), "{later}");
    pipe.deaf.store(0, Ordering::SeqCst);
    tokio::time::sleep(CREATE_RETRY * 2).await;
    settle().await;
    assert!(answered(pipe.open_settled("a").await).await);
}

/// One client that is gone before the server looks costs no pause.
#[tokio::test(start_paused = true)]
async fn a_client_that_is_gone_again_costs_only_its_instance() {
    let pipe = Pipe::default();
    pipe.deaf.store(1, Ordering::SeqCst);
    let _server = pipe.start();
    settle().await;
    for _ in 0..LISTENING {
        assert!(answered(pipe.open_settled("a").await).await);
    }
}

/// Finding: a service that a user makes open the pipe is LocalSystem's process.
#[tokio::test(start_paused = true)]
async fn silent_connections_of_local_systems_processes_leave_room_for_users() {
    let pipe = Pipe::default();
    let _server = pipe.start();
    settle().await;
    let mut silent = Vec::new();
    for _ in 0..2 * MAX_CLIENTS {
        silent.push(pipe.open_settled(SYSTEM).await);
        assert!(answered(pipe.open_settled("a").await).await);
    }
    let mut held = 0;
    for client in &mut silent {
        held += usize::from(!closed(client).await);
    }
    assert_eq!(held, PER_USER);
}

#[tokio::test(start_paused = true)]
async fn a_stop_ends_what_is_in_flight() {
    let pipe = Pipe::default();
    let (stop, server) = pipe.start();
    settle().await;
    let mut silent = pipe.open_settled("a").await;
    stop.send(true).unwrap();
    server.await.unwrap();
    settle().await;
    assert!(closed(&mut silent).await);
    assert_eq!(pipe.instances.0.load(Ordering::SeqCst), 0);
}
