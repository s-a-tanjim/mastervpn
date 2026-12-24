//! Lookups while a user signs in at a web page, before the tunnel exists: the
//! page's host and the profile's sites are asked at this computer's own DNS
//! servers, and their addresses pass the guard before the answer is given.
//! Every other name fails, as it does without this. The guard, the sockets and
//! what makes the system ask here are the platform's.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
use super::forwarder::{Answers, Host, Listener, Upstream, Work, directly, hedged};
use crate::{other_vpns::OtherVpns, sign_in::Sites};
use mastervpn_core::{
    domain::{
        Placement,
        message::{
            RCODE_SERVFAIL, TYPE_A, TYPE_AAAA, address_reply, inspect_answer, parse_query,
            reply_with,
        },
    },
    policy::is_local_address,
};
use std::{
    collections::BTreeSet,
    io,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::{sync::Mutex, task::JoinHandle};

/// Addresses one window lets through, and one answer adds.
const MAX_ADDRESSES: usize = 512;
const MAX_PER_ANSWER: usize = 16;
/// The system's resolver asks again after this long at most.
const MAX_TTL: u32 = 60;

/// What a window may look up, and where.
pub(crate) struct Names<H> {
    pub sites: Sites,
    pub others: Arc<OtherVpns>,
    /// This computer's own DNS servers and the interface that leads to each.
    pub servers: Vec<(IpAddr, u32)>,
    pub host: H,
}

/// Serves [`Names`] until dropped.
pub(crate) struct Resolver {
    tasks: [JoinHandle<()>; 2],
}

impl Drop for Resolver {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Resolver {
    /// `index` is the interface whose resolver settings name `listen`; the
    /// loopback interface's where the settings are no interface's.
    pub async fn start<H: Host>(names: Names<H>, listen: IpAddr, index: u32) -> io::Result<Self> {
        let listener = Listener::bind(listen, index).await?;
        Ok(Self {
            tasks: listener.serve(Arc::new(Window {
                names,
                preferred: AtomicUsize::new(0),
                admitted: Mutex::default(),
            })),
        })
    }
}

struct Window<H> {
    names: Names<H>,
    /// The server that answered last; queries start there.
    preferred: AtomicUsize,
    admitted: Mutex<BTreeSet<IpAddr>>,
}

impl<H: Host> Answers for Window<H> {
    async fn answer(&self, message: &[u8], tcp: bool) -> Option<Vec<u8>> {
        let query = parse_query(message).ok()?;
        let failed = || reply_with(&query, message, RCODE_SERVFAIL);
        let Some(name) = query.name().filter(|name| self.names.sites.cover(name)) else {
            return Some(failed());
        };
        // Another VPN's name goes to its own servers or to nobody, and what
        // they answer leaves through that VPN or stays blocked.
        if let Some((index, servers)) = self.names.others.resolvers_for(&name) {
            let servers = directly(servers.iter().map(|server| (*server, index)));
            return Some(
                self.ask(&servers, message, tcp)
                    .await
                    .unwrap_or_else(failed),
            );
        }
        if !matches!(query.qtype, TYPE_A | TYPE_AAAA) {
            return Some(reply_with(&query, message, 0));
        }
        let servers = directly(self.names.servers.iter().copied());
        let mut reply = self.ask(&servers, message, tcp).await;
        let mut answer = reply
            .as_deref()
            .and_then(|reply| inspect_answer(&query, reply).ok());
        if !tcp && answer.as_ref().is_some_and(|answer| answer.truncated) {
            reply = self.ask(&servers, message, true).await;
            answer = reply
                .as_deref()
                .and_then(|reply| inspect_answer(&query, reply).ok());
        }
        let Some(answer) = answer else {
            return Some(failed());
        };
        if answer.rcode != 0 {
            return Some(reply_with(&query, message, answer.rcode));
        }
        let mut addresses: Vec<IpAddr> = Vec::new();
        let mut ttl = MAX_TTL;
        for found in &answer.addresses {
            if found.address.is_ipv4() != (query.qtype == TYPE_A)
                || is_local_address(found.address)
                || addresses.contains(&found.address)
                || addresses.len() == MAX_PER_ANSWER
            {
                continue;
            }
            addresses.push(found.address);
            ttl = ttl.min(answer.ttl(found.record).unwrap_or(0));
        }
        if !self.admit(&addresses).await {
            return Some(failed());
        }
        Some(address_reply(&query, message, &addresses, ttl))
    }
}

impl<H: Host> Window<H> {
    async fn ask(&self, servers: &[Upstream], message: &[u8], tcp: bool) -> Option<Vec<u8>> {
        if servers.is_empty() {
            return None;
        }
        let start = self.preferred.load(Ordering::Relaxed) % servers.len();
        let (server, reply) = hedged(
            servers.len(),
            start,
            |position| self.names.host.exchange(servers[position], message, tcp),
            |_, _| {},
        )
        .await?;
        self.preferred.store(server, Ordering::Relaxed);
        Some(reply)
    }

    /// Lets new addresses through before anyone learns them. What another VPN
    /// carries needs no pass: the guard sends it there already.
    async fn admit(&self, addresses: &[IpAddr]) -> bool {
        let mut admitted = self.admitted.lock().await;
        let new: Vec<_> = addresses
            .iter()
            .filter(|address| !admitted.contains(address) && !self.names.others.takes(**address))
            .map(|address| (*address, Placement::Direct))
            .collect();
        if new.is_empty() {
            return true;
        }
        if admitted.len() + new.len() > MAX_ADDRESSES {
            return false;
        }
        let work = Work {
            add: new,
            ..Default::default()
        };
        if !self.names.host.apply(&work).await {
            return false;
        }
        admitted.extend(work.add.iter().map(|(address, _)| *address));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::names::forwarder::{Apply, RawSock};
    use mastervpn_core::domain::{DomainPattern, message::address_query};
    use std::{collections::HashMap, sync::Mutex as StdMutex};

    const NETWORK_DNS: &str = "192.0.2.53";

    /// Answers by server and question; records what is let through.
    #[derive(Default)]
    struct Network {
        answers: HashMap<&'static str, Vec<IpAddr>>,
        asked: StdMutex<Vec<Upstream>>,
        admitted: Arc<StdMutex<Vec<IpAddr>>>,
        refuses: bool,
    }

    impl Apply for Network {
        async fn apply(&self, work: &Work) -> bool {
            let added = work.add.iter().map(|(address, _)| *address);
            self.admitted.lock().unwrap().extend(added);
            !self.refuses
        }
    }

    impl Host for Network {
        fn prepare_upstream(&self, _: RawSock, _: &Upstream) -> io::Result<()> {
            unreachable!("no real sockets")
        }
        async fn exchange(
            &self,
            upstream: Upstream,
            message: &[u8],
            _: bool,
        ) -> io::Result<Vec<u8>> {
            self.asked.lock().unwrap().push(upstream);
            let query = parse_query(message).unwrap();
            Ok(match self.answers.get(query.name().unwrap().as_str()) {
                Some(addresses) => address_reply(&query, message, addresses, 300),
                None => reply_with(&query, message, 3),
            })
        }
    }

    fn window(host: Network) -> Window<Network> {
        Window {
            names: Names {
                sites: Sites {
                    host: "login.example.com".into(),
                    listed: vec![DomainPattern::parse("*.idp.example").unwrap()],
                },
                others: Arc::default(),
                servers: vec![(NETWORK_DNS.parse().unwrap(), 2)],
                host,
            },
            preferred: AtomicUsize::new(0),
            admitted: Mutex::default(),
        }
    }

    async fn ask(window: &Window<Network>, name: &str, kind: u16) -> (u8, Vec<IpAddr>) {
        let (query, mut message) = address_query(7, name, TYPE_A).unwrap();
        let at = message.len() - 4;
        message[at..at + 2].copy_from_slice(&kind.to_be_bytes());
        let query = if kind == TYPE_A {
            query
        } else {
            parse_query(&message).unwrap()
        };
        let reply = window.answer(&message, false).await.unwrap();
        let answer = inspect_answer(&query, &reply).unwrap();
        let addresses = answer.addresses.iter().map(|found| found.address);
        (answer.rcode, addresses.collect())
    }

    #[tokio::test]
    async fn only_listed_names_are_asked_and_their_public_addresses_pass_first() {
        let site: IpAddr = "203.0.113.9".parse().unwrap();
        let window = window(Network {
            answers: HashMap::from([
                (
                    "login.example.com",
                    vec![
                        site,
                        "10.0.0.9".parse().unwrap(),
                        "127.0.0.1".parse().unwrap(),
                    ],
                ),
                ("cdn.idp.example", vec!["198.51.100.4".parse().unwrap()]),
            ]),
            ..Default::default()
        });
        let host = &window.names.host;
        for refused in ["example.com", "idp.example", "a.login.example.com"] {
            assert_eq!(
                ask(&window, refused, TYPE_A).await,
                (RCODE_SERVFAIL, vec![])
            );
        }
        assert!(host.asked.lock().unwrap().is_empty());
        for _ in 0..2 {
            assert_eq!(
                ask(&window, "login.example.com", TYPE_A).await,
                (0, vec![site])
            );
        }
        // Once, and no address of this computer or its network.
        assert_eq!(*host.admitted.lock().unwrap(), [site]);
        assert_eq!(ask(&window, "cdn.idp.example", TYPE_A).await.1.len(), 1);
        assert_eq!(ask(&window, "no.idp.example", TYPE_A).await, (3, vec![]));
        let asked = host.asked.lock().unwrap().clone();
        assert!(asked.iter().all(|server| {
            server.direct && server.index == 2 && server.target.ip().to_string() == NETWORK_DNS
        }));
        // Service records could name another host or address.
        assert_eq!(ask(&window, "login.example.com", 65).await, (0, vec![]));
        assert_eq!(host.asked.lock().unwrap().len(), asked.len());
    }

    #[tokio::test]
    async fn an_address_the_guard_does_not_take_is_never_answered() {
        let window = window(Network {
            answers: HashMap::from([("login.example.com", vec!["203.0.113.9".parse().unwrap()])]),
            refuses: true,
            ..Default::default()
        });
        for _ in 0..2 {
            assert_eq!(
                ask(&window, "login.example.com", TYPE_A).await,
                (RCODE_SERVFAIL, vec![])
            );
        }
    }
}
