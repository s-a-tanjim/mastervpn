//! The bounded DNS message handling the domain-rule forwarder needs: one
//! question, the names its CNAME and HTTPS/SVCB records lead to, A/AAAA records,
//! and HTTPS/SVCB address hints. Everything else is relayed untouched or, when records must be
//! withheld, left out of a rebuilt answer. Messages come from local
//! applications and the VPN's resolver, so every length and pointer is checked.
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use thiserror::Error;

/// Largest DNS message over TCP; UDP messages are smaller still.
pub const MAX_MESSAGE: usize = 65_535;
const HEADER: usize = 12;
const MAX_NAME: usize = 255;
const MAX_POINTERS: usize = 32;
const MAX_CHAIN: usize = 16;
const MAX_RECORDS: usize = 512;
/// Addresses of one answer, service hints included: an answer with more is
/// refused, so the work one answer causes stays bounded.
const MAX_ADDRESSES: usize = 1024;

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_AAAA: u16 = 28;
const TYPE_DNAME: u16 = 39;
pub const TYPE_OPT: u16 = 41;
pub const TYPE_SVCB: u16 = 64;
pub const TYPE_HTTPS: u16 = 65;
const CLASS_IN: u16 = 1;
/// Header flags, in the header's third and fourth byte.
const TRUNCATED: u8 = 0x02;
const AUTHENTIC_DATA: u8 = 0x20;
/// The flag DO in what is the TTL of other records.
const DNSSEC_OK: u32 = 0x8000;
const KEY_IPV4HINT: u16 = 4;
const KEY_IPV6HINT: u16 = 6;

#[derive(Debug, PartialEq, Eq, Error)]
pub enum MessageError {
    #[error("malformed DNS message")]
    Malformed,
    #[error("unsupported DNS message")]
    Unsupported,
    #[error("the answer does not belong to the query")]
    Mismatch,
}

/// One standard query with exactly one question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    pub id: u16,
    /// Lowercased wire labels of the question.
    labels: Vec<Vec<u8>>,
    pub qtype: u16,
    pub qclass: u16,
    question_end: usize,
}

impl Query {
    /// The question as a rule sees it, if it is a plain hostname.
    pub fn name(&self) -> Option<String> {
        hostname(&self.labels)
    }

    /// The question's name for choosing who answers it: labels no hostname
    /// has are allowed (`_ldap._tcp.example.com`), as long as the name joined
    /// from them reads back the same.
    pub fn lookup_name(&self) -> Option<String> {
        joined(&self.labels).map(|name| name.to_ascii_lowercase())
    }
}

fn hostname(labels: &[Vec<u8>]) -> Option<String> {
    super::normalize_query_name(&joined(labels)?)
}

fn joined(labels: &[Vec<u8>]) -> Option<String> {
    // A wire label may hold a dot; joined, it would read as another name.
    if labels.iter().any(|label| label.contains(&b'.')) {
        return None;
    }
    Some(
        labels
            .iter()
            .map(|label| std::str::from_utf8(label).ok())
            .collect::<Option<Vec<_>>>()?
            .join("."),
    )
}

pub fn parse_query(message: &[u8]) -> Result<Query, MessageError> {
    if message.len() < HEADER || message.len() > MAX_MESSAGE {
        return Err(MessageError::Malformed);
    }
    let flags = u16_at(message, 2)?;
    let (questions, answers, authority) = (
        u16_at(message, 4)?,
        u16_at(message, 6)?,
        u16_at(message, 8)?,
    );
    // QR clear and opcode QUERY; one question, nothing answered yet.
    if flags & 0x8000 != 0 || (flags >> 11) & 0xf != 0 {
        return Err(MessageError::Unsupported);
    }
    if questions != 1 || answers != 0 || authority != 0 {
        return Err(MessageError::Unsupported);
    }
    let (labels, offset) = read_name(message, HEADER, false)?;
    let qtype = u16_at(message, offset)?;
    let qclass = u16_at(message, offset + 2)?;
    Ok(Query {
        id: u16_at(message, 0)?,
        labels,
        qtype,
        qclass,
        question_end: offset + 4,
    })
}

/// One address found in an answer, with the answer record that carried it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnswerAddress {
    pub address: IpAddr,
    pub record: usize,
}

/// A hostname outside the question's chain that a record of the message,
/// in any section, gives an address, a service or an alias.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stray {
    pub name: String,
    /// It has an address of the answer too, itself or through CNAMEs.
    pub same_address: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub rcode: u8,
    pub truncated: bool,
    pub addresses: Vec<AnswerAddress>,
    /// The hostnames the question's chain leads to, normalized: the targets of
    /// CNAMEs, and of services, whose addresses a client asks for next.
    pub aliases: Vec<String>,
    pub strays: Vec<Stray>,
    /// The addresses that the records of other names than the chain's carry,
    /// in any section.
    pub stray_addresses: BTreeSet<IpAddr>,
    /// Whether a record outside the answer section gives a name of the chain an
    /// address, which `addresses` does not have.
    pub addressed_beside: bool,
    /// It holds a DNAME record, which renames every name below its owner.
    pub renames: bool,
    /// Whether the answer section holds a stray's record or a DNAME.
    mixed: bool,
    /// Where the answer section ends.
    answers_end: usize,
    records: Vec<Record>,
    additional_opt: Option<(usize, usize)>,
}

impl Answer {
    /// The TTL, in seconds, of the answer record that carried an address.
    pub fn ttl(&self, record: usize) -> Option<u32> {
        self.records.get(record).map(|record| record.ttl)
    }

    /// The longest TTL, in seconds, of the records that led to `aliases`: how long a cache may ask for one of them by name.
    pub fn alias_ttl(&self) -> u32 {
        self.records
            .iter()
            .filter(|record| record.in_chain && record.leads_to().is_some())
            .map(|record| record.ttl)
            .max()
            .unwrap_or(0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Record {
    owner: Labels,
    kind: u16,
    class: u16,
    ttl: u32,
    /// Decompressed CNAME target; otherwise the raw rdata span.
    target: Option<Labels>,
    /// The name an HTTPS or SVCB record says serves its owner, if another.
    server: Option<Labels>,
    rdata: (usize, usize),
    in_chain: bool,
}

impl Record {
    /// The name whose addresses a client uses for the owner's.
    fn leads_to(&self) -> Option<&Labels> {
        self.target.as_ref().or(self.server.as_ref())
    }
}

/// Lowercased wire labels of a name.
type Labels = Vec<Vec<u8>>;

/// Checks that `message` answers `query` and collects the addresses of the
/// question's chain: its own name and those that CNAME, HTTPS and SVCB records
/// lead to. Records owned by other names add no address: a
/// resolver cannot place an unrelated name's address by appending it. Their
/// owners are listed as [`Answer::strays`].
pub fn inspect_answer(query: &Query, message: &[u8]) -> Result<Answer, MessageError> {
    let (flags, mut offset) = replied(query, query.id, message)?;
    let answers = usize::from(u16_at(message, 6)?);
    let authority = usize::from(u16_at(message, 8)?);
    let additional = usize::from(u16_at(message, 10)?);
    if answers + authority + additional > MAX_RECORDS {
        return Err(MessageError::Unsupported);
    }
    let mut records = Vec::with_capacity(answers);
    for _ in 0..answers {
        let (record, next) = read_record(message, offset)?;
        records.push(record);
        offset = next;
    }
    let answers_end = offset;
    let mut others = Vec::new();
    let mut additional_opt = None;
    for index in 0..authority + additional {
        let start = offset;
        let (record, next) = read_record(message, offset)?;
        if index >= authority && record.kind == TYPE_OPT {
            // The root owner (RFC 6891) also lets `without_records` copy the
            // record: a compressed owner would point elsewhere in its answer.
            if additional_opt.is_some() || message[start] != 0 {
                return Err(MessageError::Malformed);
            }
            additional_opt = Some((start, next));
        }
        others.push(record);
        offset = next;
    }
    if offset != message.len() {
        return Err(MessageError::Malformed);
    }

    // Follow the chain from the question, in any record order, boundedly.
    let mut chain = vec![query.labels.clone()];
    loop {
        let mut grew = false;
        for record in &records {
            if record.class == CLASS_IN
                && chain.contains(&record.owner)
                && let Some(target) = record.leads_to()
                && !chain.contains(target)
            {
                if chain.len() > MAX_CHAIN {
                    return Err(MessageError::Unsupported);
                }
                chain.push(target.clone());
                grew = true;
            }
        }
        if !grew {
            break;
        }
    }
    let mut addresses = Vec::new();
    for (index, record) in records.iter_mut().enumerate() {
        if record.class != CLASS_IN || !chain.contains(&record.owner) {
            continue;
        }
        if !matches!(
            record.kind,
            TYPE_A | TYPE_AAAA | TYPE_HTTPS | TYPE_SVCB | TYPE_CNAME
        ) {
            continue;
        }
        addresses.extend(
            record_addresses(record, message)?
                .into_iter()
                .map(|address| AnswerAddress {
                    address,
                    record: index,
                }),
        );
        if addresses.len() > MAX_ADDRESSES {
            return Err(MessageError::Unsupported);
        }
        record.in_chain = true;
    }
    let aliases = chain[1..]
        .iter()
        .filter_map(|labels| hostname(labels))
        .collect();
    let found = addresses.iter().map(|found| found.address).collect();
    let strays = strays(message, &chain, &found, records.iter().chain(&others));
    let stray_addresses = records
        .iter()
        .filter(|record| !record.in_chain)
        .chain(&others)
        .filter(|record| record.class == CLASS_IN)
        .filter_map(|record| record_addresses(record, message).ok())
        .flatten()
        .collect();
    let addressed_beside = others.iter().any(|record| {
        record.class == CLASS_IN
            && chain.contains(&record.owner)
            && record_addresses(record, message).map_or(true, |found| !found.is_empty())
    });
    let renames = |record: &Record| record.kind == TYPE_DNAME;
    let mixed = records
        .iter()
        .any(|record| renames(record) || names_a_host(record) && !chain.contains(&record.owner));
    Ok(Answer {
        rcode: (flags & 0xf) as u8,
        truncated: flags & 0x0200 != 0,
        addresses,
        aliases,
        strays,
        stray_addresses,
        addressed_beside,
        renames: records.iter().chain(&others).any(renames),
        mixed,
        answers_end,
        records,
        additional_opt,
    })
}

/// Whether `record` gives its owner an address, a service or an alias.
fn names_a_host(record: &Record) -> bool {
    record.class == CLASS_IN
        && matches!(
            record.kind,
            TYPE_A | TYPE_AAAA | TYPE_CNAME | TYPE_HTTPS | TYPE_SVCB
        )
}

/// The addresses an A, AAAA, HTTPS or SVCB record carries; none for others.
fn record_addresses(record: &Record, message: &[u8]) -> Result<Vec<IpAddr>, MessageError> {
    let spans = address_spans(record.kind, &message[record.rdata.0..record.rdata.1])?;
    Ok(spans.into_iter().map(|(_, address)| address).collect())
}

/// The same with the place of each address in the record's data.
fn address_spans(kind: u16, rdata: &[u8]) -> Result<Vec<(usize, IpAddr)>, MessageError> {
    Ok(match kind {
        TYPE_A => {
            let octets: [u8; 4] = rdata.try_into().map_err(|_| MessageError::Malformed)?;
            vec![(0, IpAddr::V4(Ipv4Addr::from(octets)))]
        }
        TYPE_AAAA => {
            let octets: [u8; 16] = rdata.try_into().map_err(|_| MessageError::Malformed)?;
            vec![(0, IpAddr::V6(Ipv6Addr::from(octets)))]
        }
        TYPE_HTTPS | TYPE_SVCB => service_hints(rdata)?,
        _ => Vec::new(),
    })
}

/// The hostnames outside `chain` that `records` say something about, and
/// which of them have one of the chain's `addresses` too.
fn strays<'a>(
    message: &[u8],
    chain: &'a [Labels],
    addresses: &BTreeSet<IpAddr>,
    records: impl Iterator<Item = &'a Record>,
) -> Vec<Stray> {
    let mut owners = BTreeSet::new();
    let mut aliased: BTreeMap<&Labels, Vec<&Labels>> = BTreeMap::new();
    // Names that lead to one of the addresses, followed back along the chain.
    let mut leading: Vec<&Labels> = Vec::new();
    if !addresses.is_empty() {
        leading.extend(chain);
    }
    for record in records.filter(|record| names_a_host(record)) {
        if chain.contains(&record.owner) {
            continue;
        }
        owners.insert(&record.owner);
        if let Some(target) = record.leads_to() {
            aliased.entry(target).or_default().push(&record.owner);
        }
        if record_addresses(record, message)
            .is_ok_and(|own| own.iter().any(|address| addresses.contains(address)))
        {
            leading.push(&record.owner);
        }
    }
    let mut same_address = BTreeSet::new();
    while let Some(name) = leading.pop() {
        if same_address.insert(name) {
            leading.extend(aliased.get(name).into_iter().flatten().copied());
        }
    }
    owners
        .into_iter()
        .filter_map(|owner| {
            Some(Stray {
                name: hostname(owner)?,
                same_address: same_address.contains(owner),
            })
        })
        .collect()
}

/// `message` without what it says about names outside the question's chain,
/// and without DNAME records: the CNAME made from one says what the question
/// needs. The answer section stays as it is where it holds none of these;
/// otherwise see [`without_records`]. Of the others only an EDNS OPT record
/// stays.
pub fn without_strays(
    query: &Query,
    message: &[u8],
    answer: &Answer,
) -> Result<Vec<u8>, MessageError> {
    if answer.mixed {
        return without_records(query, message, answer, &BTreeSet::new());
    }
    // Names are compressed backwards only, so what is left reads the same.
    let mut output = message[..answer.answers_end].to_vec();
    output[8..12].fill(0);
    append_opt(&mut output, message, answer);
    Ok(output)
}

/// Adds the EDNS OPT record of `message`, if any, as the only additional one.
fn append_opt(output: &mut Vec<u8>, message: &[u8], answer: &Answer) {
    if let Some((start, end)) = answer.additional_opt {
        output.extend_from_slice(&message[start..end]);
        output[10..12].copy_from_slice(&1u16.to_be_bytes());
    }
}

/// Rebuilds `message` without the answer records in `drop`. The rebuilt
/// answer keeps the header flags, the question, the chain's CNAME, address
/// and service records, and an EDNS OPT record; names are written without
/// compression. Authority records and unrelated answers are left out: the
/// answer is already being edited, and they cannot affect the result.
pub fn without_records(
    query: &Query,
    message: &[u8],
    answer: &Answer,
    drop: &BTreeSet<usize>,
) -> Result<Vec<u8>, MessageError> {
    rebuilt(query, message, answer, |index, record| {
        let rdata = &message[record.rdata.0..record.rdata.1];
        (!drop.contains(&index)).then(|| (record.ttl, rdata.to_vec()))
    })
}

/// What a relayed answer says instead of an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Readdressed {
    Same,
    Instead(IpAddr),
    /// The record that carries it is left out.
    Withheld,
}

/// `message` with other addresses for the question's name, or `None` when every
/// address in it stays the same. Rebuilt as by [`without_records`], with every
/// TTL at most `longest_ttl`, and no longer claiming to be verified (AD): it is
/// not what was signed. Where only another name's address would change, what the
/// message says about other names is left out instead ([`without_strays`]).
pub fn readdressed(
    query: &Query,
    message: &[u8],
    answer: &Answer,
    longest_ttl: u32,
    instead: impl Fn(IpAddr) -> Readdressed,
) -> Result<Option<Vec<u8>>, MessageError> {
    let same = |address| instead(address) == Readdressed::Same;
    if answer.addresses.iter().all(|found| same(found.address)) {
        return if answer.stray_addresses.iter().copied().all(same) {
            Ok(None)
        } else {
            without_strays(query, message, answer).map(Some)
        };
    }
    let mut output = rebuilt(query, message, answer, |_, record| {
        let mut rdata = message[record.rdata.0..record.rdata.1].to_vec();
        for (start, address) in address_spans(record.kind, &rdata).ok()? {
            match (instead(address), address) {
                (Readdressed::Same, _) => {}
                (Readdressed::Instead(IpAddr::V4(new)), IpAddr::V4(_)) => {
                    rdata[start..start + 4].copy_from_slice(&new.octets());
                }
                (Readdressed::Instead(IpAddr::V6(new)), IpAddr::V6(_)) => {
                    rdata[start..start + 16].copy_from_slice(&new.octets());
                }
                (Readdressed::Instead(_) | Readdressed::Withheld, _) => return None,
            }
        }
        Some((record.ttl.min(longest_ttl), rdata))
    })?;
    output[3] &= !AUTHENTIC_DATA;
    Ok(Some(output))
}

/// A new message of the chain's records that `keep` gives a TTL and data; the
/// target of a CNAME is written from the record instead.
fn rebuilt(
    query: &Query,
    message: &[u8],
    answer: &Answer,
    keep: impl Fn(usize, &Record) -> Option<(u32, Vec<u8>)>,
) -> Result<Vec<u8>, MessageError> {
    let mut output = Vec::with_capacity(message.len());
    output.extend_from_slice(&message[..4]);
    output.extend_from_slice(&1u16.to_be_bytes());
    output.extend_from_slice(&[0; 6]);
    write_name(&mut output, &query.labels);
    output.extend_from_slice(&query.qtype.to_be_bytes());
    output.extend_from_slice(&query.qclass.to_be_bytes());
    let mut kept = 0u16;
    for (index, record) in answer.records.iter().enumerate() {
        if !record.in_chain {
            continue;
        }
        let Some((ttl, data)) = keep(index, record) else {
            continue;
        };
        write_name(&mut output, &record.owner);
        output.extend_from_slice(&record.kind.to_be_bytes());
        output.extend_from_slice(&record.class.to_be_bytes());
        output.extend_from_slice(&ttl.to_be_bytes());
        let rdata = match &record.target {
            Some(target) => {
                let mut name = Vec::new();
                write_name(&mut name, target);
                name
            }
            None => data,
        };
        output.extend_from_slice(
            &u16::try_from(rdata.len())
                .map_err(|_| MessageError::Malformed)?
                .to_be_bytes(),
        );
        output.extend_from_slice(&rdata);
        kept += 1;
    }
    output[6..8].copy_from_slice(&kept.to_be_bytes());
    append_opt(&mut output, message, answer);
    if output.len() > MAX_MESSAGE {
        return Err(MessageError::Malformed);
    }
    Ok(output)
}

/// What the EDNS record (RFC 6891) of a query says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Edns {
    /// The longest datagram its sender takes.
    pub size: u16,
    /// Whether it wants DNSSEC records (DO).
    dnssec: bool,
}

/// The EDNS record of `message`, which was read as `query`.
pub fn query_edns(query: &Query, message: &[u8]) -> Result<Option<Edns>, MessageError> {
    let mut found = None;
    let mut offset = query.question_end;
    for _ in 0..u16_at(message, 10)? {
        let (record, next) = read_record(message, offset)?;
        if record.kind == TYPE_OPT {
            if found.is_some() {
                return Err(MessageError::Malformed);
            }
            found = Some(Edns {
                size: record.class,
                dnssec: record.ttl & DNSSEC_OK != 0,
            });
        }
        offset = next;
    }
    Ok(found)
}

/// The question and flags of `message`, which was read as `query`, as a
/// message of our own: under `id`, and with room for an answer of `size`. The
/// client's EDNS options are left out.
pub fn relayed_query(query: &Query, message: &[u8], id: u16, size: u16) -> Vec<u8> {
    let dnssec = query_edns(query, message)
        .ok()
        .flatten()
        .is_some_and(|edns| edns.dnssec);
    let mut output = Vec::with_capacity(query.question_end + 11);
    output.extend_from_slice(&message[..query.question_end]);
    output[..2].copy_from_slice(&id.to_be_bytes());
    output[10..12].copy_from_slice(&1u16.to_be_bytes());
    // The root's name, then the size as the class and the flags as the TTL.
    output.push(0);
    output.extend_from_slice(&TYPE_OPT.to_be_bytes());
    output.extend_from_slice(&size.to_be_bytes());
    let flags = if dnssec { DNSSEC_OK } else { 0 };
    output.extend_from_slice(&flags.to_be_bytes());
    output.extend_from_slice(&0u16.to_be_bytes());
    output
}

/// Whether `message` is a reply to `query` as it was sent under `id`.
pub fn is_reply_to(query: &Query, id: u16, message: &[u8]) -> bool {
    replied(query, id, message).is_ok()
}

/// Checks the header and the question of a reply, and returns its flags and
/// where the question ends.
fn replied(query: &Query, id: u16, message: &[u8]) -> Result<(u16, usize), MessageError> {
    if message.len() < HEADER || message.len() > MAX_MESSAGE {
        return Err(MessageError::Malformed);
    }
    let flags = u16_at(message, 2)?;
    if u16_at(message, 0)? != id || flags & 0x8000 == 0 || (flags >> 11) & 0xf != 0 {
        return Err(MessageError::Mismatch);
    }
    if u16_at(message, 4)? != 1 {
        return Err(MessageError::Mismatch);
    }
    let (labels, offset) = read_name(message, HEADER, true)?;
    if labels != query.labels
        || u16_at(message, offset)? != query.qtype
        || u16_at(message, offset + 2)? != query.qclass
    {
        return Err(MessageError::Mismatch);
    }
    Ok((flags, offset + 4))
}

/// `message` as a datagram for a client that takes at most `longest` bytes and
/// whose query had the EDNS record `edns`. The answer to a question for
/// addresses loses some of them where it does not fit, and never says that it is
/// truncated: the client has no other way to ask. Any other one says so.
pub fn fitted(
    query: &Query,
    message: &[u8],
    edns: Option<Edns>,
    longest: usize,
) -> Result<Vec<u8>, MessageError> {
    let answer = inspect_answer(query, message)?;
    let addresses = !answer.addresses.is_empty()
        && matches!(query.qtype, TYPE_A | TYPE_AAAA | TYPE_HTTPS | TYPE_SVCB);
    let mut output = match answer.additional_opt {
        // A client without EDNS must get no record of it.
        Some((start, end)) if edns.is_none() && end == message.len() => {
            let mut output = message[..start].to_vec();
            let left = u16_at(message, 10)? - 1;
            output[10..12].copy_from_slice(&left.to_be_bytes());
            output
        }
        Some(_) if edns.is_none() => {
            let mut output = message[..answer.answers_end].to_vec();
            output[8..12].fill(0);
            output
        }
        _ => message.to_vec(),
    };
    if addresses && output.len() > longest {
        let answer = inspect_answer(query, &output)?;
        let carrying: BTreeSet<usize> = answer.addresses.iter().map(|found| found.record).collect();
        let mut dropped = BTreeSet::new();
        let mut shorter = without_records(query, &output, &answer, &dropped)?;
        for record in carrying.into_iter().skip(1).rev() {
            if shorter.len() <= longest {
                break;
            }
            dropped.insert(record);
            shorter = without_records(query, &output, &answer, &dropped)?;
        }
        output = shorter;
    }
    if output.len() > longest {
        output = reply_with(query, &[], answer.rcode);
        output[2] |= TRUNCATED;
    } else if addresses {
        output[2] &= !TRUNCATED;
    }
    Ok(output)
}

/// A reply carrying only `rcode` for `query`, such as SERVFAIL or NXDOMAIN.
/// `message` is the query as received; when it is too short to hold the
/// question, the reply is built from `query` alone.
pub fn reply_with(query: &Query, message: &[u8], rcode: u8) -> Vec<u8> {
    let whole = message.len() >= query.question_end.max(HEADER);
    let mut output = Vec::with_capacity(query.question_end);
    output.extend_from_slice(&query.id.to_be_bytes());
    // QR, the query's RD, RA, and the code.
    let rd = if whole { message[2] & 0x01 } else { 0 };
    output.push(0x80 | rd);
    output.push(0x80 | (rcode & 0x0f));
    output.extend_from_slice(&1u16.to_be_bytes());
    output.extend_from_slice(&[0; 6]);
    if whole {
        output.extend_from_slice(&message[HEADER..query.question_end]);
    } else {
        write_name(&mut output, &query.labels);
        output.extend_from_slice(&query.qtype.to_be_bytes());
        output.extend_from_slice(&query.qclass.to_be_bytes());
    }
    output
}

/// A successful reply that names `addresses` for the question itself, with
/// none of the records that led to them. Those of the other family are left out.
pub fn address_reply(query: &Query, message: &[u8], addresses: &[IpAddr], ttl: u32) -> Vec<u8> {
    let mut output = reply_with(query, message, 0);
    let mut count = 0u16;
    for address in addresses {
        let data = match address {
            IpAddr::V4(address) if query.qtype == TYPE_A => address.octets().to_vec(),
            IpAddr::V6(address) if query.qtype == TYPE_AAAA => address.octets().to_vec(),
            _ => continue,
        };
        // The owner is the question's name, by a pointer to it.
        output.extend_from_slice(&[0xc0, HEADER as u8]);
        output.extend_from_slice(&query.qtype.to_be_bytes());
        output.extend_from_slice(&query.qclass.to_be_bytes());
        output.extend_from_slice(&ttl.to_be_bytes());
        output.extend_from_slice(&(data.len() as u16).to_be_bytes());
        output.extend_from_slice(&data);
        count += 1;
    }
    output[6..8].copy_from_slice(&count.to_be_bytes());
    output
}

pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;

/// A recursive query for the A or AAAA records of `hostname`, with the
/// question parsed back for [`inspect_answer`].
pub fn address_query(
    id: u16,
    hostname: &str,
    qtype: u16,
) -> Result<(Query, Vec<u8>), MessageError> {
    if qtype != TYPE_A && qtype != TYPE_AAAA {
        return Err(MessageError::Unsupported);
    }
    let name = super::normalize_query_name(hostname).ok_or(MessageError::Malformed)?;
    let labels: Vec<Vec<u8>> = name
        .split('.')
        .map(|label| label.as_bytes().to_vec())
        .collect();
    let mut message = Vec::with_capacity(HEADER + name.len() + 6);
    message.extend_from_slice(&id.to_be_bytes());
    // RD: the server resolves the whole name.
    message.extend_from_slice(&0x0100u16.to_be_bytes());
    message.extend_from_slice(&1u16.to_be_bytes());
    message.extend_from_slice(&[0; 6]);
    write_name(&mut message, &labels);
    message.extend_from_slice(&qtype.to_be_bytes());
    message.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok((parse_query(&message)?, message))
}

fn read_record(message: &[u8], offset: usize) -> Result<(Record, usize), MessageError> {
    let (owner, offset) = read_name(message, offset, true)?;
    let kind = u16_at(message, offset)?;
    let class = u16_at(message, offset + 2)?;
    let ttl = u32_at(message, offset + 4)?;
    let length = usize::from(u16_at(message, offset + 8)?);
    let start = offset + 10;
    let end = start + length;
    if end > message.len() {
        return Err(MessageError::Malformed);
    }
    let target = if kind == TYPE_CNAME {
        let (target, next) = read_name(message, start, true)?;
        if next != end {
            return Err(MessageError::Malformed);
        }
        Some(target)
    } else {
        None
    };
    let server = match kind {
        TYPE_HTTPS | TYPE_SVCB if class == CLASS_IN => service_target(&message[start..end])?,
        _ => None,
    };
    Ok((
        Record {
            owner,
            kind,
            class,
            ttl,
            target,
            server,
            rdata: (start, end),
            in_chain: false,
        },
        end,
    ))
}

/// The target of one SVCB/HTTPS record (RFC 9460): `None` for the root, which
/// stands for the owner itself, or for no service. It is never compressed.
fn service_target(rdata: &[u8]) -> Result<Option<Labels>, MessageError> {
    let (target, _) = read_name(rdata, 2, false)?;
    Ok((!target.is_empty()).then_some(target))
}

/// ipv4hint and ipv6hint values of one SVCB/HTTPS record (RFC 9460), each with
/// its place in the record's data.
fn service_hints(rdata: &[u8]) -> Result<Vec<(usize, IpAddr)>, MessageError> {
    let priority = u16_at(rdata, 0)?;
    let (_, mut offset) = read_name(rdata, 2, false)?;
    let mut addresses = Vec::new();
    if priority == 0 {
        return Ok(addresses);
    }
    while offset < rdata.len() {
        let key = u16_at(rdata, offset)?;
        let length = usize::from(u16_at(rdata, offset + 2)?);
        let value = rdata
            .get(offset + 4..offset + 4 + length)
            .ok_or(MessageError::Malformed)?;
        match key {
            KEY_IPV4HINT => {
                if value.is_empty() || value.len() % 4 != 0 {
                    return Err(MessageError::Malformed);
                }
                for (index, chunk) in value.as_chunks::<4>().0.iter().enumerate() {
                    addresses.push((offset + 4 + 4 * index, IpAddr::V4((*chunk).into())));
                }
            }
            KEY_IPV6HINT => {
                if value.is_empty() || value.len() % 16 != 0 {
                    return Err(MessageError::Malformed);
                }
                for (index, chunk) in value.as_chunks::<16>().0.iter().enumerate() {
                    addresses.push((offset + 4 + 16 * index, IpAddr::V6((*chunk).into())));
                }
            }
            _ => {}
        }
        offset += 4 + length;
    }
    Ok(addresses)
}

/// Lowercased labels and the offset after the name in place. Pointers must
/// point strictly backwards, so they cannot loop.
fn read_name(
    message: &[u8],
    mut offset: usize,
    compression: bool,
) -> Result<(Vec<Vec<u8>>, usize), MessageError> {
    let mut labels = Vec::new();
    let mut length = 1;
    let mut end = None;
    let mut jumps = 0;
    loop {
        let byte = *message.get(offset).ok_or(MessageError::Malformed)?;
        match byte & 0xc0 {
            0x00 if byte == 0 => {
                return Ok((labels, end.unwrap_or(offset + 1)));
            }
            0x00 => {
                let size = usize::from(byte);
                let label = message
                    .get(offset + 1..offset + 1 + size)
                    .ok_or(MessageError::Malformed)?;
                length += size + 1;
                if length > MAX_NAME {
                    return Err(MessageError::Malformed);
                }
                labels.push(label.to_ascii_lowercase());
                offset += 1 + size;
            }
            0xc0 if compression => {
                let target = usize::from(u16_at(message, offset)? & 0x3fff);
                if target >= offset || jumps == MAX_POINTERS {
                    return Err(MessageError::Malformed);
                }
                jumps += 1;
                end.get_or_insert(offset + 2);
                offset = target;
            }
            _ => return Err(MessageError::Malformed),
        }
    }
}

fn write_name(output: &mut Vec<u8>, labels: &[Vec<u8>]) {
    for label in labels {
        output.push(label.len() as u8);
        output.extend_from_slice(label);
    }
    output.push(0);
}

fn u16_at(message: &[u8], offset: usize) -> Result<u16, MessageError> {
    message
        .get(offset..offset + 2)
        .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
        .ok_or(MessageError::Malformed)
}

fn u32_at(message: &[u8], offset: usize) -> Result<u32, MessageError> {
    message
        .get(offset..offset + 4)
        .map(|bytes| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        .ok_or(MessageError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> Vec<u8> {
        let mut output = Vec::new();
        for label in text.split('.').filter(|label| !label.is_empty()) {
            output.push(label.len() as u8);
            output.extend_from_slice(label.as_bytes());
        }
        output.push(0);
        output
    }

    fn query(text: &str, qtype: u16) -> Vec<u8> {
        let mut message = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
        message.extend(name(text));
        message.extend_from_slice(&qtype.to_be_bytes());
        message.extend_from_slice(&1u16.to_be_bytes());
        // EDNS OPT, as systemd-resolved sends.
        message.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        message
    }

    struct Reply {
        message: Vec<u8>,
        answers: u16,
    }

    impl Reply {
        fn to(query: &[u8]) -> Self {
            let parsed = parse_query(query).unwrap();
            let mut message = query[..parsed.question_end].to_vec();
            message[2] = 0x81;
            message[3] = 0x80;
            message[10] = 0;
            message[11] = 0;
            Self {
                message,
                answers: 0,
            }
        }

        fn record(mut self, owner: &[u8], kind: u16, rdata: &[u8]) -> Self {
            self.message.extend_from_slice(owner);
            self.message.extend_from_slice(&kind.to_be_bytes());
            self.message.extend_from_slice(&1u16.to_be_bytes());
            self.message.extend_from_slice(&300u32.to_be_bytes());
            self.message
                .extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            self.message.extend_from_slice(rdata);
            self.answers += 1;
            self
        }

        fn done(mut self) -> Vec<u8> {
            self.message[6..8].copy_from_slice(&self.answers.to_be_bytes());
            self.message
        }
    }

    const QUESTION_POINTER: [u8; 2] = [0xc0, 0x0c];

    #[test]
    fn address_queries_ask_one_recursive_question_and_read_its_answer() {
        let (parsed, message) = address_query(0x0102, "VPN.Example.com.", TYPE_AAAA).unwrap();
        assert_eq!(&message[..4], &[0x01, 0x02, 0x01, 0x00]);
        assert_eq!(parsed.name().as_deref(), Some("vpn.example.com"));
        assert_eq!(parsed.qtype, TYPE_AAAA);
        let address = "2001:db8::7".parse::<Ipv6Addr>().unwrap().octets();
        let reply = Reply::to(&message)
            .record(&QUESTION_POINTER, TYPE_AAAA, &address)
            .done();
        let answer = inspect_answer(&parsed, &reply).unwrap();
        assert_eq!(
            answer.addresses[0].address,
            "2001:db8::7".parse::<IpAddr>().unwrap()
        );
        // Another question's reply does not answer this one.
        let (other, _) = address_query(0x0102, "vpn.example.com", TYPE_A).unwrap();
        assert_eq!(inspect_answer(&other, &reply), Err(MessageError::Mismatch));
        for bad in ["", "under_score.example", "a..b", &"x".repeat(64)] {
            assert_eq!(
                address_query(1, bad, TYPE_A).unwrap_err(),
                MessageError::Malformed
            );
        }
        assert_eq!(
            address_query(1, "example.com", TYPE_CNAME).unwrap_err(),
            MessageError::Unsupported
        );
    }

    #[test]
    fn queries_need_one_standard_question() {
        let parsed = parse_query(&query("WWW.Example.com", TYPE_A)).unwrap();
        assert_eq!(parsed.name().as_deref(), Some("www.example.com"));
        assert_eq!(parsed.qtype, TYPE_A);
        let mut response = query("example.com", TYPE_A);
        response[2] |= 0x80;
        assert_eq!(parse_query(&response), Err(MessageError::Unsupported));
        let mut notify = query("example.com", TYPE_A);
        notify[2] |= 4 << 3;
        assert_eq!(parse_query(&notify), Err(MessageError::Unsupported));
        let mut two = query("example.com", TYPE_A);
        two[5] = 2;
        assert_eq!(parse_query(&two), Err(MessageError::Unsupported));
        assert_eq!(parse_query(&[0; 11]), Err(MessageError::Malformed));
        // A pointer has nothing to point back to in a question.
        let mut pointer = query("example.com", TYPE_A)[..12].to_vec();
        pointer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        assert_eq!(parse_query(&pointer), Err(MessageError::Malformed));
        let underscore = parse_query(&query("_dmarc.example.com", 16)).unwrap();
        assert_eq!(underscore.name(), None);
        assert_eq!(
            underscore.lookup_name().as_deref(),
            Some("_dmarc.example.com")
        );
    }

    #[test]
    fn follows_the_cname_chain_and_ignores_unrelated_owners() {
        let request = query("www.example.com", TYPE_A);
        let parsed = parse_query(&request).unwrap();
        let reply = Reply::to(&request)
            // An unrelated name's address appended by the resolver is ignored.
            .record(&name("evil.test"), TYPE_A, &[203, 0, 113, 66])
            .record(&name("cdn.example.net"), TYPE_A, &[198, 51, 100, 7])
            .record(&QUESTION_POINTER, TYPE_CNAME, &name("edge.example.org"))
            .record(
                &name("edge.example.org"),
                TYPE_CNAME,
                &name("CDN.example.net"),
            )
            .done();
        let answer = inspect_answer(&parsed, &reply).unwrap();
        assert_eq!(answer.aliases, ["edge.example.org", "cdn.example.net"]);
        assert_eq!(
            answer.addresses,
            [AnswerAddress {
                address: "198.51.100.7".parse().unwrap(),
                record: 1
            }]
        );
        assert_eq!(answer.rcode, 0);
        assert!(!answer.truncated);
    }

    #[test]
    fn names_outside_the_chain_are_listed_and_can_be_left_out() {
        let request = query("www.example.com", TYPE_A);
        let parsed = parse_query(&request).unwrap();
        let (shared, other) = ([203, 0, 113, 5], [203, 0, 113, 6]);
        let stray = |name: &str, same_address| Stray {
            name: name.into(),
            same_address,
        };
        let mut mixed = Reply::to(&request)
            .record(&QUESTION_POINTER, TYPE_CNAME, &name("edge.example.net"))
            .record(&name("edge.example.net"), TYPE_A, &shared)
            .record(&name("a.test"), TYPE_A, &shared)
            .record(&name("b.test"), TYPE_CNAME, &name("c.test"))
            .record(&name("c.test"), TYPE_CNAME, &name("a.test"))
            .record(&name("d.test"), TYPE_CNAME, &name("edge.example.net"))
            .record(&name("e.test"), TYPE_A, &other)
            .done();
        let answer = inspect_answer(&parsed, &mixed).unwrap();
        assert_eq!(answer.addresses.len(), 1);
        assert_eq!(
            answer.strays,
            [
                stray("a.test", true),
                stray("b.test", true),
                stray("c.test", true),
                stray("d.test", true),
                stray("e.test", false),
            ]
        );
        let clean = without_strays(&parsed, &mixed, &answer).unwrap();
        let again = inspect_answer(&parsed, &clean).unwrap();
        assert!(again.strays.is_empty());
        assert_eq!(
            (&again.aliases, &again.addresses),
            (&answer.aliases, &answer.addresses)
        );
        // A malformed one leads nowhere; it is no reason to refuse the answer.
        mixed.truncate(mixed.len() - 1);
        let length = mixed.len() - 4;
        mixed[length] = 3;
        let answer = inspect_answer(&parsed, &mixed).unwrap();
        assert_eq!(answer.strays.last(), Some(&stray("e.test", false)));

        // In the additional section: the answer section stays byte for byte.
        let service = query("_ldap._tcp.example.com", 33);
        let parsed = parse_query(&service).unwrap();
        let mut target = vec![0, 0, 0, 100, 1, 133];
        target.extend(name("dc.example.com"));
        let answers = Reply::to(&service)
            .record(&QUESTION_POINTER, 33, &target)
            .done();
        let mut glued = Reply::to(&service)
            .record(&QUESTION_POINTER, 33, &target)
            .record(&name("dc.example.com"), TYPE_A, &shared)
            .done();
        glued.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        glued[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 2]);
        let answer = inspect_answer(&parsed, &glued).unwrap();
        assert_eq!(answer.strays, [stray("dc.example.com", false)]);
        let clean = without_strays(&parsed, &glued, &answer).unwrap();
        assert_eq!(clean[HEADER..answers.len()], answers[HEADER..]);
        let again = inspect_answer(&parsed, &clean).unwrap();
        assert!(again.strays.is_empty() && again.additional_opt.is_some());
        assert_eq!(u16_at(&clean, 6).unwrap(), 1);
    }

    #[test]
    fn a_dname_is_left_out_and_its_cname_kept() {
        let request = query("www.example.com", TYPE_A);
        let parsed = parse_query(&request).unwrap();
        let reply = Reply::to(&request)
            .record(&name("example.com"), TYPE_DNAME, &name("example.net"))
            .record(&QUESTION_POINTER, TYPE_CNAME, &name("www.example.net"))
            .record(&name("www.example.net"), TYPE_A, &[203, 0, 113, 5])
            .done();
        let answer = inspect_answer(&parsed, &reply).unwrap();
        assert!(answer.renames && answer.strays.is_empty());
        let clean = without_strays(&parsed, &reply, &answer).unwrap();
        let again = inspect_answer(&parsed, &clean).unwrap();
        assert!(!again.renames);
        assert_eq!(again.aliases, ["www.example.net"]);
        assert_eq!(again.addresses[0].address, answer.addresses[0].address);
    }

    #[test]
    fn an_answer_with_too_many_addresses_is_refused() {
        let request = query("example.com", TYPE_HTTPS);
        let parsed = parse_query(&request).unwrap();
        let reply = |count: usize| {
            let hints = vec![[192, 0, 2, 7]; count];
            Reply::to(&request)
                .record(&QUESTION_POINTER, TYPE_HTTPS, &https_rdata(1, &hints, &[]))
                .done()
        };
        assert!(inspect_answer(&parsed, &reply(MAX_ADDRESSES)).is_ok());
        assert_eq!(
            inspect_answer(&parsed, &reply(MAX_ADDRESSES + 1)),
            Err(MessageError::Unsupported)
        );
    }

    #[test]
    fn answers_must_match_the_query() {
        let request = query("example.com", TYPE_A);
        let parsed = parse_query(&request).unwrap();
        let good = Reply::to(&request)
            .record(&QUESTION_POINTER, TYPE_A, &[192, 0, 2, 1])
            .done();
        assert!(inspect_answer(&parsed, &good).is_ok());
        let mut wrong_id = good.clone();
        wrong_id[1] ^= 1;
        assert_eq!(
            inspect_answer(&parsed, &wrong_id),
            Err(MessageError::Mismatch)
        );
        let other = Reply::to(&query("example.org", TYPE_A)).done();
        assert_eq!(inspect_answer(&parsed, &other), Err(MessageError::Mismatch));
        let mut trailing = good.clone();
        trailing.push(0);
        assert_eq!(
            inspect_answer(&parsed, &trailing),
            Err(MessageError::Malformed)
        );
        let short_a = Reply::to(&request)
            .record(&QUESTION_POINTER, TYPE_A, &[192, 0, 2])
            .done();
        assert_eq!(
            inspect_answer(&parsed, &short_a),
            Err(MessageError::Malformed)
        );
        // A forward or self pointer could loop.
        let looping = Reply::to(&request)
            .record(&[0xc0, 0xff], TYPE_A, &[192, 0, 2, 1])
            .done();
        assert_eq!(
            inspect_answer(&parsed, &looping),
            Err(MessageError::Malformed)
        );
    }

    fn https_rdata(priority: u16, v4: &[[u8; 4]], v6: &[[u8; 16]]) -> Vec<u8> {
        let mut rdata = priority.to_be_bytes().to_vec();
        rdata.push(0);
        // alpn=h2 first, to show unknown keys are skipped.
        rdata.extend_from_slice(&[0, 1, 0, 3, 2, b'h', b'2']);
        if !v4.is_empty() {
            rdata.extend_from_slice(&KEY_IPV4HINT.to_be_bytes());
            rdata.extend_from_slice(&((v4.len() * 4) as u16).to_be_bytes());
            v4.iter()
                .for_each(|address| rdata.extend_from_slice(address));
        }
        if !v6.is_empty() {
            rdata.extend_from_slice(&KEY_IPV6HINT.to_be_bytes());
            rdata.extend_from_slice(&((v6.len() * 16) as u16).to_be_bytes());
            v6.iter()
                .for_each(|address| rdata.extend_from_slice(address));
        }
        rdata
    }

    #[test]
    fn https_hints_are_addresses_too() {
        let request = query("example.com", TYPE_HTTPS);
        let parsed = parse_query(&request).unwrap();
        let v6: Ipv6Addr = "2001:db8::7".parse().unwrap();
        let reply = Reply::to(&request)
            .record(
                &QUESTION_POINTER,
                TYPE_HTTPS,
                &https_rdata(1, &[[192, 0, 2, 7], [192, 0, 2, 8]], &[v6.octets()]),
            )
            .record(&QUESTION_POINTER, TYPE_HTTPS, &https_rdata(0, &[], &[]))
            .done();
        let answer = inspect_answer(&parsed, &reply).unwrap();
        let found: Vec<_> = answer
            .addresses
            .iter()
            .map(|found| (found.address.to_string(), found.record))
            .collect();
        assert_eq!(
            found,
            [
                ("192.0.2.7".into(), 0),
                ("192.0.2.8".into(), 0),
                ("2001:db8::7".into(), 0)
            ]
        );
        let broken = Reply::to(&request)
            .record(
                &QUESTION_POINTER,
                TYPE_HTTPS,
                &[0, 1, 0, 0, 4, 0, 3, 1, 2, 3],
            )
            .done();
        assert_eq!(
            inspect_answer(&parsed, &broken),
            Err(MessageError::Malformed)
        );
    }

    /// Service data that names `target`, with no hints.
    fn service_at(priority: u16, target: &str) -> Vec<u8> {
        let mut rdata = priority.to_be_bytes().to_vec();
        rdata.extend(name(target));
        rdata
    }

    #[test]
    fn a_services_target_is_an_alias_of_the_name_it_serves() {
        let request = query("www.example.com", TYPE_HTTPS);
        let parsed = parse_query(&request).unwrap();
        // Out of order, through a CNAME, an alias and a service.
        let reply = Reply::to(&request)
            .record(
                &name("alias.example.net"),
                TYPE_HTTPS,
                &service_at(1, "Pool.example.net"),
            )
            .record(
                &name("edge.example.net"),
                TYPE_HTTPS,
                &service_at(0, "alias.example.net"),
            )
            .record(&QUESTION_POINTER, TYPE_CNAME, &name("edge.example.net"))
            .record(&name("pool.example.net"), TYPE_A, &[192, 0, 2, 7])
            .done();
        let answer = inspect_answer(&parsed, &reply).unwrap();
        assert_eq!(
            answer.aliases,
            ["edge.example.net", "alias.example.net", "pool.example.net"]
        );
        assert_eq!(answer.addresses.len(), 1);
        assert!(answer.strays.is_empty() && !answer.addressed_beside);
        assert_eq!(answer.alias_ttl(), 300);
        // The data of a service stays as it was in a rebuilt answer.
        let rebuilt = without_records(&parsed, &reply, &answer, &BTreeSet::from([3])).unwrap();
        let read = inspect_answer(&parsed, &rebuilt).unwrap();
        assert_eq!(read.aliases, answer.aliases);
        assert!(read.addresses.is_empty());

        // The root stands for the owner, or for no service at all.
        for priority in [0, 1] {
            let reply = Reply::to(&request)
                .record(&QUESTION_POINTER, TYPE_HTTPS, &service_at(priority, ""))
                .done();
            let answer = inspect_answer(&parsed, &reply).unwrap();
            assert!(answer.aliases.is_empty() && answer.alias_ttl() == 0);
        }
        // An unrelated name's service leads nowhere.
        let reply = Reply::to(&request)
            .record(
                &name("other.test"),
                TYPE_SVCB,
                &service_at(1, "target.test"),
            )
            .done();
        assert!(inspect_answer(&parsed, &reply).unwrap().aliases.is_empty());
    }

    #[test]
    fn a_chain_of_services_is_bounded_like_one_of_cnames() {
        let request = query("example.com", TYPE_HTTPS);
        let parsed = parse_query(&request).unwrap();
        for (targets, accepted) in [(MAX_CHAIN, true), (MAX_CHAIN + 1, false)] {
            let reply = (0..targets).fold(Reply::to(&request), |reply, index| {
                let target = service_at(1, &format!("s{index}.example.net"));
                reply.record(&QUESTION_POINTER, TYPE_HTTPS, &target)
            });
            let answer = inspect_answer(&parsed, &reply.done());
            match accepted {
                true => assert_eq!(answer.unwrap().aliases.len(), targets),
                false => assert_eq!(answer, Err(MessageError::Unsupported)),
            }
        }
    }

    #[test]
    fn an_address_of_the_chain_outside_the_answer_section_is_reported() {
        let request = query("example.com", TYPE_HTTPS);
        let parsed = parse_query(&request).unwrap();
        for (owner, beside) in [("svc.example.net", true), ("other.test", false)] {
            let mut reply = Reply::to(&request)
                .record(
                    &QUESTION_POINTER,
                    TYPE_HTTPS,
                    &service_at(1, "svc.example.net"),
                )
                .record(&name(owner), TYPE_A, &[192, 0, 2, 7])
                .done();
            // The second record is an additional one.
            (reply[7], reply[11]) = (1, 1);
            let answer = inspect_answer(&parsed, &reply).unwrap();
            assert_eq!(answer.addressed_beside, beside, "{owner}");
            assert!(answer.addresses.is_empty());
            let clean = without_strays(&parsed, &reply, &answer).unwrap();
            let read = inspect_answer(&parsed, &clean).unwrap();
            assert!(!read.addressed_beside && read.stray_addresses.is_empty());
            assert_eq!(read.aliases, ["svc.example.net"]);
        }
    }

    #[test]
    fn withheld_records_leave_a_consistent_answer() {
        let request = query("www.example.com", TYPE_AAAA);
        let parsed = parse_query(&request).unwrap();
        let first: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let second: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let mut reply = Reply::to(&request)
            .record(&QUESTION_POINTER, TYPE_CNAME, &name("edge.example.net"))
            .record(&name("edge.example.net"), TYPE_AAAA, &first.octets())
            .record(&name("edge.example.net"), TYPE_AAAA, &second.octets())
            .record(&name("unrelated.test"), 16, b"\x03abc")
            .done();
        // Authority and an OPT in additional.
        reply[10..12].copy_from_slice(&1u16.to_be_bytes());
        reply.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        let answer = inspect_answer(&parsed, &reply).unwrap();
        assert_eq!(answer.addresses.len(), 2);
        assert_eq!(answer.ttl(answer.addresses[0].record), Some(300));
        assert_eq!(answer.ttl(99), None);
        let rebuilt = without_records(&parsed, &reply, &answer, &BTreeSet::from([1])).unwrap();
        let again = inspect_answer(&parsed, &rebuilt).unwrap();
        assert_eq!(
            again
                .addresses
                .iter()
                .map(|found| found.address)
                .collect::<Vec<_>>(),
            [IpAddr::V6(second)]
        );
        // CNAME and the remaining AAAA; the unrelated record is gone; OPT kept.
        assert_eq!(u16_at(&rebuilt, 6).unwrap(), 2);
        assert_eq!(u16_at(&rebuilt, 10).unwrap(), 1);
        assert_eq!(&rebuilt[..4], &reply[..4]);
        // An OPT record whose owner is a pointer would point into other data.
        let opt = reply.len() - 11;
        reply.splice(opt..=opt, QUESTION_POINTER);
        assert_eq!(
            inspect_answer(&parsed, &reply),
            Err(MessageError::Malformed)
        );
    }

    #[test]
    fn failure_replies_echo_the_question() {
        let request = query("use-application-dns.net", TYPE_A);
        let parsed = parse_query(&request).unwrap();
        let reply = reply_with(&parsed, &request, RCODE_NXDOMAIN);
        let answer = inspect_answer(&parsed, &reply).unwrap();
        assert_eq!(answer.rcode, RCODE_NXDOMAIN);
        assert!(answer.addresses.is_empty());
        assert_eq!(reply[2] & 0x01, 1, "keeps RD");

        // A message too short for the question: rebuilt from the query.
        let short = reply_with(&parsed, &[0; 3], RCODE_SERVFAIL);
        let answer = inspect_answer(&parsed, &short).unwrap();
        assert_eq!(answer.rcode, RCODE_SERVFAIL);
        assert_eq!(short[2] & 0x01, 0);
        assert_eq!(&short[HEADER..], &request[HEADER..parsed.question_end]);
    }

    #[test]
    fn a_label_holding_a_dot_is_not_a_hostname() {
        let mut request = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        request.push(12);
        request.extend_from_slice(b"bank.example");
        request.extend_from_slice(&[0, 0, 1, 0, 1]);
        assert_eq!(parse_query(&request).unwrap().name(), None);
        assert_eq!(parse_query(&request).unwrap().lookup_name(), None);
        // Nor is such a CNAME target an alias.
        let request = query("www.example.com", TYPE_A);
        let parsed = parse_query(&request).unwrap();
        let mut target = vec![12];
        target.extend_from_slice(b"bank.example");
        target.push(0);
        let reply = Reply::to(&request)
            .record(&QUESTION_POINTER, TYPE_CNAME, &target)
            .done();
        assert!(inspect_answer(&parsed, &reply).unwrap().aliases.is_empty());
    }

    #[test]
    fn addresses_are_replaced_in_records_and_service_hints() {
        let request = query("www.example.com", TYPE_HTTPS);
        let parsed = parse_query(&request).unwrap();
        let mut service = vec![0, 1, 0];
        service.extend([0, 1, 0, 3, 2, b'h', b'2']);
        service.extend([0, 4, 0, 8, 203, 0, 113, 5, 203, 0, 113, 6]);
        let hint = "2001:db8::5".parse::<Ipv6Addr>().unwrap();
        service.extend([0, 6, 0, 16]);
        service.extend(hint.octets());
        let mut reply = Reply::to(&request)
            .record(&QUESTION_POINTER, TYPE_CNAME, &name("edge.example.net"))
            .record(&name("edge.example.net"), TYPE_HTTPS, &service)
            .record(&name("edge.example.net"), TYPE_A, &[203, 0, 113, 7])
            .record(&name("evil.test"), TYPE_A, &[203, 0, 113, 5])
            .done();
        reply[3] |= AUTHENTIC_DATA;
        let answer = inspect_answer(&parsed, &reply).unwrap();
        let address = |text: &str| text.parse::<IpAddr>().unwrap();
        let read = |message: &[u8]| {
            let answer = inspect_answer(&parsed, message).unwrap();
            assert!(answer.strays.is_empty());
            assert_eq!(answer.aliases, ["edge.example.net"]);
            assert!((0..answer.records.len()).all(|record| answer.ttl(record) <= Some(60)));
            answer
                .addresses
                .iter()
                .map(|found| found.address)
                .collect::<Vec<_>>()
        };
        let replaced = readdressed(&parsed, &reply, &answer, 60, |found| {
            if found == address("203.0.113.6") {
                Readdressed::Instead(address("198.18.0.2"))
            } else if found == address("2001:db8::5") {
                Readdressed::Instead(address("2001:db8:1::2"))
            } else {
                Readdressed::Same
            }
        })
        .unwrap()
        .unwrap();
        assert_eq!(
            read(&replaced),
            ["203.0.113.5", "198.18.0.2", "2001:db8:1::2", "203.0.113.7"].map(address)
        );
        assert_eq!(replaced[3] & AUTHENTIC_DATA, 0);
        // A record with an address that may not be told goes whole.
        let withheld = readdressed(&parsed, &reply, &answer, 60, |found| {
            if found == address("203.0.113.6") {
                Readdressed::Withheld
            } else {
                Readdressed::Same
            }
        });
        assert_eq!(read(&withheld.unwrap().unwrap()), [address("203.0.113.7")]);
        assert_eq!(
            readdressed(&parsed, &reply, &answer, 60, |_| Readdressed::Same),
            Ok(None)
        );
    }

    #[test]
    fn an_address_told_beside_the_answer_is_left_out_when_it_would_change() {
        let request = query("example.com", 15);
        let parsed = parse_query(&request).unwrap();
        let exchange = [&[0, 10][..], &name("mail.example.com")].concat();
        let answer_alone = Reply::to(&request)
            .record(&QUESTION_POINTER, 15, &exchange)
            .done();
        let mut reply = Reply::to(&request)
            .record(&QUESTION_POINTER, 15, &exchange)
            .record(&name("mail.example.com"), TYPE_A, &[203, 0, 113, 5])
            .done();
        (reply[7], reply[11]) = (1, 1);
        let answer = inspect_answer(&parsed, &reply).unwrap();
        let changed = |last: u8| {
            readdressed(&parsed, &reply, &answer, 60, |found| {
                if found == IpAddr::from([203, 0, 113, last]) {
                    Readdressed::Instead(IpAddr::from([198, 18, 0, 2]))
                } else {
                    Readdressed::Same
                }
            })
        };
        assert_eq!(changed(5), Ok(Some(answer_alone)));
        assert_eq!(changed(6), Ok(None));
    }

    #[test]
    fn a_relayed_query_has_our_id_and_room_and_only_its_reply_matches() {
        let mut request = query("www.example.com", TYPE_A);
        let parsed = parse_query(&request).unwrap();
        assert_eq!(query_edns(&parsed, &request).unwrap().unwrap().size, 1232);
        // A cookie, which is the client's and its resolver's alone.
        *request.last_mut().unwrap() = 12;
        request.extend([0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8]);
        let relayed = relayed_query(&parsed, &request, 0xbeef, 1000);
        let read = parse_query(&relayed).unwrap();
        assert_eq!((read.id, read.name()), (0xbeef, parsed.name()));
        let edns = query_edns(&read, &relayed).unwrap().unwrap();
        assert_eq!((edns.size, edns.dnssec), (1000, false));
        assert!(
            !relayed
                .windows(8)
                .any(|part| part == [1, 2, 3, 4, 5, 6, 7, 8])
        );

        let reply = Reply::to(&relayed).done();
        assert!(is_reply_to(&parsed, 0xbeef, &reply));
        assert!(!is_reply_to(&parsed, 0xbeee, &reply));
        assert!(!is_reply_to(&parsed, 0xbeef, &relayed));
        let other = parse_query(&query("www.example.org", TYPE_A)).unwrap();
        assert!(!is_reply_to(&other, 0xbeef, &reply));
        let other = parse_query(&query("www.example.com", TYPE_AAAA)).unwrap();
        assert!(!is_reply_to(&other, 0xbeef, &reply));
    }

    #[test]
    fn an_answer_fits_the_client_with_fewer_addresses_or_says_it_is_cut() {
        let request = query("www.example.com", TYPE_A);
        let parsed = parse_query(&request).unwrap();
        let mut reply = Reply::to(&request);
        for last in 0..100 {
            reply = reply.record(&QUESTION_POINTER, TYPE_A, &[203, 0, 113, last]);
        }
        let mut reply = reply.done();
        reply[2] |= TRUNCATED;
        reply.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
        reply[11] = 1;
        let edns = query_edns(&parsed, &request).unwrap();
        for (edns, longest) in [(edns, 1232), (None, 512)] {
            let short = fitted(&parsed, &reply, edns, longest).unwrap();
            assert!(short.len() <= longest);
            let answer = inspect_answer(&parsed, &short).unwrap();
            assert!(!answer.truncated && answer.addresses.len() > 10);
            assert_eq!(answer.addresses[0].address.to_string(), "203.0.113.0");
            assert_eq!(answer.additional_opt.is_some(), edns.is_some());
        }
        // One that fits stays as it is, but for the record nobody asked for.
        let small = {
            let mut small = Reply::to(&request)
                .record(&QUESTION_POINTER, TYPE_A, &[203, 0, 113, 5])
                .done();
            small.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
            small[11] = 1;
            small
        };
        assert_eq!(fitted(&parsed, &small, edns, 1232).unwrap(), small);
        let plain = fitted(&parsed, &small, None, 512).unwrap();
        assert_eq!(plain.len(), small.len() - 11);
        assert_eq!(inspect_answer(&parsed, &plain).unwrap().addresses.len(), 1);

        let text = query("www.example.com", 16);
        let parsed = parse_query(&text).unwrap();
        let long = Reply::to(&text)
            .record(&QUESTION_POINTER, 16, &[b'x'; 900])
            .done();
        let cut = fitted(&parsed, &long, None, 512).unwrap();
        let answer = inspect_answer(&parsed, &cut).unwrap();
        assert!(answer.truncated && answer.records.is_empty());
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        let request = query("example.com", TYPE_A);
        let parsed = parse_query(&request).unwrap();
        let good = Reply::to(&request)
            .record(&QUESTION_POINTER, TYPE_A, &[192, 0, 2, 1])
            .record(
                &QUESTION_POINTER,
                TYPE_HTTPS,
                &https_rdata(1, &[[192, 0, 2, 7]], &[]),
            )
            .done();
        // Every truncation and every single-byte corruption.
        for end in 0..good.len() {
            let _ = inspect_answer(&parsed, &good[..end]);
            let _ = parse_query(&good[..end]);
        }
        for index in 0..good.len() {
            for value in [0x00, 0x01, 0x3f, 0x40, 0xc0, 0xff] {
                let mut corrupt = good.clone();
                corrupt[index] = value;
                if let Ok(answer) = inspect_answer(&parsed, &corrupt) {
                    let _ = without_records(&parsed, &corrupt, &answer, &BTreeSet::from([0]));
                    let _ = without_strays(&parsed, &corrupt, &answer);
                    let _ = readdressed(&parsed, &corrupt, &answer, 60, |_| {
                        Readdressed::Instead("198.18.0.2".parse().unwrap())
                    });
                }
                let _ = fitted(&parsed, &corrupt, None, 40);
                let mut asked = request.clone();
                if let Some(byte) = asked.get_mut(index) {
                    *byte = value;
                }
                if let Ok(query) = parse_query(&asked) {
                    let _ = relayed_query(&query, &asked, 1, 1232);
                }
                let _ = parse_query(&corrupt);
            }
        }
    }

    #[test]
    fn an_address_reply_names_only_the_question() {
        let message = query("login.example.com", TYPE_A);
        let parsed = parse_query(&message).unwrap();
        let addresses = [
            "203.0.113.9".parse().unwrap(),
            "2001:db8::9".parse().unwrap(),
            "203.0.113.10".parse().unwrap(),
        ];
        let reply = address_reply(&parsed, &message, &addresses, 60);
        let answer = inspect_answer(&parsed, &reply).unwrap();
        assert_eq!((answer.rcode, answer.truncated), (0, false));
        assert!(answer.aliases.is_empty());
        let found: Vec<_> = answer.addresses.iter().map(|found| found.address).collect();
        assert_eq!(found, [addresses[0], addresses[2]]);
        assert_eq!(answer.ttl(0), Some(60));
        let empty = address_reply(&parsed, &message, &[], 60);
        assert!(
            inspect_answer(&parsed, &empty)
                .unwrap()
                .addresses
                .is_empty()
        );
    }
}
