//! The bounded DNS message handling the domain-rule forwarder needs: one
//! question, the answer's CNAME chain, A/AAAA records, and HTTPS/SVCB address
//! hints. Everything else is relayed untouched or, when records must be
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

/// A hostname outside the question's CNAME chain that a record of the message,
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
    /// The hostnames the question's CNAME chain leads to, normalized.
    pub aliases: Vec<String>,
    pub strays: Vec<Stray>,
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

    /// The longest TTL, in seconds, of the CNAME records that led to
    /// `aliases`: how long a cache may ask for one of them by name.
    pub fn alias_ttl(&self) -> u32 {
        self.records
            .iter()
            .filter(|record| record.kind == TYPE_CNAME && record.in_chain)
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
    rdata: (usize, usize),
    in_chain: bool,
}

/// Lowercased wire labels of a name.
type Labels = Vec<Vec<u8>>;

/// Checks that `message` answers `query` and collects the addresses of the
/// question's CNAME chain. Records owned by other names add no address: a
/// resolver cannot place an unrelated name's address by appending it. Their
/// owners are listed as [`Answer::strays`].
pub fn inspect_answer(query: &Query, message: &[u8]) -> Result<Answer, MessageError> {
    if message.len() < HEADER || message.len() > MAX_MESSAGE {
        return Err(MessageError::Malformed);
    }
    let flags = u16_at(message, 2)?;
    if u16_at(message, 0)? != query.id || flags & 0x8000 == 0 || (flags >> 11) & 0xf != 0 {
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
    let answers = usize::from(u16_at(message, 6)?);
    let authority = usize::from(u16_at(message, 8)?);
    let additional = usize::from(u16_at(message, 10)?);
    if answers + authority + additional > MAX_RECORDS {
        return Err(MessageError::Unsupported);
    }
    let mut offset = offset + 4;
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
            if record.kind == TYPE_CNAME
                && record.class == CLASS_IN
                && chain.contains(&record.owner)
                && let Some(target) = &record.target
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
    let rdata = &message[record.rdata.0..record.rdata.1];
    Ok(match record.kind {
        TYPE_A => {
            let octets: [u8; 4] = rdata.try_into().map_err(|_| MessageError::Malformed)?;
            vec![IpAddr::V4(Ipv4Addr::from(octets))]
        }
        TYPE_AAAA => {
            let octets: [u8; 16] = rdata.try_into().map_err(|_| MessageError::Malformed)?;
            vec![IpAddr::V6(Ipv6Addr::from(octets))]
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
    // Names that lead to one of the addresses, followed back along the CNAMEs.
    let mut leading: Vec<&Labels> = Vec::new();
    if !addresses.is_empty() {
        leading.extend(chain);
    }
    for record in records.filter(|record| names_a_host(record)) {
        if chain.contains(&record.owner) {
            continue;
        }
        owners.insert(&record.owner);
        if let Some(target) = &record.target {
            aliased.entry(target).or_default().push(&record.owner);
        } else if record_addresses(record, message)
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
    let mut output = Vec::with_capacity(message.len());
    output.extend_from_slice(&message[..4]);
    output.extend_from_slice(&1u16.to_be_bytes());
    output.extend_from_slice(&[0; 6]);
    write_name(&mut output, &query.labels);
    output.extend_from_slice(&query.qtype.to_be_bytes());
    output.extend_from_slice(&query.qclass.to_be_bytes());
    let mut kept = 0u16;
    for (index, record) in answer.records.iter().enumerate() {
        if !record.in_chain || drop.contains(&index) {
            continue;
        }
        write_name(&mut output, &record.owner);
        output.extend_from_slice(&record.kind.to_be_bytes());
        output.extend_from_slice(&record.class.to_be_bytes());
        output.extend_from_slice(&record.ttl.to_be_bytes());
        let rdata = match &record.target {
            Some(target) => {
                let mut name = Vec::new();
                write_name(&mut name, target);
                name
            }
            None => message[record.rdata.0..record.rdata.1].to_vec(),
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
    Ok((
        Record {
            owner,
            kind,
            class,
            ttl,
            target,
            rdata: (start, end),
            in_chain: false,
        },
        end,
    ))
}

/// ipv4hint and ipv6hint values of one SVCB/HTTPS record (RFC 9460).
fn service_hints(rdata: &[u8]) -> Result<Vec<IpAddr>, MessageError> {
    let priority = u16_at(rdata, 0)?;
    // The target name is never compressed in SVCB rdata.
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
                for chunk in value.as_chunks::<4>().0 {
                    addresses.push(IpAddr::V4((*chunk).into()));
                }
            }
            KEY_IPV6HINT => {
                if value.is_empty() || value.len() % 16 != 0 {
                    return Err(MessageError::Malformed);
                }
                for chunk in value.as_chunks::<16>().0 {
                    addresses.push(IpAddr::V6((*chunk).into()));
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
