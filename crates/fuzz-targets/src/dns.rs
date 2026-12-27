use mastervpn_core::domain::{message::*, normalize_query_name};
use std::collections::BTreeSet;

fn assert_hostname(name: &str) {
    assert_eq!(normalize_query_name(name).as_deref(), Some(name));
}

/// Input: a DNS message an application sends to the forwarder.
pub fn dns_query(data: &[u8]) -> bool {
    let Ok(query) = parse_query(data) else {
        return false;
    };
    if let Some(name) = query.name() {
        assert_hostname(&name);
    }
    // What the forwarder answers itself belongs to the question, also when
    // the query is no longer at hand.
    for message in [data, &[]] {
        for rcode in [RCODE_SERVFAIL, RCODE_NXDOMAIN] {
            let reply = reply_with(&query, message, rcode);
            let answer = inspect_answer(&query, &reply).unwrap();
            assert!(answer.rcode == rcode && answer.addresses.is_empty());
        }
    }
    true
}

/// The query that `answer` claims to answer.
fn question_of(answer: &[u8]) -> Option<Query> {
    let mut message = answer.to_vec();
    // The same ID and question: a standard query with nothing answered yet.
    message.get_mut(2..12)?.fill(0);
    message[5] = 1;
    parse_query(&message).ok()
}

/// Input: a DNS message from a resolver, checked against its own question.
pub fn dns_answer(data: &[u8]) -> bool {
    let Some(query) = question_of(data) else {
        return false;
    };
    let Ok(answer) = inspect_answer(&query, data) else {
        return false;
    };
    answer.aliases.iter().for_each(|name| assert_hostname(name));
    let holders: BTreeSet<usize> = answer.addresses.iter().map(|found| found.record).collect();
    let first = holders.first().copied().into_iter().collect();
    for withheld in [BTreeSet::new(), first, holders] {
        // Names are written out in full, so the result can outgrow a message.
        let Ok(rebuilt) = without_records(&query, data, &answer, &withheld) else {
            continue;
        };
        let again = inspect_answer(&query, &rebuilt).unwrap();
        assert_eq!(
            (again.rcode, again.truncated, &again.aliases),
            (answer.rcode, answer.truncated, &answer.aliases)
        );
        let kept = answer
            .addresses
            .iter()
            .filter(|found| !withheld.contains(&found.record));
        assert!(
            kept.map(|found| (found.address, answer.ttl(found.record)))
                .eq(again
                    .addresses
                    .iter()
                    .map(|found| (found.address, again.ttl(found.record))))
        );
    }
    true
}
