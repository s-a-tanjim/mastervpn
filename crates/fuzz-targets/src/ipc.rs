use mastervpn_core::authentication::displayable;
use mastervpn_ipc::{
    PROTOCOL_VERSION, Reply, Request, Response,
    client::read_reply,
    frame::{self, MAX_LOG_BYTES, MAX_MESSAGE_BYTES, MAX_REPLY_BYTES, MAX_STATUS_BYTES},
};
use serde_json::Value;
use std::{
    pin::pin,
    task::{Context, Poll, Waker},
};

/// The output of a read from a byte slice, which never waits.
fn now<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("a read from memory waited"),
    }
}

/// The body of a frame that was accepted with `limit`.
fn body(data: &[u8], limit: usize) -> &[u8] {
    let length = u32::from_be_bytes(data[..4].try_into().unwrap()) as usize;
    assert!((1..=limit).contains(&length));
    &data[4..4 + length]
}

/// `value` with an unknown field in the object at each of `paths`.
fn with_unknown_fields(value: &Value, paths: &[&str]) -> Vec<Vec<u8>> {
    paths
        .iter()
        .filter_map(|path| {
            let mut changed = value.clone();
            changed
                .pointer_mut(path)?
                .as_object_mut()?
                .insert("unexpected".into(), Value::Null);
            Some(serde_json::to_vec(&changed).unwrap())
        })
        .collect()
}

/// Input: what a local program writes to the controller's socket or pipe.
pub fn ipc_request(data: &[u8]) -> bool {
    let read = |limit| now(frame::read_bounded::<Request>(&mut &data[..], limit));
    let Ok(request) = read(MAX_MESSAGE_BYTES) else {
        assert!(read(MAX_STATUS_BYTES).is_err());
        return false;
    };
    let body = body(data, MAX_MESSAGE_BYTES);
    // An unauthorized caller gets the small limit.
    assert_eq!(
        read(MAX_STATUS_BYTES).is_ok(),
        body.len() <= MAX_STATUS_BYTES
    );
    let value: Value = serde_json::from_slice(body).unwrap();
    for changed in with_unknown_fields(
        &value,
        &[
            "",
            "/command",
            "/command/configuration",
            "/command/domains",
            "/command/dns",
            "/command/dns/resolvers/0",
            "/command/dns/assignments/0",
            "/command/configuration/webSignIn",
            "/command/configuration/domains",
            "/command/configuration/dns",
            "/command/configuration/dns/resolvers/0",
            "/command/configuration/dns/assignments/0",
            "/command/request",
            "/command/request/connections/0",
            "/command/request/connections/0/ipv4",
            "/command/request/connections/0/ipv4/routes/0",
        ],
    ) {
        assert!(frame::decode::<Request>(&changed).is_err());
    }
    // Defaults that the caller left out may push it past the limit.
    if let Ok(encoded) = frame::encode(&request) {
        let again: Request = now(frame::read(&mut encoded.as_slice())).unwrap();
        assert!(*frame::encode(&again).unwrap() == *encoded);
    } else {
        assert!(body.len() > MAX_MESSAGE_BYTES - 1024);
    }
    true
}

/// Input: what a program posing as the controller answers. Accepted means
/// it decodes as some response, whatever its version.
pub fn ipc_reply(data: &[u8]) -> bool {
    const REQUEST: u64 = 1;
    for limit in [MAX_REPLY_BYTES, MAX_LOG_BYTES] {
        let response = now(frame::read_bounded::<Response>(&mut &data[..], limit));
        let reply = now(read_reply(&mut &data[..], limit, REQUEST));
        let Ok(response) = response else {
            assert!(reply.is_err());
            continue;
        };
        body(data, limit);
        assert_eq!(
            reply.is_ok(),
            response.protocol_version == PROTOCOL_VERSION
                && response.request_id == REQUEST
                && response.result.is_ok()
        );
        if let Ok(Reply::Authentication(prompt)) = response.result
            && prompt.validate_for(&prompt.session_id).is_ok()
        {
            assert!((1..=1024).contains(&prompt.prompt.len()));
            assert!(displayable(&prompt.prompt));
        }
        return true;
    }
    false
}
