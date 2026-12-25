//! One request from the app and its reply, as the system carries them between
//! two processes: the JSON of a desktop's socket without the length before it.
use mastervpn_ipc::{Request, Response, frame};
use zeroize::Zeroizing;

/// `None` for what is no request, which a desktop's controller hangs up on.
pub(crate) async fn answer(
    request: &[u8],
    controller: impl AsyncFnOnce(Request) -> Response,
) -> Option<Zeroizing<Vec<u8>>> {
    let request = frame::decode(request).ok()?;
    frame::encode_body(&controller(request).await).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastervpn_ipc::{
        Command, ErrorCode, PROTOCOL_VERSION,
        client::{ClientError, decode_reply},
    };

    async fn busy(request: Request) -> Response {
        assert!(matches!(request.command, Command::Status {}));
        Response {
            protocol_version: PROTOCOL_VERSION,
            request_id: request.request_id,
            result: Err(ErrorCode::Busy),
        }
    }

    #[tokio::test]
    async fn a_request_and_its_reply_cross_as_the_client_writes_and_reads_them() {
        let request = frame::encode_body(&Request::status(3)).unwrap();
        let reply = answer(&request, busy).await.unwrap();
        assert!(matches!(
            decode_reply(&reply, frame::MAX_REPLY_BYTES, 3),
            Err(ClientError::Busy)
        ));
    }

    #[tokio::test]
    async fn what_is_no_request_never_reaches_the_controller() {
        let framed = frame::encode(&Request::status(3)).unwrap();
        let oversized = vec![b' '; frame::MAX_MESSAGE_BYTES + 1];
        for bad in [b"".as_slice(), b"{}", &framed, &oversized] {
            let reply = answer(bad, async |_| panic!("not a request")).await;
            assert!(reply.is_none());
        }
    }
}
