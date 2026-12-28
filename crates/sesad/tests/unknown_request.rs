//! A request frame this daemon does not know (a newer client, e.g. a 0.2.14 desktop talking to a
//! 0.2.12 hub) is answered with an error and the connection stays open.

// Test code: a panic is the failure report.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure report"
)]

mod common;

use common::{BASE_CONFIG, H};
use sesa_ipc::proto::*;
use sesad::accounts::MockFactory;

#[tokio::test]
async fn an_unknown_request_gets_an_error_and_keeps_the_connection() {
    let h = H::start(BASE_CONFIG, MockFactory::new().unlocked()).await;
    let mut ap = h.approver().await;
    ap.send_json(serde_json::json!({
        "id": 4242,
        "body": {"type": "request_from_the_future", "x": 1}
    }))
    .await;
    match ap.recv(4242).await {
        Response::Error { code, message } => {
            assert_eq!(code, ErrorCode::Unsupported);
            assert!(message.contains("request_from_the_future"), "{message}");
            assert!(message.contains("update it"), "{message}");
        }
        other => panic!("expected an error, got {other:?}"),
    }
    // the connection still works
    assert!(matches!(ap.call(Request::Status).await, Response::Status { .. }));
}
