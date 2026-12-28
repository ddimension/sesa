//! Notification hub (`SignalR` over websocket, `MessagePack` protocol): frame decoding.

use rmpv::Value;
use uuid::Uuid;

/// Handshake sent right after connecting (record separator terminated).
pub const HANDSHAKE: &str = "{\"protocol\":\"messagepack\",\"version\":1}\u{1e}";
/// `SignalR` ping message: length prefix 2, array(1) [6].
pub const PING: [u8; 3] = [0x02, 0x91, 0x06];

/// `UpdateType` values of the Bitwarden notification protocol we care about.
pub mod update_type {
    /// A cipher changed.
    pub const SYNC_CIPHER_UPDATE: i64 = 0;
    /// A cipher was added.
    pub const SYNC_CIPHER_CREATE: i64 = 1;
    /// A login was deleted.
    pub const SYNC_LOGIN_DELETE: i64 = 2;
    /// All ciphers changed.
    pub const SYNC_CIPHERS: i64 = 4;
    /// The whole vault changed.
    pub const SYNC_VAULT: i64 = 5;
    /// Organization keys changed.
    pub const SYNC_ORG_KEYS: i64 = 6;
    /// A cipher was deleted.
    pub const SYNC_CIPHER_DELETE: i64 = 9;
    /// The server ends the session.
    pub const LOG_OUT: i64 = 11;
}

/// A decoded `ReceiveMessage` notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    /// One of the [`update_type`] values or another server type.
    pub update_type: i64,
    /// `Payload.Id` (cipher id) if present.
    pub cipher_id: Option<Uuid>,
}

/// What the backend should do about a notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Refresh one cipher.
    Changed(Uuid),
    /// Drop one cipher.
    Deleted(Uuid),
    /// Reload everything.
    FullSync,
    /// End the session.
    LoggedOut,
    /// Nothing to do.
    Ignore,
}

#[expect(clippy::match_same_arms, reason = "one arm per group of notification types")]
/// What a notification asks the backend to do.
pub const fn action(n: &Notification) -> Action {
    use update_type::{
        LOG_OUT, SYNC_CIPHER_CREATE, SYNC_CIPHER_DELETE, SYNC_CIPHER_UPDATE, SYNC_CIPHERS,
        SYNC_LOGIN_DELETE, SYNC_ORG_KEYS, SYNC_VAULT,
    };
    match (n.update_type, n.cipher_id) {
        (SYNC_CIPHER_UPDATE | SYNC_CIPHER_CREATE, Some(id)) => Action::Changed(id),
        (SYNC_LOGIN_DELETE | SYNC_CIPHER_DELETE, Some(id)) => Action::Deleted(id),
        (
            SYNC_CIPHER_UPDATE | SYNC_CIPHER_CREATE | SYNC_LOGIN_DELETE | SYNC_CIPHER_DELETE,
            None,
        ) => Action::FullSync,
        (SYNC_CIPHERS | SYNC_VAULT | SYNC_ORG_KEYS, _) => Action::FullSync,
        (LOG_OUT, _) => Action::LoggedOut,
        _ => Action::Ignore,
    }
}

/// Case-insensitive lookup in a `MessagePack` map.
fn map_get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_map()?
        .iter()
        .find(|(k, _)| k.as_str().is_some_and(|k| k.eq_ignore_ascii_case(key)))
        .map(|(_, v)| v)
}

/// A UUID sent as string, binary or extension value.
#[expect(clippy::match_same_arms, reason = "binary and extension values are listed separately")]
fn to_uuid(v: &Value) -> Option<Uuid> {
    match v {
        Value::String(s) => Uuid::parse_str(s.as_str()?).ok(),
        Value::Binary(b) => Uuid::from_slice(b).ok(),
        Value::Ext(_, b) => Uuid::from_slice(b).ok(),
        _ => None,
    }
}

/// Splits a binary websocket frame into messages (`VarInt` length prefix each) and returns
/// all `ReceiveMessage` notifications. Pings, handshake responses and unknown messages
/// are skipped; malformed data ends decoding of the frame.
pub fn decode_frame(mut data: &[u8]) -> Vec<Notification> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let (mut len, mut shift, mut used) = (0usize, 0u32, 0usize);
        loop {
            let Some(&b) = data.get(used) else { return out };
            used += 1;
            len |= usize::from(b & 0x7f) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                break;
            }
            if shift > 28 {
                return out;
            }
        }
        let Some(body) = data.get(used..used + len) else {
            return out;
        };
        data = &data[used + len..];
        if let Some(n) = decode_message(body) {
            out.push(n);
        }
    }
    out
}

/// Decodes one message; `None` unless it is a `ReceiveMessage` invocation.
fn decode_message(mut body: &[u8]) -> Option<Notification> {
    let v = rmpv::decode::read_value(&mut body).ok()?;
    let a = v.as_array()?;
    // Invocation: [1, headers, invocationId, target, [arguments]]
    if a.first()?.as_i64()? != 1 || a.get(3)?.as_str()? != "ReceiveMessage" {
        return None;
    }
    let arg = a.get(4)?.as_array()?.first()?;
    let update_type = map_get(arg, "Type")?.as_i64()?;
    let cipher_id = map_get(arg, "Payload").and_then(|p| map_get(p, "Id")).and_then(to_uuid);
    Some(Notification { update_type, cipher_id })
}

/// Encodes a frame like the server does (tests).
#[cfg(test)]
#[expect(clippy::redundant_pub_crate, reason = "marks the test helper as crate-internal")]
pub(crate) fn encode_receive_message(update_type: i64, id: Option<&str>) -> Vec<u8> {
    let mut payload = vec![(Value::from("UserId"), Value::from("u"))];
    if let Some(id) = id {
        payload.push((Value::from("Id"), Value::from(id)));
    }
    let arg = Value::Map(vec![
        (Value::from("ContextId"), Value::Nil),
        (Value::from("Type"), Value::from(update_type)),
        (Value::from("Payload"), Value::Map(payload)),
    ]);
    let msg = Value::Array(vec![
        Value::from(1),
        Value::Map(vec![]),
        Value::Nil,
        Value::from("ReceiveMessage"),
        Value::Array(vec![arg]),
    ]);
    let mut body = Vec::new();
    rmpv::encode::write_value(&mut body, &msg).unwrap();
    let mut out = Vec::new();
    let mut n = body.len();
    loop {
        #[expect(clippy::cast_possible_truncation, reason = "masked to 7 bits")]
        let b = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
    out.extend(body);
    out
}

#[cfg(test)]
#[expect(clippy::assert_is_empty, reason = "a failing assertion needs no value in these tests")]
mod tests {
    use super::*;

    const ID: &str = "7c1e0000-0000-4000-8000-000000000001";

    #[test]
    fn decodes_cipher_update() {
        let f = encode_receive_message(0, Some(ID));
        let n = decode_frame(&f);
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].update_type, 0);
        let id = Uuid::parse_str(ID).unwrap();
        assert_eq!(action(&n[0]), Action::Changed(id));
    }

    #[test]
    fn skips_ping_and_handles_concatenated_frames() {
        let mut f = vec![0x02, 0x91, 0x06]; // ping
        f.extend(encode_receive_message(2, Some(ID)));
        f.extend(encode_receive_message(11, None));
        let n = decode_frame(&f);
        assert_eq!(n.len(), 2);
        assert!(matches!(action(&n[0]), Action::Deleted(_)));
        assert_eq!(action(&n[1]), Action::LoggedOut);
    }

    #[test]
    fn action_mapping() {
        let n = |t, id| Notification { update_type: t, cipher_id: id };
        assert_eq!(action(&n(4, None)), Action::FullSync);
        assert_eq!(action(&n(5, None)), Action::FullSync);
        assert_eq!(action(&n(6, None)), Action::FullSync);
        assert_eq!(action(&n(0, None)), Action::FullSync);
        assert_eq!(action(&n(3, None)), Action::Ignore);
        assert_eq!(action(&n(12, None)), Action::Ignore);
    }

    #[test]
    fn binary_uuid_ids_and_garbage() {
        let u = Uuid::new_v4();
        assert_eq!(to_uuid(&Value::Binary(u.as_bytes().to_vec())), Some(u));
        assert!(decode_frame(&[0xff, 0xff, 0xff, 0xff, 0xff, 0x01]).is_empty());
        assert!(decode_frame(&[0x05, 0x01]).is_empty());
    }

    /// Frame captured from `Vaultwarden` 1.37.5 (`SyncCipherUpdate`, dummy test data).
    #[test]
    fn decodes_captured_vaultwarden_frame() {
        let hex = "e001950180c0ae526563656976654d6573736167659183a9436f6e746578744964d92466323461633633642d653731342d343233312d626335362d366636353034353836613461a45479706500a75061796c6f616485a24964d92463316632346430622d626134312d343262322d393266632d613961656535313566666331a6557365724964d92436393038323139372d303832362d343663612d383332362d316662663763643336643462ae4f7267616e697a6174696f6e4964c0ad436f6c6c656374696f6e496473c0ac5265766973696f6e44617465d7ff8b380da86b1adc3e";
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let n = decode_frame(&bytes);
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].update_type, update_type::SYNC_CIPHER_UPDATE);
        assert_eq!(
            n[0].cipher_id,
            Some(Uuid::parse_str("c1f24d0b-ba41-42b2-92fc-a9aee515ffc1").unwrap())
        );
        // the handshake reply `{}\x1e` arrives as a binary frame as well and must be ignored
        assert!(decode_frame(&[0x7b, 0x7d, 0x1e]).is_empty());
    }
}
