//! Identifier newtypes.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Declares a UUID-backed identifier type.
macro_rules! uuid_id {
    ($(#[$m:meta])* $name:ident, $ctor:ident) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(Uuid);

        impl $name {
            /// Generates a fresh random identifier.
            pub fn new() -> Self {
                Self(Uuid::$ctor())
            }
            /// Wraps an existing UUID.
            pub const fn from_uuid(u: Uuid) -> Self {
                Self(u)
            }
            /// The wrapped UUID.
            pub const fn as_uuid(&self) -> Uuid {
                self.0
            }
        }
        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.hyphenated().fmt(f)
            }
        }
        impl FromStr for $name {
            type Err = uuid::Error;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Uuid::parse_str(s).map(Self)
            }
        }
    };
}

uuid_id!(
    /// Identifier of a registered agent (random UUID v4).
    AgentId,
    new_v4
);
uuid_id!(
    /// Identifier of a grant (time-ordered UUID v7).
    GrantId,
    now_v7
);
uuid_id!(
    /// Identifier of an agent-created secret (time-ordered UUID v7), see `docs/adr/0009-*`.
    SecretId,
    now_v7
);
uuid_id!(
    /// Identifier of an access request (time-ordered UUID v7).
    RequestId,
    now_v7
);

/// Declares a string-backed identifier type.
macro_rules! string_id {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            /// Wraps the text without validation.
            pub fn new(s: impl Into<String>) -> Self {
                Self(s.into())
            }
            /// The identifier text.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
        impl From<&str> for $name {
            fn from(s: &str) -> Self {
                Self(s.to_owned())
            }
        }
        impl From<String> for $name {
            fn from(s: String) -> Self {
                Self(s)
            }
        }
    };
}

string_id!(
    /// Configured Vaultwarden instance id (`[[instance]] id`).
    InstanceId
);
string_id!(
    /// Configured account id / alias (`[[account]] id`).
    AccountId
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_ids_roundtrip() {
        let a = AgentId::new();
        assert_eq!(a.to_string().parse::<AgentId>().ok(), Some(a));
        let j = serde_json::to_string(&a).unwrap();
        assert_eq!(j, format!("\"{a}\""));
        assert_eq!(serde_json::from_str::<AgentId>(&j).unwrap(), a);
        assert_ne!(GrantId::new(), GrantId::new());
        assert!("nope".parse::<RequestId>().is_err());
    }

    #[test]
    fn string_ids_are_transparent() {
        let i = InstanceId::from("home");
        assert_eq!(serde_json::to_string(&i).unwrap(), "\"home\"");
        assert_eq!(AccountId::new("a").as_str(), "a");
        assert_eq!(i.to_string(), "home");
    }
}
