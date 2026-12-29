//! Domain core of sesa: identifiers, references, selectors, mappings, policy, grant mirror
//! format and configuration. Pure logic: no networking, no I/O besides reading the config file.

pub mod config;
pub mod config_guard;
pub mod config_schema;
pub mod container;
pub mod credential;
pub mod device;
pub mod duration;
pub mod grant_field;
pub mod hub;
pub mod ids;
pub mod item_policy;
pub mod item_ref;
pub mod mapping;
pub mod model;
pub mod oidc;
pub mod policy;
pub mod proxy;
pub mod pwgen;
pub mod scope;
pub mod secret;
pub mod selector;
pub mod sso_callback;
pub mod tls;
pub mod token;
pub mod uri_match;
pub mod version;

/// Default renewal interval of the token lease in seconds (1 h).
pub const DEFAULT_RENEW_SECS: u64 = 3600;
/// Minimum renewal interval in seconds (1 min).
pub const MIN_RENEW_SECS: u64 = 60;
/// Maximum renewal interval in seconds (30 days).
pub const MAX_RENEW_SECS: u64 = 30 * 24 * 3600;
/// Prefix of the grant mirror fields in the Vaultwarden item (`agent_<name>_<uuid>`).
pub const GRANT_FIELD_PREFIX: &str = "agent_";

/// Implements `Serialize`/`Deserialize` for a type through its `Display`/`FromStr`.
macro_rules! serde_via_str {
    ($t:ty) => {
        impl serde::Serialize for $t {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_str(self)
            }
        }
        impl<'de> serde::Deserialize<'de> for $t {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = <std::borrow::Cow<'de, str> as serde::Deserialize>::deserialize(d)?;
                s.parse().map_err(serde::de::Error::custom)
            }
        }
    };
}
pub(crate) use serde_via_str;

/// Test data written with Unix paths (`key = "/..."`), made absolute for the host: Windows needs
/// a drive letter.
#[cfg(test)]
pub(crate) fn host_toml(s: &str) -> std::borrow::Cow<'_, str> {
    if cfg!(windows) { s.replace("= \"/", "= \"C:/").into() } else { s.into() }
}

#[cfg(test)]
mod tests {
    use super::*;

    const _: () =
        assert!(MIN_RENEW_SECS <= DEFAULT_RENEW_SECS && DEFAULT_RENEW_SECS <= MAX_RENEW_SECS);

    #[test]
    fn constants_match_spec() {
        assert_eq!(DEFAULT_RENEW_SECS, 3_600);
        assert_eq!(MIN_RENEW_SECS, 60);
        assert_eq!(MAX_RENEW_SECS, 2_592_000);
        assert_eq!(GRANT_FIELD_PREFIX, "agent_");
    }
}
