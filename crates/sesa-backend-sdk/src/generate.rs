//! Value generation for agent-created secrets: Bitwarden SDK generator for passwords and
//! passphrases, OS randomness for hex/base64/uuid. Values never leave this module except as
//! `SecretString`.

use base64::Engine as _;
use bitwarden_core::Client;
use bitwarden_generators::{
    GeneratorClientsExt, PassphraseGeneratorRequest, PasswordGeneratorRequest,
};
use rand::TryRngCore;
use secrecy::SecretString;
use sesa_core::secret::{GenSpec, SecretError};

fn err(m: impl Into<String>) -> SecretError {
    SecretError(m.into())
}

fn random_bytes(n: usize) -> Result<Vec<u8>, SecretError> {
    let mut b = vec![0u8; n];
    rand::rngs::OsRng
        .try_fill_bytes(&mut b)
        .map_err(|_| err("no secure random source available"))?;
    Ok(b)
}

/// Generates a value for `spec` (validated first).
pub fn generate(spec: &GenSpec) -> Result<SecretString, SecretError> {
    spec.validate()?;
    let value = match spec {
        GenSpec::Password {
            length,
            lowercase,
            uppercase,
            digits,
            symbols,
            avoid_ambiguous,
        } => {
            let req = PasswordGeneratorRequest {
                lowercase: *lowercase,
                uppercase: *uppercase,
                numbers: *digits,
                special: *symbols,
                length: *length,
                avoid_ambiguous: *avoid_ambiguous,
                ..Default::default()
            };
            Client::new(None)
                .generator()
                .password(req)
                .map_err(|e| err(format!("password generator: {e}")))?
        }
        GenSpec::Passphrase {
            words,
            separator,
            capitalize,
            include_number,
        } => {
            let req = PassphraseGeneratorRequest {
                num_words: *words,
                word_separator: separator.clone(),
                capitalize: *capitalize,
                include_number: *include_number,
            };
            Client::new(None)
                .generator()
                .passphrase(req)
                .map_err(|e| err(format!("passphrase generator: {e}")))?
        }
        GenSpec::Hex { bytes } => random_bytes(usize::from(*bytes))?
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        GenSpec::Base64 { bytes } => {
            base64::engine::general_purpose::STANDARD.encode(random_bytes(usize::from(*bytes))?)
        }
        GenSpec::Uuid => uuid::Uuid::new_v4().hyphenated().to_string(),
    };
    Ok(SecretString::from(value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    fn pw(len: u8, l: bool, u: bool, d: bool, s: bool, amb: bool) -> GenSpec {
        GenSpec::Password {
            length: len,
            lowercase: l,
            uppercase: u,
            digits: d,
            symbols: s,
            avoid_ambiguous: amb,
        }
    }
    fn g(s: &GenSpec) -> String {
        generate(s).unwrap().expose_secret().to_owned()
    }

    #[test]
    fn password_length_and_classes() {
        for len in [5u8, 24, 128] {
            assert_eq!(
                g(&pw(len, true, true, true, false, false)).len(),
                len as usize
            );
        }
        let digits_only = g(&pw(40, false, false, true, false, false));
        assert!(digits_only.chars().all(|c| c.is_ascii_digit()));
        let lower_only = g(&pw(40, true, false, false, false, false));
        assert!(lower_only.chars().all(|c| c.is_ascii_lowercase()));
        let sym = g(&pw(60, true, true, true, true, false));
        assert!(sym.chars().any(|c| "!@#$%^&*".contains(c)));
        let no_sym = g(&pw(60, true, true, true, false, false));
        assert!(no_sym.chars().all(|c| c.is_ascii_alphanumeric()));
    }

    #[test]
    fn password_avoids_ambiguous() {
        for _ in 0..30 {
            let p = g(&pw(64, true, true, true, false, true));
            assert!(!p.chars().any(|c| "IOl01".contains(c)), "{}", p.len());
        }
    }

    #[test]
    fn passwords_differ_and_bad_specs_fail() {
        let s = GenSpec::default();
        assert_ne!(g(&s), g(&s));
        assert!(generate(&pw(4, true, true, true, true, false)).is_err());
        assert!(generate(&pw(20, false, false, false, false, false)).is_err());
    }

    #[test]
    fn passphrase_words() {
        let s = GenSpec::Passphrase {
            words: 6,
            separator: "-".into(),
            capitalize: true,
            include_number: true,
        };
        let p = g(&s);
        assert_eq!(p.split('-').count(), 6);
        assert!(
            p.split('-')
                .all(|w| w.chars().next().unwrap().is_uppercase())
        );
        assert!(p.chars().any(|c| c.is_ascii_digit()));
        assert!(
            generate(&GenSpec::Passphrase {
                words: 2,
                separator: "-".into(),
                capitalize: false,
                include_number: false
            })
            .is_err()
        );
    }

    #[test]
    fn hex_base64_uuid() {
        let h = g(&GenSpec::Hex { bytes: 16 });
        assert_eq!(h.len(), 32);
        assert!(
            h.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        let b = g(&GenSpec::Base64 { bytes: 33 });
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(&b)
                .unwrap()
                .len(),
            33
        );
        let u = g(&GenSpec::Uuid);
        assert_eq!(uuid::Uuid::parse_str(&u).unwrap().get_version_num(), 4);
        assert_ne!(g(&GenSpec::Hex { bytes: 16 }), h);
        assert!(generate(&GenSpec::Hex { bytes: 2 }).is_err());
    }
}
