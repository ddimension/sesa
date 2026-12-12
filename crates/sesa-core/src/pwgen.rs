//! Password generator (P2.13b): characters are drawn uniformly (rejection sampling, no modulo
//! bias) from the OS random source; required characters per class are placed first, the rest
//! is filled from the union alphabet and the result is shuffled (Fisher-Yates). A result never
//! starts with `-` (it would be taken for an option by many tools). Buffers are zeroized.

use rand::TryRngCore;
use rand::rngs::OsRng;
use secrecy::SecretString;
use zeroize::Zeroizing;

use crate::secret::{ClassPlan, GenSpec, SecretError};

fn err(m: &str) -> SecretError {
    SecretError(m.into())
}

/// Uniform random number in `0..n` (`n > 0`) by rejection sampling.
fn below(n: usize) -> Result<usize, SecretError> {
    debug_assert!(n > 0);
    let n = n as u64;
    // Largest multiple of n that fits in u64: values at or above it are rejected.
    let limit = u64::MAX - (u64::MAX % n);
    loop {
        let x = OsRng
            .try_next_u64()
            .map_err(|_| err("no secure random source available"))?;
        if x < limit {
            return Ok((x % n) as usize);
        }
    }
}

fn shuffle(buf: &mut [u8]) -> Result<(), SecretError> {
    for i in (1..buf.len()).rev() {
        buf.swap(i, below(i + 1)?);
    }
    Ok(())
}

fn build(length: usize, classes: &[ClassPlan]) -> Result<Zeroizing<Vec<u8>>, SecretError> {
    let union: Zeroizing<Vec<u8>> = Zeroizing::new(
        classes
            .iter()
            .flat_map(|c| c.alphabet.iter().copied())
            .collect(),
    );
    let mut buf = Zeroizing::new(Vec::with_capacity(length));
    for c in classes {
        for _ in 0..c.min {
            buf.push(c.alphabet[below(c.alphabet.len())?]);
        }
    }
    while buf.len() < length {
        buf.push(union[below(union.len())?]);
    }
    shuffle(&mut buf)?;
    Ok(buf)
}

/// Generates the password of a `GenSpec::Password` (validated here).
pub fn generate_password(spec: &GenSpec) -> Result<SecretString, SecretError> {
    let (length, classes) = spec
        .password_plan()
        .ok_or_else(|| err("not a password spec"))??;
    // Regenerating keeps the distribution uniform over all results that do not start with '-'.
    for _ in 0..256 {
        let buf = build(length, &classes)?;
        if buf[0] != b'-' {
            let s =
                String::from_utf8(buf.to_vec()).map_err(|_| err("generator produced non-ASCII"))?;
            return Ok(SecretString::from(s));
        }
    }
    Err(err(
        "could not generate a password that does not start with '-'",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::{PasswordPreset, SymbolSet};
    use secrecy::ExposeSecret;

    fn gen_s(spec: &GenSpec) -> String {
        generate_password(spec).unwrap().expose_secret().to_owned()
    }

    fn set(f: impl FnOnce(&mut u8, &mut SymbolSet, &mut bool, &mut bool, &mut [u8; 4])) -> GenSpec {
        let mut spec = GenSpec::default();
        if let GenSpec::Password {
            length,
            symbols,
            avoid_ambiguous,
            require_each_class,
            min_lowercase,
            min_uppercase,
            min_digits,
            min_symbols,
            ..
        } = &mut spec
        {
            let mut m = [0u8; 4];
            f(length, symbols, avoid_ambiguous, require_each_class, &mut m);
            *min_lowercase = m[0];
            *min_uppercase = m[1];
            *min_digits = m[2];
            *min_symbols = m[3];
        }
        spec
    }

    const SHELL: &str = "@%+=_-.,:";

    #[test]
    fn default_is_shell_safe_with_all_classes() {
        let spec = GenSpec::default();
        for _ in 0..2000 {
            let p = gen_s(&spec);
            assert_eq!(p.len(), 32);
            assert!(!p.starts_with('-'));
            assert!(
                p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || SHELL.contains(c))
            );
            assert!(p.chars().any(|c| c.is_ascii_lowercase()));
            assert!(p.chars().any(|c| c.is_ascii_uppercase()));
            assert!(p.chars().any(|c| c.is_ascii_digit()));
            assert!(p.chars().any(|c| SHELL.contains(c)));
            assert!(!p.chars().any(|c| "Il1O0o|".contains(c)));
        }
    }

    #[test]
    fn minimums_and_short_passwords() {
        let spec = set(|l, _, _, _, m| {
            *l = 8;
            *m = [2, 2, 2, 2];
        });
        for _ in 0..2000 {
            let p = gen_s(&spec);
            assert_eq!(p.len(), 8);
            let cnt = |f: fn(char) -> bool| p.chars().filter(|c| f(*c)).count();
            assert_eq!(cnt(|c| c.is_ascii_lowercase()), 2);
            assert_eq!(cnt(|c| c.is_ascii_uppercase()), 2);
            assert_eq!(cnt(|c| c.is_ascii_digit()), 2);
            assert_eq!(cnt(|c| SHELL.contains(c)), 2);
        }
        let too_many = set(|l, _, _, _, m| {
            *l = 8;
            *m = [3, 3, 3, 0];
        });
        assert!(generate_password(&too_many).is_err());
    }

    #[test]
    fn custom_sets_and_presets() {
        let spec = set(|_, s, _, _, _| *s = SymbolSet::Custom("#~".into()));
        for _ in 0..500 {
            let p = gen_s(&spec);
            assert!(p.chars().any(|c| "#~".contains(c)));
            assert!(
                p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "#~".contains(c))
            );
        }
        for bad in ["", "a", "1", "a b", "!!", " "] {
            let s = set(|_, s, _, _, _| *s = SymbolSet::Custom(bad.into()));
            assert!(s.validate().is_err(), "{bad:?}");
        }
        let alnum = PasswordPreset::Alnum.spec();
        assert!(gen_s(&alnum).chars().all(|c| c.is_ascii_alphanumeric()));
        let cfg = PasswordPreset::ConfigSafe.spec();
        assert!(
            gen_s(&cfg)
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c))
        );
        let strong = PasswordPreset::Strong.spec();
        let p = gen_s(&strong);
        assert!(p.chars().any(|c| "!@#$%^&*".contains(c)));
    }

    #[test]
    fn never_leads_with_dash_even_for_dash_heavy_sets() {
        let spec = set(|l, s, _, _, _| {
            *l = 8;
            *s = SymbolSet::Custom("-+".into());
        });
        for _ in 0..3000 {
            assert!(!gen_s(&spec).starts_with('-'));
        }
    }

    /// Statistical check against the exact expectation of the generator.
    ///
    /// Per password a character of class `k` is expected `min_k / |alphabet_k|` times from the
    /// placed class minimums plus `(L - sum(min)) * m / |union|` times from the filler (`m` =
    /// number of classes that contain it; the shuffle does not change counts). The only effect
    /// not modelled is the rejection of results that start with `-` (shifts the count of `-` by
    /// about 3 %, a chi-square contribution below 2). With `N` passwords the statistic
    /// `sum (observed - expected)^2 / expected` is chi-square distributed with
    /// `(distinct chars - 1)` (about 63) degrees of freedom. The threshold 200 is about 8
    /// standard deviations above the mean (Wilson-Hilferty approximation): the false-failure
    /// probability is below 1e-12 (required: below 1e-9). A missing character has probability
    /// below `e^-1000`.
    #[test]
    fn every_alphabet_char_appears_and_distribution_is_sane() {
        const N: usize = 2000;
        let spec = PasswordPreset::StrongShellSafe.spec();
        let (length, classes) = spec.password_plan().unwrap().unwrap();
        let union_len: usize = classes.iter().map(|c| c.alphabet.len()).sum();
        let placed: usize = classes.iter().map(|c| c.min).sum();
        let mut expected = std::collections::BTreeMap::<u8, f64>::new();
        for c in &classes {
            for b in &c.alphabet {
                let e = expected.entry(*b).or_default();
                *e += c.min as f64 / c.alphabet.len() as f64
                    + (length - placed) as f64 / union_len as f64;
            }
        }
        let mut counts = std::collections::HashMap::<u8, usize>::new();
        for _ in 0..N {
            for b in gen_s(&spec).bytes() {
                *counts.entry(b).or_default() += 1;
            }
        }
        let mut chi = 0.0;
        for (b, e) in &expected {
            let e = e * N as f64;
            let o = *counts.get(b).unwrap_or(&0) as f64;
            assert!(o > 0.0, "missing {}", *b as char);
            chi += (o - e).powi(2) / e;
        }
        assert!(chi < 200.0, "chi-square {chi}");
        // Nothing outside the alphabet is ever produced.
        assert!(counts.keys().all(|b| expected.contains_key(b)));
    }

    #[test]
    fn uniform_helper_stays_in_range() {
        for n in [1usize, 2, 3, 7, 100, 255, 256, 257] {
            for _ in 0..200 {
                assert!(below(n).unwrap() < n);
            }
        }
    }

    #[test]
    fn validation_errors() {
        let ok = |s: &GenSpec| s.validate().is_ok();
        assert!(!ok(&set(|l, _, _, _, _| *l = 7)));
        assert!(ok(&set(|l, _, _, _, _| *l = 128)));
        let none_class: GenSpec = serde_json::from_str(
            r#"{"kind":"password","lowercase":false,"uppercase":false,"digits":false,"symbols":"none"}"#,
        )
        .unwrap();
        assert!(!ok(&none_class));
        let disabled_min: GenSpec =
            serde_json::from_str(r#"{"kind":"password","symbols":"none","min_symbols":2}"#)
                .unwrap();
        assert!(!ok(&disabled_min));
        let amb_empty: GenSpec = serde_json::from_str(
            r#"{"kind":"password","symbols":"custom:|","avoid_ambiguous":true}"#,
        )
        .unwrap();
        assert!(!ok(&amb_empty));
    }

    #[test]
    fn serde_legacy_and_presets() {
        let legacy: GenSpec =
            serde_json::from_str(r#"{"kind":"password","length":20,"symbols":true}"#).unwrap();
        let GenSpec::Password {
            symbols,
            length,
            require_each_class,
            ..
        } = &legacy
        else {
            panic!()
        };
        assert_eq!(*symbols, SymbolSet::Bitwarden);
        assert_eq!(*length, 20);
        assert!(*require_each_class);
        let off: GenSpec = serde_json::from_str(r#"{"kind":"password","symbols":false}"#).unwrap();
        assert!(matches!(
            off,
            GenSpec::Password {
                symbols: SymbolSet::None,
                ..
            }
        ));
        // Explicit fields override the preset.
        let o: GenSpec = serde_json::from_str(
            r#"{"kind":"password","preset":"config_safe","length":16,"avoid_ambiguous":true}"#,
        )
        .unwrap();
        let GenSpec::Password {
            symbols,
            length,
            avoid_ambiguous,
            ..
        } = &o
        else {
            panic!()
        };
        assert_eq!(
            (symbols, *length, *avoid_ambiguous),
            (&SymbolSet::ConfigSafe, 16, true)
        );
        // Round trip through the resolved form.
        let back: GenSpec = serde_json::from_str(&serde_json::to_string(&o).unwrap()).unwrap();
        assert_eq!(back, o);
        assert!(serde_json::from_str::<GenSpec>(r#"{"kind":"password","preset":"x"}"#).is_err());
        assert!(
            serde_json::from_str::<GenSpec>(r#"{"kind":"password","symbols":"weird"}"#).is_err()
        );
    }

    #[test]
    fn describe_has_no_value_and_is_readable() {
        assert_eq!(
            GenSpec::default().describe(),
            "password, 32 chars, 4 classes, shell-safe symbols, each class required, no ambiguous characters"
        );
        assert_eq!(GenSpec::Uuid.describe(), "uuid");
    }
}
