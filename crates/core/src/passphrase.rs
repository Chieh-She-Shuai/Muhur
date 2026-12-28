use age::secrecy::{ExposeSecret, SecretString};
use rand::seq::IndexedRandom;
use unicode_normalization::UnicodeNormalization;

/// scrypt cost, N = 2^18: 256 MiB and roughly a second per guess. This is the
/// reference implementation's default. It is fixed rather than measured, so a
/// busy machine never silently produces a weaker file.
pub(crate) const WORK_FACTOR: u8 = 18;
/// Most the reference implementation will accept. Guards against files crafted
/// to exhaust memory.
pub(crate) const MAX_WORK_FACTOR: u8 = 22;

/// No i, l, o, u, 0 or 1: hard to misread, same keys on Turkish and US layouts.
const ALPHABET: &[u8] = b"abcdefghjkmnpqrstvwxyz23456789";
const GROUPS: usize = 6;
const GROUP_LEN: usize = 4;

/// A random passphrase with about 117 bits of entropy, for example
/// `k7qd-m2xh-9wtn-c4rb-vz8e-3jpa`.
pub fn generate_passphrase() -> SecretString {
    let mut rng = rand::rng();
    let mut out = String::with_capacity(GROUPS * (GROUP_LEN + 1));
    for group in 0..GROUPS {
        if group > 0 {
            out.push('-');
        }
        for _ in 0..GROUP_LEN {
            out.push(*ALPHABET.choose(&mut rng).expect("not empty") as char);
        }
    }
    out.into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Strength {
    VeryWeak,
    Weak,
    Fair,
    Strong,
}

/// Estimate how a passphrase would hold up against offline guessing.
pub fn strength(passphrase: &str) -> Strength {
    match u8::from(zxcvbn::zxcvbn(passphrase, &["muhur", "mühür", "age"]).score()) {
        0 | 1 => Strength::VeryWeak,
        2 => Strength::Weak,
        3 => Strength::Fair,
        _ => Strength::Strong,
    }
}

/// "ş" can be one code point or two that look identical, depending on the
/// system it was typed on. Compose it so a passphrase works on every device.
pub(crate) fn normalized(passphrase: &SecretString) -> SecretString {
    passphrase.expose_secret().nfc().collect::<String>().into()
}
