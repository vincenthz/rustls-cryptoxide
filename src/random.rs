//! The one place this crate reaches outside pure Rust cryptography: the
//! operating system's entropy source, via `getrandom`.

use rustls::crypto::{GetRandomFailed, SecureRandom};

/// Fill `buf` with bytes from the OS CSPRNG.
///
/// [`rustls::Error`] has a `From<GetRandomFailed>` impl, so `?` at a call
/// site returning `rustls::Error` works directly.
pub(crate) fn fill(buf: &mut [u8]) -> Result<(), GetRandomFailed> {
    getrandom::fill(buf).map_err(|_| GetRandomFailed)
}

/// The [`SecureRandom`] this provider hands to rustls.
#[derive(Debug)]
pub struct Random;

impl SecureRandom for Random {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        fill(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn produces_bytes() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        Random.fill(&mut a).unwrap();
        Random.fill(&mut b).unwrap();
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 32]);
    }
}
