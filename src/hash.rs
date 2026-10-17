//! The SHA-2 family, as needed by TLS, backed by `cryptoxide`.

use alloc::boxed::Box;

use cryptoxide::hashing::sha2;
use rustls::crypto::hash::{Context, Hash, HashAlgorithm, Output};

/// SHA-256
pub static SHA256: &dyn Hash = &Sha256;
/// SHA-384
pub static SHA384: &dyn Hash = &Sha384;
/// SHA-512
pub static SHA512: &dyn Hash = &Sha512;

// The unit structs are public as well as the `&dyn Hash` statics above,
// because only a value expression like `&Sha256` can appear in the
// initialiser of the `static` cipher suite definitions.

macro_rules! impl_hash {
    ($name:ident, $doc:expr, $ctx_name:ident, $cx:ty, $len:expr, $alg:expr) => {
        #[doc = $doc]
        pub struct $name;

        impl Hash for $name {
            fn start(&self) -> Box<dyn Context> {
                Box::new($ctx_name(<$cx>::new()))
            }

            fn hash(&self, data: &[u8]) -> Output {
                Output::new(&<$cx>::new().update(data).finalize()[..])
            }

            fn output_len(&self) -> usize {
                $len
            }

            fn algorithm(&self) -> HashAlgorithm {
                $alg
            }
        }

        struct $ctx_name($cx);

        impl Context for $ctx_name {
            fn fork_finish(&self) -> Output {
                Output::new(&self.0.clone().finalize()[..])
            }

            fn fork(&self) -> Box<dyn Context> {
                Box::new($ctx_name(self.0.clone()))
            }

            fn finish(self: Box<Self>) -> Output {
                Output::new(&self.0.finalize()[..])
            }

            fn update(&mut self, data: &[u8]) {
                self.0.update_mut(data);
            }
        }
    };
}

impl_hash!(
    Sha256,
    "SHA-256, as a value usable in a `static` cipher suite definition.",
    Sha256Context,
    sha2::Context256,
    32,
    HashAlgorithm::SHA256
);
impl_hash!(
    Sha384,
    "SHA-384, as a value usable in a `static` cipher suite definition.",
    Sha384Context,
    sha2::Context384,
    48,
    HashAlgorithm::SHA384
);
impl_hash!(
    Sha512,
    "SHA-512, as a value usable in a `static` cipher suite definition.",
    Sha512Context,
    sha2::Context512,
    64,
    HashAlgorithm::SHA512
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_shot_matches_incremental() {
        for (h, len) in [(SHA256, 32), (SHA384, 48), (SHA512, 64)] {
            assert_eq!(h.output_len(), len);

            let one_shot = h.hash(b"hello world");

            let mut ctx = h.start();
            ctx.update(b"hello ");
            let forked = ctx.fork_finish();
            ctx.update(b"world");
            assert_eq!(one_shot.as_ref(), ctx.finish().as_ref());

            // fork_finish() must not disturb the ongoing computation
            assert_eq!(forked.as_ref(), h.hash(b"hello ").as_ref());
        }
    }

    #[test]
    fn sha256_known_answer() {
        // NIST FIPS 180-4 example: "abc"
        assert_eq!(
            SHA256.hash(b"abc").as_ref(),
            &[
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad,
            ]
        );
    }
}
