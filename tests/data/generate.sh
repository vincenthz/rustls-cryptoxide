#!/bin/sh
# Regenerate the test key material.  Run from anywhere.
#
# For each key type there is a self-signed CA and a leaf certificate for
# "localhost" signed by it, so that chain building is exercised and the leaf
# is not itself a CA (which webpki rightly rejects).
set -eu
cd "$(dirname "$0")"

DAYS=36500

genkey() {
    case "$1" in
        p256)    openssl genpkey -algorithm ec -pkeyopt ec_paramgen_curve:P-256 -out "$2" ;;
        p384)    openssl genpkey -algorithm ec -pkeyopt ec_paramgen_curve:P-384 -out "$2" ;;
        p521)    openssl genpkey -algorithm ec -pkeyopt ec_paramgen_curve:P-521 -out "$2" ;;
        ed25519) openssl genpkey -algorithm ed25519 -out "$2" ;;
        rsa2048) openssl genpkey -algorithm rsa -pkeyopt rsa_keygen_bits:2048 -out "$2" ;;
        rsa4096) openssl genpkey -algorithm rsa -pkeyopt rsa_keygen_bits:4096 -out "$2" ;;
    esac
}

# Ed25519 fixes its own hash; the others are signed with a digest matched to
# the key size.
digest_for() {
    case "$1" in
        p384)    printf -- '-sha384' ;;
        p521)    printf -- '-sha512' ;;
        ed25519) printf '' ;;
        *)       printf -- '-sha256' ;;
    esac
}

cat > leaf.ext <<'EXT'
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = DNS:localhost, IP:127.0.0.1
EXT

for kind in p256 p384 p521 ed25519 rsa2048 rsa4096; do
    md=$(digest_for "$kind")

    genkey "$kind" "$kind.ca.key.pem"
    openssl req -new -x509 $md -key "$kind.ca.key.pem" \
        -subj "/CN=rustls-cryptoxide test CA ($kind)" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -days $DAYS -out "$kind.ca.pem"

    genkey "$kind" "$kind.key.pem"
    openssl req -new -key "$kind.key.pem" -subj "/CN=localhost" -out leaf.csr
    openssl x509 -req -in leaf.csr $md \
        -CA "$kind.ca.pem" -CAkey "$kind.ca.key.pem" -CAcreateserial \
        -extfile leaf.ext -days $DAYS -out "$kind.crt.pem"

    # The chain a server sends: leaf first, then its issuer.
    cat "$kind.crt.pem" "$kind.ca.pem" > "$kind.chain.pem"
done

# The same P-256 key in SEC1 form, to cover that encoding.
openssl ec -in p256.key.pem -out p256.sec1.key.pem
# And an RSA key in PKCS#1 form, to check it is rejected cleanly.
openssl rsa -in rsa2048.key.pem -traditional -out rsa2048.pkcs1.key.pem

# ---------------------------------------------------------------------------
# Signature vectors, so the verifiers are checked against an independent
# signer rather than only against this crate's own signing code.
# ---------------------------------------------------------------------------

printf 'The quick brown fox jumps over the lazy dog' > message.bin

# The public key in the form the verifier is handed: for EC and Ed25519 that
# is the subjectPublicKey bit string, which is the tail of the SPKI encoding,
# and for RSA it is the RSAPublicKey structure.
for kind in p256 p384 p521 ed25519; do
    openssl pkey -in "$kind.key.pem" -pubout -outform DER -out "$kind.spki.der"
done
for kind in rsa2048 rsa4096; do
    openssl rsa -in "$kind.key.pem" -RSAPublicKey_out -outform DER \
        -out "$kind.pubkey.der"
done

for md in sha256 sha384 sha512; do
    for kind in rsa2048 rsa4096; do
        openssl dgst "-$md" -sign "$kind.key.pem" \
            -out "$kind.pkcs1-$md.sig" message.bin
        openssl dgst "-$md" -sign "$kind.key.pem" \
            -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest \
            -out "$kind.pss-$md.sig" message.bin
    done
done

openssl dgst -sha256 -sign p256.key.pem -out p256.ecdsa-sha256.sig message.bin
openssl dgst -sha384 -sign p384.key.pem -out p384.ecdsa-sha384.sig message.bin
openssl dgst -sha512 -sign p521.key.pem -out p521.ecdsa-sha512.sig message.bin
openssl pkeyutl -sign -rawin -inkey ed25519.key.pem \
    -in message.bin -out ed25519.sig

rm -f leaf.ext leaf.csr *.srl
