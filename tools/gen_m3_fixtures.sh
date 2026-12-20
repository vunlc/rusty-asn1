#!/bin/sh
# Regenerates the M3 test fixtures (keys in every format, encrypted keys and
# PKCS#12 files) with the openssl CLI, version 3.4 or later.
#
#   sh tools/gen_m3_fixtures.sh
#
# Only writes into crates/pki-core/tests/data/fixtures/m3/. It reuses the M2
# fixtures ../int.pem, ../int.key and ../root.pem and never changes them.
# The password of every encrypted file is "rusty-test".
set -eu

O="${OPENSSL:-openssl}"
ROOT_DIR=$(cd "$(dirname "$0")/.." && pwd)
OUT="$ROOT_DIR/crates/pki-core/tests/data/fixtures/m3"
PW=rusty-test
LEGACY="-provider default -provider legacy"

ver=$("$O" version | awk '{print $2}')
major=${ver%%.*}
rest=${ver#*.}
minor=${rest%%.*}
if [ "$major" -lt 3 ] || { [ "$major" -eq 3 ] && [ "$minor" -lt 4 ]; }; then
  echo "openssl 3.4 or later is required (found $ver)." >&2
  exit 1
fi

mkdir -p "$OUT"
cd "$OUT"

# Plain keys (PKCS#8 PEM) and their public halves (SPKI PEM).
"$O" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa2048.key
"$O" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256.key
"$O" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384.key
"$O" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-521 -out p521.key
"$O" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 -out secp256k1.key
"$O" genpkey -algorithm ED25519 -out ed25519.key
for k in rsa2048 p256 p384 p521 secp256k1 ed25519; do
  "$O" pkey -in "$k.key" -pubout -out "$k.pub"
done

# Other containers of the same keys.
"$O" rsa -in rsa2048.key -traditional -out rsa2048-pkcs1.key
"$O" ec -in p256.key -out p256-sec1.key
"$O" pkey -in p256.key -outform DER -out p256.der
"$O" rsa -in rsa2048.key -aes256 -traditional -passout "pass:$PW" -out rsa2048-dekinfo.key

# Encrypted PKCS#8.
"$O" pkcs8 -topk8 -in p256.key -v2 aes256 -v2prf hmacWithSHA256 -passout "pass:$PW" -out p256-enc-aes256.key
"$O" pkcs8 -topk8 -in p256.key -v2 des3 -v2prf hmacWithSHA1 -passout "pass:$PW" -out p256-enc-des3-sha1.key
"$O" pkcs8 -topk8 -in p256.key -scrypt -passout "pass:$PW" -out p256-enc-scrypt.key
# shellcheck disable=SC2086
"$O" pkcs8 -topk8 -in p256.key -v1 PBE-SHA1-3DES $LEGACY -passout "pass:$PW" -out p256-enc-pbe-sha1-3des.key

# Key types the app reads but does not generate.
DSAPARAMS=$(mktemp)
trap 'rm -f "$DSAPARAMS"' EXIT INT TERM
"$O" genpkey -genparam -algorithm DSA -pkeyopt pbits:2048 -pkeyopt qbits:256 -out "$DSAPARAMS"
"$O" genpkey -paramfile "$DSAPARAMS" -out dsa2048.key
"$O" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:brainpoolP256r1 -out brainpool256.key
"$O" genpkey -algorithm ED448 -out ed448.key
"$O" ec -in brainpool256.key -out brainpool256-sec1.key

# PKCS#12 bundles of the M2 intermediate CA.
NAME="Rusty Test Issuing CA"
P12="$O pkcs12 -export -in ../int.pem -inkey ../int.key -certfile ../root.pem -passout pass:$PW"
$P12 -name "$NAME" -out int.p12
# shellcheck disable=SC2086
$P12 -name "$NAME" -legacy $LEGACY -out int-legacy.p12
# shellcheck disable=SC2086
$P12 -name "$NAME" -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1 $LEGACY -out int-3des.p12
$P12 -name "$NAME" -nomac -out int-nomac.p12
"$O" pkcs12 -export -nokeys -in ../int.pem -certfile ../root.pem -passout "pass:$PW" -out certs-only.p12
$P12 -name "$NAME" -pbmac1_pbkdf2 -out int-pbmac1.p12
