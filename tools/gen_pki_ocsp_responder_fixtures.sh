#!/bin/sh
# Generates OCSP responses for leaf.pem signed by delegated responders that
# must NOT be accepted, from the committed fixtures (int.pem, int.key,
# leaf.pem, ocsp-req.der). gen_pki_fixtures.sh runs it last; it can also be
# run on its own without touching the other fixtures:
#
#   sh tools/gen_pki_ocsp_responder_fixtures.sh
#
#   ocsp-responder-noeku.der    responder issued by the Issuing CA, without OCSPSigning
#   ocsp-responder-otherkey.der responder whose issuer name is the Issuing CA's
#                               but which another key signed
#   ocsp-responder-othername.der responder signed by the Issuing CA's key under
#                               another issuer name
set -eu

O="${OPENSSL:-openssl}"
ROOT_DIR=$(cd "$(dirname "$0")/.." && pwd)
OUT="$ROOT_DIR/crates/pki-core/tests/data/fixtures"
W=$(mktemp -d)
trap 'rm -rf "${W:?}"' EXIT INT TERM
cd "$W"

BASE_DN="/C=US/O=Rusty ASN.1 Tests"
NB=20250101000000Z
NA=20450101000000Z

cat > req.cnf <<'CNF'
[req]
distinguished_name = dn
prompt = no
[dn]
CN = unused
CNF
cat > ext.cnf <<'CNF'
[ocsp_ext]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = OCSPSigning
[noeku_ext]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
CNF

"$O" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out resp.key 2>/dev/null
"$O" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out fake.key 2>/dev/null
"$O" req -new -key resp.key -subj "$BASE_DN/CN=Rusty Rogue Responder" -config req.cnf -out resp.csr

# issue OUT.pem SECTION CA.pem CAKEY SERIAL
issue() {
    "$O" x509 -req -in resp.csr -CA "$3" -CAkey "$4" -set_serial "$5" \
        -not_before "$NB" -not_after "$NA" -extfile ext.cnf -extensions "$2" -sha256 -out "$1" 2>/dev/null
}

# A CA certificate with the Issuing CA's name but another key, and one with
# the Issuing CA's key but another name.
"$O" req -new -x509 -key fake.key -subj "$BASE_DN/CN=Rusty Test Issuing CA" -config req.cnf \
    -addext basicConstraints=critical,CA:TRUE -days 7300 -out fake-name.pem 2>/dev/null
"$O" req -new -x509 -key "$OUT/int.key" -subj "$BASE_DN/CN=Rusty Other Issuing CA" -config req.cnf \
    -addext basicConstraints=critical,CA:TRUE -days 7300 -out other-name.pem 2>/dev/null

issue noeku.pem noeku_ext "$OUT/int.pem" "$OUT/int.key" 0x20
issue otherkey.pem ocsp_ext fake-name.pem fake.key 0x21
issue othername.pem ocsp_ext other-name.pem "$OUT/int.key" 0x22

printf 'V\t%s\t\t%s\tunknown\t%s\n' "${NA#??}" 4F1C930A7E22D108 "$BASE_DN/CN=api.example.test" > index.txt

for r in noeku otherkey othername; do
    "$O" ocsp -index index.txt -rsigner "$r.pem" -rkey resp.key -CA "$OUT/int.pem" \
        -reqin "$OUT/ocsp-req.der" -respout "$OUT/ocsp-responder-$r.der" -ndays 36500 >/dev/null 2>&1
done
echo "OCSP responder fixtures written to $OUT"
