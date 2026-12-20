#!/bin/sh
# Regenerates the committed pki-core test fixtures with the openssl CLI
# (3.4 or later: it needs -not_before/-not_after and ca -crl_lastupdate).
#
#   sh tools/gen_pki_fixtures.sh
#
# Everything is written to crates/pki-core/tests/data/fixtures/. Working files
# and every key except root.key and int.key stay in a temporary directory.
# Every date is fixed and earlier than the tests' validation time
# (2026-06-01T00:00:00Z), except the OCSP thisUpdate: openssl takes that from
# the clock, and the responses are valid for 100 years from then.
set -eu

O="${OPENSSL:-openssl}"
ROOT_DIR=$(cd "$(dirname "$0")/.." && pwd)
OUT="$ROOT_DIR/crates/pki-core/tests/data/fixtures"
W=$(mktemp -d)
trap 'rm -rf "${W:?}"' EXIT INT TERM
mkdir -p "$OUT"

NB=20250101000000Z
NA=20450101000000Z
BASE_DN="/C=US/O=Rusty ASN.1 Tests"

# Certificate subjects are written in DER order: C first, then O, then CN.
dn() { printf '%s/CN=%s' "$BASE_DN" "$1"; }

cd "$W"

cat > req.cnf <<'EOF'
[req]
distinguished_name = dn
prompt = no
[dn]
CN = unused
EOF

# ---- extension sections ---------------------------------------------------

leaf_base() {
    cat <<'EOF'
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = DNS:api.example.test, DNS:*.apps.example.test, IP:192.0.2.10, email:ops@example.test, URI:https://api.example.test/
certificatePolicies = 2.23.140.1.2.2
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
crlDistributionPoints = URI:http://crl.example.test/int.crl
authorityInfoAccess = OCSP;URI:http://ocsp.example.test, caIssuers;URI:http://ca.example.test/int.cer
nsComment = Rusty test
nsCertType = server
1.3.6.1.4.1.55555.1 = ASN1:UTF8String:hello
EOF
}

simple_leaf() { # name, subjectAltName
    printf '[%s]\n' "$1"
    cat <<EOF
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = $2
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
}

{
    echo '[root_ext]'
    cat <<'EOF'
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF
    echo '[int_ext]'
    cat <<'EOF'
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
crlDistributionPoints = URI:http://crl.example.test/root.crl
authorityInfoAccess = caIssuers;URI:http://ca.example.test/root.cer
EOF
    echo '[leaf_ext]'
    leaf_base
    echo '[leaf_crit_ext]'
    leaf_base
    echo '1.3.6.1.4.1.55555.2 = critical, ASN1:NULL'
    echo '[sub_ext]'
    cat <<'EOF'
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
    echo '[map_ext]'
    cat <<'EOF'
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
policyMappings = 2.16.840.1.101.3.2.1.48.1:2.16.840.1.101.3.2.1.48.2
EOF
    echo '[nc_ext]'
    cat <<'EOF'
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
nameConstraints = critical, permitted;DNS:example.test, permitted;IP:192.0.2.0/255.255.255.0, permitted;email:.example.test, permitted;dirName:nc_dn, excluded;DNS:bad.example.test
[nc_dn]
C = US
O = Rusty ASN.1 Tests
EOF
    simple_leaf deep_ext 'DNS:deep.example.test'
    simple_leaf mapped_ext 'DNS:mapped.example.test'
    simple_leaf nc_ok_ext 'DNS:api.example.test, IP:192.0.2.5'
    simple_leaf nc_bad_ext 'DNS:bad.example.test'
    simple_leaf nc_out_ext 'DNS:api.example.org'
    echo '[ocsp_ext]'
    cat <<'EOF'
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = OCSPSigning
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
    echo '[crlsigner_ext]'
    cat <<'EOF'
basicConstraints = critical, CA:FALSE
keyUsage = critical, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
crlDistributionPoints = URI:http://crl.example.test/root.crl
EOF
    echo '[self_ext]'
    cat <<'EOF'
basicConstraints = critical, CA:TRUE
subjectKeyIdentifier = hash
EOF
} > ext.cnf

# ---- helpers ----------------------------------------------------------------

# genkey KEYFILE ALG [pkeyopt...]
genkey() {
    kf=$1; alg=$2; shift 2
    opts=""
    for o in "$@"; do opts="$opts -pkeyopt $o"; done
    # shellcheck disable=SC2086
    "$O" genpkey -algorithm "$alg" $opts -out "$kf" 2>/dev/null
}

# sign OUT.pem CN KEY SECTION SERIAL CA.pem CAKEY [openssl x509 digest/sigopt args...]
# CA.pem "-" means self-signed with KEY.
sign() {
    out=$1; cn=$2; key=$3; sect=$4; serial=$5; ca=$6; cakey=$7; shift 7
    "$O" req -new -key "$key" -subj "$(dn "$cn")" -config req.cnf -out "$W/tmp.csr"
    if [ "$ca" = "-" ]; then
        auth="-signkey $key"
    else
        auth="-CA $ca -CAkey $cakey"
    fi
    # shellcheck disable=SC2086
    "$O" x509 -req -in "$W/tmp.csr" $auth -set_serial "$serial" \
        -not_before "${NOT_BEFORE:-$NB}" -not_after "$NA" \
        -extfile ext.cnf -extensions "$sect" "$@" -out "$out"
}

# ---- chain --------------------------------------------------------------------

genkey root.key RSA rsa_keygen_bits:2048
genkey int.key EC ec_paramgen_curve:P-384
genkey leaf.key EC ec_paramgen_curve:P-256
genkey int2.key EC ec_paramgen_curve:P-256

sign root.pem 'Rusty Test Root CA' root.key root_ext 0x01 - - -sha256
sign int.pem 'Rusty Test Issuing CA' int.key int_ext 0x02 root.pem root.key -sha256
sign leaf.pem api.example.test leaf.key leaf_ext 0x4F1C930A7E22D108 int.pem int.key -sha384
sign leaf-revoked.pem revoked.example.test leaf.key leaf_ext 0x1001 int.pem int.key -sha384
sign leaf-critical-unknown.pem critical.example.test leaf.key leaf_crit_ext 0x1002 int.pem int.key -sha384

sign int2.pem 'Rusty Test Sub CA' int2.key sub_ext 0x03 int.pem int.key -sha384
sign leaf2.pem deep.example.test leaf.key deep_ext 0x1003 int2.pem int2.key -sha256

genkey map.key EC ec_paramgen_curve:P-256
sign int-policymap.pem 'Rusty Mapping CA' map.key map_ext 0x04 root.pem root.key -sha256
sign leaf-policymap.pem mapped.example.test leaf.key mapped_ext 0x1004 int-policymap.pem map.key -sha256

genkey nc.key EC ec_paramgen_curve:P-256
sign int-nc.pem 'Rusty Constrained CA' nc.key nc_ext 0x05 root.pem root.key -sha256
sign leaf-nc-ok.pem nc-ok.example.test leaf.key nc_ok_ext 0x1005 int-nc.pem nc.key -sha256
sign leaf-nc-excluded.pem nc-excluded.example.test leaf.key nc_bad_ext 0x1006 int-nc.pem nc.key -sha256
sign leaf-nc-outside.pem nc-outside.example.test leaf.key nc_out_ext 0x1007 int-nc.pem nc.key -sha256

# A separate CRL signing key for the Issuing CA's name, certified by the root.
genkey crlsign.key EC ec_paramgen_curve:P-384
sign int-crlsigner.pem 'Rusty Test Issuing CA' crlsign.key crlsigner_ext 0x08 root.pem root.key -sha256
# The same CRL signing key, certified instead by a second, unrelated root.
genkey other-root.key EC ec_paramgen_curve:P-256
sign other-root.pem 'Rusty Other Root CA' other-root.key root_ext 0x09 - - -sha256
sign int-crlsigner-other.pem 'Rusty Test Issuing CA' crlsign.key crlsigner_ext 0x0A other-root.pem other-root.key -sha256
# Another CRL signing key for the Issuing CA's name, certified by an
# intermediate (Rusty Signer Sub CA) instead of by the root.
genkey signer-sub.key EC ec_paramgen_curve:P-256
sign signer-sub.pem 'Rusty Signer Sub CA' signer-sub.key int_ext 0x0B root.pem root.key -sha256
genkey crlsign-sub.key EC ec_paramgen_curve:P-384
sign int-crlsigner-sub.pem 'Rusty Test Issuing CA' crlsign-sub.key crlsigner_ext 0x0C signer-sub.pem signer-sub.key -sha256
# Three nested separate CRL signers: the Issuing CA's CRL signer is under
# Nested X1 CA, whose CRL signer is under Nested X2 CA, whose CRL signer is
# under the root.
genkey nested-x1.key EC ec_paramgen_curve:P-256
genkey nested-x2.key EC ec_paramgen_curve:P-256
genkey nested-s1.key EC ec_paramgen_curve:P-256
genkey nested-s2.key EC ec_paramgen_curve:P-256
genkey nested-s3.key EC ec_paramgen_curve:P-256
sign nested-x1.pem 'Rusty Nested X1 CA' nested-x1.key sub_ext 0x0D root.pem root.key -sha256
sign nested-x2.pem 'Rusty Nested X2 CA' nested-x2.key sub_ext 0x0E root.pem root.key -sha256
sign nested-s1.pem 'Rusty Test Issuing CA' nested-s1.key crlsigner_ext 0x0F nested-x1.pem nested-x1.key -sha256
sign nested-s2.pem 'Rusty Nested X1 CA' nested-s2.key crlsigner_ext 0x10 nested-x2.pem nested-x2.key -sha256
sign nested-s3.pem 'Rusty Nested X2 CA' nested-s3.key crlsigner_ext 0x11 root.pem root.key -sha256

# Fingerprints, as `openssl x509 -fingerprint` prints them.
"$O" x509 -in leaf.pem -noout -fingerprint -sha256 > leaf.sha256
"$O" x509 -in leaf.pem -noout -fingerprint -sha1 > leaf.sha1

# ---- CRLs ---------------------------------------------------------------------

LAST=20250601000000Z

# crl NAME CA.pem CAKEY NEXTUPDATE EXT_SECTION INDEX_FILE
# LAST_UPDATE overrides the lastUpdate (thisUpdate) date.
crl() {
    name=$1; ca=$2; cakey=$3; next=$4; sect=$5; idx=$6
    printf '01\n' > crlnumber
    cat > "ca-$name.cnf" <<EOF
[ca]
default_ca = CA_default
[CA_default]
database = $idx
crlnumber = $W/crlnumber
default_md = sha384
default_crl_days = 30
crl_extensions = $sect
[crl_plain]
authorityKeyIdentifier = keyid
[idp_url]
authorityKeyIdentifier = keyid
issuingDistributionPoint = critical, @idp_url_s
[idp_url_s]
fullname = URI:http://crl.example.test/int.crl
[idp_other]
authorityKeyIdentifier = keyid
issuingDistributionPoint = critical, @idp_other_s
[idp_other_s]
fullname = URI:http://crl.example.test/other.crl
[idp_ca]
authorityKeyIdentifier = keyid
issuingDistributionPoint = critical, @idp_ca_s
[idp_ca_s]
onlyCA = TRUE
[idp_reasons]
authorityKeyIdentifier = keyid
issuingDistributionPoint = critical, @idp_reasons_s
[idp_reasons_s]
fullname = URI:http://crl.example.test/int.crl
onlysomereasons = keyCompromise
EOF
    "$O" ca -gencrl -config "ca-$name.cnf" -cert "$ca" -keyfile "$cakey" \
        -crl_lastupdate "${LAST_UPDATE:-$LAST}" -crl_nextupdate "$next" -out "$OUT/$name.crl"
}

: > empty.txt
printf 'R\t%s\t%s,keyCompromise\t1001\tunknown\t%s\n' \
    "${NA#??}" "${LAST#??}" "$(dn revoked.example.test)" > revoked.txt

crl root root.pem root.key $NA crl_plain "$W/empty.txt"
crl int int.pem int.key $NA crl_plain "$W/revoked.txt"
crl int-stale int.pem int.key 20260101000000Z crl_plain "$W/empty.txt"
crl int-idp int.pem int.key $NA idp_url "$W/revoked.txt"
crl int-idp-other int.pem int.key $NA idp_other "$W/empty.txt"
crl int-idp-ca-only int.pem int.key $NA idp_ca "$W/empty.txt"
crl int-idp-reasons int.pem int.key $NA idp_reasons "$W/empty.txt"
crl int-by-signer int-crlsigner.pem crlsign.key $NA crl_plain "$W/revoked.txt"
crl int-by-sub-signer int-crlsigner-sub.pem crlsign-sub.key $NA crl_plain "$W/revoked.txt"
crl signer-sub signer-sub.pem signer-sub.key $NA crl_plain "$W/empty.txt"
crl int-by-nested-s1 nested-s1.pem nested-s1.key $NA crl_plain "$W/revoked.txt"
crl nested-x1-by-s2 nested-s2.pem nested-s2.key $NA crl_plain "$W/empty.txt"
crl nested-x2-by-s3 nested-s3.pem nested-s3.key $NA crl_plain "$W/empty.txt"
# An older, empty CRL from the Issuing CA (issued before int-by-signer.crl,
# which revokes leaf-revoked), and a root CRL that covers only CA
# certificates, so not the CA:FALSE CRL signer.
crl root-idp-ca-only root.pem root.key $NA idp_ca "$W/empty.txt"
LAST_UPDATE=20250101000000Z crl int-empty-old int.pem int.key $NA crl_plain "$W/empty.txt"

# ---- bundles, CSR -----------------------------------------------------------------

cat root.pem leaf.pem int.pem leaf.pem > bundle.pem
"$O" crl2pkcs7 -nocrl -certfile leaf.pem -certfile int.pem -certfile root.pem \
    -outform DER -out chain.p7b
"$O" req -new -key leaf.key -subj "$(dn req.example.test)" \
    -addext subjectAltName=DNS:req.example.test -sha256 -out req.csr

# ---- OCSP -----------------------------------------------------------------------------

genkey ocsp.key EC ec_paramgen_curve:P-256
sign ocsp-responder.pem 'Rusty OCSP Responder' ocsp.key ocsp_ext 0x06 int.pem int.key -sha384

printf 'V\t%s\t\t%s\tunknown\t%s\n' "${NA#??}" 4F1C930A7E22D108 "$(dn api.example.test)" > ocsp-index.txt
printf 'R\t%s\t%s,keyCompromise\t1001\tunknown\t%s\n' \
    "${NA#??}" "${LAST#??}" "$(dn revoked.example.test)" >> ocsp-index.txt

"$O" ocsp -issuer int.pem -cert leaf.pem -no_nonce -reqout ocsp-req.der
"$O" ocsp -issuer int.pem -cert leaf-revoked.pem -no_nonce -reqout ocsp-req-revoked.der
"$O" ocsp -index ocsp-index.txt -rsigner int.pem -rkey int.key -CA int.pem \
    -reqin ocsp-req.der -respout ocsp-good.der -ndays 36500 >/dev/null 2>&1
"$O" ocsp -index ocsp-index.txt -rsigner int.pem -rkey int.key -CA int.pem \
    -reqin ocsp-req-revoked.der -respout ocsp-revoked.der -ndays 36500 >/dev/null 2>&1
"$O" ocsp -index ocsp-index.txt -rsigner ocsp-responder.pem -rkey ocsp.key -CA int.pem \
    -reqin ocsp-req.der -respout ocsp-delegated.der -ndays 36500 >/dev/null 2>&1
# A good answer without nextUpdate (no -ndays): current for a day only.
"$O" ocsp -index ocsp-index.txt -rsigner int.pem -rkey int.key -CA int.pem \
    -reqin ocsp-req.der -respout ocsp-good-no-next.der >/dev/null 2>&1
# A revoked answer without nextUpdate: it counts at any age.
"$O" ocsp -index ocsp-index.txt -rsigner int.pem -rkey int.key -CA int.pem \
    -reqin ocsp-req-revoked.der -respout ocsp-revoked-no-next.der >/dev/null 2>&1

# ---- old dates, one self-signed certificate per signature algorithm ----------------------------

genkey old.key RSA rsa_keygen_bits:2048
NOT_BEFORE=19500101120100Z sign old-1950.pem 'Old 1950' old.key self_ext 0x07 - - -sha256

genkey s-rsa.key RSA rsa_keygen_bits:2048
genkey s-p256.key EC ec_paramgen_curve:P-256
genkey s-p384.key EC ec_paramgen_curve:P-384
genkey s-p521.key EC ec_paramgen_curve:P-521
genkey s-k1.key EC ec_paramgen_curve:secp256k1
genkey s-bp256.key EC ec_paramgen_curve:brainpoolP256r1
genkey s-bp384.key EC ec_paramgen_curve:brainpoolP384r1
genkey s-ed25519.key ED25519
genkey s-ed448.key ED448
"$O" genpkey -genparam -algorithm DSA -pkeyopt dsa_paramgen_bits:2048 -pkeyopt dsa_paramgen_q_bits:256 -out dsa.param 2>/dev/null
"$O" genpkey -paramfile dsa.param -out s-dsa.key 2>/dev/null

selfsig() { # name key args...
    n=$1; k=$2; shift 2
    sign "sig-$n.pem" "sig $n" "$k" self_ext 0x10 - - "$@"
}
selfsig rsa-sha1 s-rsa.key -sha1
selfsig rsa-pss s-rsa.key -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32
selfsig p256 s-p256.key -sha256
selfsig p384 s-p384.key -sha384
selfsig p521 s-p521.key -sha512
selfsig secp256k1 s-k1.key -sha256
selfsig brainpool256 s-bp256.key -sha256
selfsig brainpool384 s-bp384.key -sha384
selfsig ed25519 s-ed25519.key
selfsig ed448 s-ed448.key
selfsig dsa s-dsa.key -sha256

# sig-p256 with its last byte flipped (the last byte is inside the signature).
"$O" x509 -in sig-p256.pem -outform DER -out sig-p256.der
size=$(wc -c < sig-p256.der | tr -d ' ')
last=$(tail -c 1 sig-p256.der | od -An -tu1 | tr -d ' ')
flipped=$(( last ^ 1 ))
head -c $((size - 1)) sig-p256.der > sig-p256-tampered.der
printf "$(printf '\\%03o' "$flipped")" >> sig-p256-tampered.der

# ---- publish ------------------------------------------------------------------------------------

for f in root int leaf leaf-revoked leaf-critical-unknown int2 leaf2 int-policymap \
    leaf-policymap int-nc int-crlsigner other-root int-crlsigner-other signer-sub int-crlsigner-sub \
    nested-x1 nested-x2 nested-s1 nested-s2 nested-s3 leaf-nc-ok leaf-nc-excluded leaf-nc-outside ocsp-responder \
    old-1950 sig-rsa-sha1 sig-rsa-pss sig-p256 sig-p384 sig-p521 sig-secp256k1 \
    sig-brainpool256 sig-brainpool384 sig-ed25519 sig-ed448 sig-dsa; do
    cp "$f.pem" "$OUT/$f.pem"
done
for f in root.key int.key leaf.sha256 leaf.sha1 bundle.pem chain.p7b req.csr \
    ocsp-req.der ocsp-good.der ocsp-good-no-next.der ocsp-revoked.der ocsp-revoked-no-next.der \
    ocsp-delegated.der sig-p256-tampered.der; do
    cp "$f" "$OUT/$f"
done
# Responses from delegated responders that must be refused.
sh "$ROOT_DIR/tools/gen_pki_ocsp_responder_fixtures.sh"
echo "Fixtures written to $OUT"
