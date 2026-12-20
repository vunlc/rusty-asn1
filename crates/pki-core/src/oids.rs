//! Object identifiers used by the PKI code.

use const_oid::ObjectIdentifier as O;

const fn o(s: &str) -> O {
    O::new_unwrap(s)
}

// Signature algorithms
pub const RSA_ENCRYPTION: O = o("1.2.840.113549.1.1.1");
pub const MD2_WITH_RSA: O = o("1.2.840.113549.1.1.2");
pub const MD5_WITH_RSA: O = o("1.2.840.113549.1.1.4");
pub const SHA1_WITH_RSA: O = o("1.2.840.113549.1.1.5");
pub const RSASSA_PSS: O = o("1.2.840.113549.1.1.10");
pub const MGF1: O = o("1.2.840.113549.1.1.8");
pub const SHA256_WITH_RSA: O = o("1.2.840.113549.1.1.11");
pub const SHA384_WITH_RSA: O = o("1.2.840.113549.1.1.12");
pub const SHA512_WITH_RSA: O = o("1.2.840.113549.1.1.13");
pub const SHA224_WITH_RSA: O = o("1.2.840.113549.1.1.14");
pub const ECDSA_WITH_SHA1: O = o("1.2.840.10045.4.1");
pub const ECDSA_WITH_SHA224: O = o("1.2.840.10045.4.3.1");
pub const ECDSA_WITH_SHA256: O = o("1.2.840.10045.4.3.2");
pub const ECDSA_WITH_SHA384: O = o("1.2.840.10045.4.3.3");
pub const ECDSA_WITH_SHA512: O = o("1.2.840.10045.4.3.4");
pub const DSA_WITH_SHA1: O = o("1.2.840.10040.4.3");
pub const DSA_WITH_SHA224: O = o("2.16.840.1.101.3.4.3.1");
pub const DSA_WITH_SHA256: O = o("2.16.840.1.101.3.4.3.2");
pub const ED25519: O = o("1.3.101.112");
pub const ED448: O = o("1.3.101.113");
pub const SHA1: O = o("1.3.14.3.2.26");
pub const SHA224: O = o("2.16.840.1.101.3.4.2.4");
pub const SHA256: O = o("2.16.840.1.101.3.4.2.1");
pub const SHA384: O = o("2.16.840.1.101.3.4.2.2");
pub const SHA512: O = o("2.16.840.1.101.3.4.2.3");

// Key algorithms and curves
pub const EC_PUBLIC_KEY: O = o("1.2.840.10045.2.1");
pub const DSA: O = o("1.2.840.10040.4.1");
pub const CURVE_P256: O = o("1.2.840.10045.3.1.7");
pub const CURVE_P384: O = o("1.3.132.0.34");
pub const CURVE_P521: O = o("1.3.132.0.35");
pub const CURVE_P224: O = o("1.3.132.0.33");
pub const CURVE_SECP256K1: O = o("1.3.132.0.10");
pub const CURVE_BRAINPOOL_P256R1: O = o("1.3.36.3.3.2.8.1.1.7");
pub const CURVE_BRAINPOOL_P384R1: O = o("1.3.36.3.3.2.8.1.1.11");
pub const CURVE_BRAINPOOL_P512R1: O = o("1.3.36.3.3.2.8.1.1.13");
pub const X25519: O = o("1.3.101.110");
pub const X448: O = o("1.3.101.111");

// Extensions
pub const SUBJECT_KEY_IDENTIFIER: O = o("2.5.29.14");
pub const KEY_USAGE: O = o("2.5.29.15");
pub const SUBJECT_ALT_NAME: O = o("2.5.29.17");
pub const ISSUER_ALT_NAME: O = o("2.5.29.18");
pub const BASIC_CONSTRAINTS: O = o("2.5.29.19");
pub const NAME_CONSTRAINTS: O = o("2.5.29.30");
pub const CRL_DISTRIBUTION_POINTS: O = o("2.5.29.31");
pub const CERTIFICATE_POLICIES: O = o("2.5.29.32");
pub const POLICY_MAPPINGS: O = o("2.5.29.33");
pub const AUTHORITY_KEY_IDENTIFIER: O = o("2.5.29.35");
pub const POLICY_CONSTRAINTS: O = o("2.5.29.36");
pub const EXT_KEY_USAGE: O = o("2.5.29.37");
pub const FRESHEST_CRL: O = o("2.5.29.46");
pub const INHIBIT_ANY_POLICY: O = o("2.5.29.54");
pub const SUBJECT_INFO_ACCESS: O = o("1.3.6.1.5.5.7.1.11");
pub const AUTHORITY_INFO_ACCESS: O = o("1.3.6.1.5.5.7.1.1");
pub const NETSCAPE_CERT_TYPE: O = o("2.16.840.1.113730.1.1");
pub const NETSCAPE_BASE_URL: O = o("2.16.840.1.113730.1.2");
pub const NETSCAPE_REVOCATION_URL: O = o("2.16.840.1.113730.1.3");
pub const NETSCAPE_CA_REVOCATION_URL: O = o("2.16.840.1.113730.1.4");
pub const NETSCAPE_RENEWAL_URL: O = o("2.16.840.1.113730.1.7");
pub const NETSCAPE_CA_POLICY_URL: O = o("2.16.840.1.113730.1.8");
pub const NETSCAPE_SSL_SERVER_NAME: O = o("2.16.840.1.113730.1.12");
pub const NETSCAPE_COMMENT: O = o("2.16.840.1.113730.1.13");
pub const PRIVATE_KEY_USAGE_PERIOD: O = o("2.5.29.16");
pub const SUBJECT_DIRECTORY_ATTRIBUTES: O = o("2.5.29.9");
pub const CT_PRECERT_SCTS: O = o("1.3.6.1.4.1.11129.2.4.2");
pub const CT_PRECERT_POISON: O = o("1.3.6.1.4.1.11129.2.4.3");
pub const OCSP_NO_CHECK: O = o("1.3.6.1.5.5.7.48.1.5");

// CRL and entry extensions
pub const CRL_NUMBER: O = o("2.5.29.20");
pub const ISSUING_DISTRIBUTION_POINT: O = o("2.5.29.28");
pub const DELTA_CRL_INDICATOR: O = o("2.5.29.27");
pub const REASON_CODE: O = o("2.5.29.21");
pub const INVALIDITY_DATE: O = o("2.5.29.24");
pub const CERTIFICATE_ISSUER: O = o("2.5.29.29");
pub const HOLD_INSTRUCTION_CODE: O = o("2.5.29.23");
pub const EXPIRED_CERTS_ON_CRL: O = o("2.5.29.60");

// Extended key usages
pub const ANY_EXTENDED_KEY_USAGE: O = o("2.5.29.37.0");
pub const EKU_SERVER_AUTH: O = o("1.3.6.1.5.5.7.3.1");
pub const EKU_CLIENT_AUTH: O = o("1.3.6.1.5.5.7.3.2");
pub const EKU_CODE_SIGNING: O = o("1.3.6.1.5.5.7.3.3");
pub const EKU_EMAIL_PROTECTION: O = o("1.3.6.1.5.5.7.3.4");
pub const EKU_TIME_STAMPING: O = o("1.3.6.1.5.5.7.3.8");
pub const EKU_OCSP_SIGNING: O = o("1.3.6.1.5.5.7.3.9");

// Access methods
pub const AD_OCSP: O = o("1.3.6.1.5.5.7.48.1");
pub const AD_CA_ISSUERS: O = o("1.3.6.1.5.5.7.48.2");
pub const AD_CA_REPOSITORY: O = o("1.3.6.1.5.5.7.48.5");
pub const OCSP_BASIC: O = o("1.3.6.1.5.5.7.48.1.1");
pub const OCSP_NONCE: O = o("1.3.6.1.5.5.7.48.1.2");

// Attributes
pub const AT_COMMON_NAME: O = o("2.5.4.3");
pub const AT_SURNAME: O = o("2.5.4.4");
pub const AT_SERIAL_NUMBER: O = o("2.5.4.5");
pub const AT_COUNTRY: O = o("2.5.4.6");
pub const AT_LOCALITY: O = o("2.5.4.7");
pub const AT_STATE: O = o("2.5.4.8");
pub const AT_STREET: O = o("2.5.4.9");
pub const AT_ORGANIZATION: O = o("2.5.4.10");
pub const AT_ORG_UNIT: O = o("2.5.4.11");
pub const AT_TITLE: O = o("2.5.4.12");
pub const AT_GIVEN_NAME: O = o("2.5.4.42");
pub const AT_DOMAIN_COMPONENT: O = o("0.9.2342.19200300.100.1.25");
pub const AT_USER_ID: O = o("0.9.2342.19200300.100.1.1");
pub const AT_EMAIL_ADDRESS: O = o("1.2.840.113549.1.9.1");
pub const AT_EXTENSION_REQUEST: O = o("1.2.840.113549.1.9.14");
pub const AT_CHALLENGE_PASSWORD: O = o("1.2.840.113549.1.9.7");

// PKCS#7 / CMS content types
pub const PKCS7_DATA: O = o("1.2.840.113549.1.7.1");
pub const PKCS7_SIGNED_DATA: O = o("1.2.840.113549.1.7.2");

// Policies
pub const ANY_POLICY: O = o("2.5.29.32.0");
pub const QT_CPS: O = o("1.3.6.1.5.5.7.2.1");
pub const QT_UNOTICE: O = o("1.3.6.1.5.5.7.2.2");
