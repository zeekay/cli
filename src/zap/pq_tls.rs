//! Strict Pure-PQ mTLS 1.3 (`ML-KEM-1024` + `ML-DSA-65`, empty ALPN) for native
//! binary ZAP over `.zt` private fabric endpoints.
//!
//! Reuses the ONE Hanzo Pure-PQ CA (`hanzo-pq-zap-tls` / `/etc/hanzo/pq-zap-tls` /
//! `HANZO_PQ_TLS_DIR` / `ZAP_TLS_DIR` / `~/local-prod/pq-zap-tls`). Classical key
//! exchanges, hybrid curves, TLS 1.2, and non-ML-DSA certificates are rejected
//! fail-closed.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use chrono::NaiveDateTime;
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner, Verifier as FipsVerifier};
use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Ciphertext, Encoded, EncodedSizeUser, KemCore, MlKem1024};
use rand::rngs::OsRng;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, NamedGroup,
    PeerMisbehaved, ProtocolVersion, SignatureAlgorithm, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

/// Canonical internal Pure-PQ mesh SAN/CN on `Secret/hanzo-pq-zap-tls`.
pub(crate) const DEFAULT_PQ_MESH_SNI: &str = "hanzo-pq-zap.internal";
/// Canonical system Pure-PQ mTLS bundle directory.
pub(crate) const DEFAULT_PQ_TLS_DIR: &str = "/etc/hanzo/pq-zap-tls";

// FIPS 204 ML-DSA OIDs (DER value bytes): 2.16.840.1.101.3.4.3.{17,18,19}.
const OID_ML_DSA_44: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11];
const OID_ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
const OID_ML_DSA_87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];

/// Resolved Pure-PQ mTLS 1.3 bundle paths for Hanzo's ONE PQ CA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PurePqTlsBundle {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub ca_path: PathBuf,
    pub server_name: String,
}

/// Discover the Hanzo Pure-PQ mTLS 1.3 bundle using standard env and filesystem
/// precedence:
/// 1. Explicit file env vars (`HANZO_ZAP_TLS_{CERT,KEY,CA}` or `ZAP_TLS_{CERT,KEY,CA}`)
/// 2. `HANZO_PQ_TLS_DIR`
/// 3. `ZAP_TLS_DIR`
/// 4. `/etc/hanzo/pq-zap-tls`
/// 5. `~/local-prod/pq-zap-tls`
pub(crate) fn discover_pq_tls_bundle() -> Option<PurePqTlsBundle> {
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    discover_pq_tls_bundle_from(
        |k| std::env::var(k).ok(),
        home.as_deref(),
        Path::new(DEFAULT_PQ_TLS_DIR),
    )
}

pub(crate) fn discover_pq_tls_bundle_from<F>(
    env_lookup: F,
    home_dir: Option<&Path>,
    default_dir: &Path,
) -> Option<PurePqTlsBundle>
where
    F: Fn(&str) -> Option<String>,
{
    let get = |k: &str| -> Option<String> {
        env_lookup(k)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let server_name = get("HANZO_ZAP_TLS_SERVER_NAME")
        .or_else(|| get("ZAP_TLS_SERVER_NAME"))
        .unwrap_or_else(|| DEFAULT_PQ_MESH_SNI.to_string());

    let explicit_cert = get("HANZO_ZAP_TLS_CERT").or_else(|| get("ZAP_TLS_CERT"));
    let explicit_key = get("HANZO_ZAP_TLS_KEY").or_else(|| get("ZAP_TLS_KEY"));
    let explicit_ca = get("HANZO_ZAP_TLS_CA")
        .or_else(|| get("ZAP_TLS_CA"))
        .or_else(|| get("HANZO_PQ_TLS_CA"));

    if let (Some(cert), Some(key), Some(ca)) = (explicit_cert, explicit_key, explicit_ca) {
        let cert_path = PathBuf::from(cert);
        let key_path = PathBuf::from(key);
        let ca_path = PathBuf::from(ca);
        if cert_path.is_file() && key_path.is_file() && ca_path.is_file() {
            return Some(PurePqTlsBundle {
                cert_path,
                key_path,
                ca_path,
                server_name,
            });
        }
    }

    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(d) = get("HANZO_PQ_TLS_DIR") {
        dirs.push(PathBuf::from(d));
    }
    if let Some(d) = get("ZAP_TLS_DIR") {
        dirs.push(PathBuf::from(d));
    }
    dirs.push(default_dir.to_path_buf());
    if let Some(home) = home_dir {
        dirs.push(home.join("local-prod").join("pq-zap-tls"));
    }

    for dir in dirs {
        let cert_path = dir.join("tls.crt");
        let key_path = dir.join("tls.key");
        let ca_path = dir.join("ca.crt");
        if cert_path.is_file() && key_path.is_file() && ca_path.is_file() {
            return Some(PurePqTlsBundle {
                cert_path,
                key_path,
                ca_path,
                server_name,
            });
        }
    }
    None
}

// ---- Pure FIPS 203 ML-KEM-1024 TLS 1.3 Key Exchange -------------------------

type Ek1024 = <MlKem1024 as KemCore>::EncapsulationKey;
type Dk1024 = <MlKem1024 as KemCore>::DecapsulationKey;

#[derive(Debug)]
struct MlKem1024Kx;

static MLKEM1024_KX: &dyn SupportedKxGroup = &MlKem1024Kx;

struct MlKem1024Active {
    dk: Dk1024,
    pub_key: Vec<u8>,
}

impl SupportedKxGroup for MlKem1024Kx {
    fn start(&self) -> std::result::Result<Box<dyn ActiveKeyExchange>, TlsError> {
        let (dk, ek) = MlKem1024::generate(&mut OsRng);
        let pub_key = ek.as_bytes().as_slice().to_vec();
        Ok(Box::new(MlKem1024Active { dk, pub_key }))
    }

    fn start_and_complete(
        &self,
        peer_pub_key: &[u8],
    ) -> std::result::Result<CompletedKeyExchange, TlsError> {
        let enc = Encoded::<Ek1024>::try_from(peer_pub_key)
            .map_err(|_| TlsError::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        let ek = <MlKem1024 as KemCore>::EncapsulationKey::from_bytes(&enc);
        // FIPS 203 Section 7.2 canonical modulus check.
        if ek.as_bytes().as_slice() != peer_pub_key {
            return Err(TlsError::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));
        }
        let (ct, ss) = ek
            .encapsulate(&mut OsRng)
            .map_err(|_| TlsError::General("ML-KEM-1024 encapsulate failed".into()))?;
        Ok(CompletedKeyExchange {
            group: NamedGroup::MLKEM1024,
            pub_key: ct.as_slice().to_vec(),
            secret: SharedSecret::from(ss.as_slice()),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::MLKEM1024
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for MlKem1024Active {
    fn complete(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> std::result::Result<SharedSecret, TlsError> {
        let ct = Ciphertext::<MlKem1024>::try_from(peer_pub_key)
            .map_err(|_| TlsError::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        let ss = self
            .dk
            .decapsulate(&ct)
            .map_err(|_| TlsError::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        Ok(SharedSecret::from(ss.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::MLKEM1024
    }
}

/// Pure-PQ TLS 1.3 `CryptoProvider`: ML-KEM-1024 (`0x0202`) ONLY, zero classical or hybrid groups.
pub(crate) fn pure_pq_crypto_provider() -> CryptoProvider {
    let mut base = rustls::crypto::ring::default_provider();
    base.kx_groups = vec![MLKEM1024_KX];
    base
}

// ---- FIPS 204 ML-DSA (44/65/87) Keys, X.509 & PKCS#8 DER --------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MlDsaAlg {
    Dsa44,
    Dsa65,
    Dsa87,
}

impl MlDsaAlg {
    fn from_oid(oid: &[u8]) -> Option<Self> {
        match oid {
            OID_ML_DSA_44 => Some(Self::Dsa44),
            OID_ML_DSA_65 => Some(Self::Dsa65),
            OID_ML_DSA_87 => Some(Self::Dsa87),
            _ => None,
        }
    }

    pub(crate) fn signature_scheme(self) -> SignatureScheme {
        match self {
            Self::Dsa44 => SignatureScheme::ML_DSA_44,
            Self::Dsa65 => SignatureScheme::ML_DSA_65,
            Self::Dsa87 => SignatureScheme::ML_DSA_87,
        }
    }
}

#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum MlDsaPublicKey {
    Dsa44(ml_dsa_44::PublicKey),
    Dsa65(ml_dsa_65::PublicKey),
    Dsa87(ml_dsa_87::PublicKey),
}

impl fmt::Debug for MlDsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Dsa44(_) => "MlDsaPublicKey(ML-DSA-44)",
            Self::Dsa65(_) => "MlDsaPublicKey(ML-DSA-65)",
            Self::Dsa87(_) => "MlDsaPublicKey(ML-DSA-87)",
        })
    }
}

impl MlDsaPublicKey {
    fn from_bytes(alg: MlDsaAlg, bytes: &[u8]) -> Result<Self> {
        match alg {
            MlDsaAlg::Dsa44 => {
                let arr: [u8; ml_dsa_44::PK_LEN] = bytes
                    .try_into()
                    .map_err(|_| anyhow!("invalid ML-DSA-44 public key length {}", bytes.len()))?;
                let pk = ml_dsa_44::PublicKey::try_from_bytes(arr)
                    .map_err(|e| anyhow!("invalid ML-DSA-44 public key: {e}"))?;
                Ok(Self::Dsa44(pk))
            }
            MlDsaAlg::Dsa65 => {
                let arr: [u8; ml_dsa_65::PK_LEN] = bytes
                    .try_into()
                    .map_err(|_| anyhow!("invalid ML-DSA-65 public key length {}", bytes.len()))?;
                let pk = ml_dsa_65::PublicKey::try_from_bytes(arr)
                    .map_err(|e| anyhow!("invalid ML-DSA-65 public key: {e}"))?;
                Ok(Self::Dsa65(pk))
            }
            MlDsaAlg::Dsa87 => {
                let arr: [u8; ml_dsa_87::PK_LEN] = bytes
                    .try_into()
                    .map_err(|_| anyhow!("invalid ML-DSA-87 public key length {}", bytes.len()))?;
                let pk = ml_dsa_87::PublicKey::try_from_bytes(arr)
                    .map_err(|e| anyhow!("invalid ML-DSA-87 public key: {e}"))?;
                Ok(Self::Dsa87(pk))
            }
        }
    }

    fn alg(&self) -> MlDsaAlg {
        match self {
            Self::Dsa44(_) => MlDsaAlg::Dsa44,
            Self::Dsa65(_) => MlDsaAlg::Dsa65,
            Self::Dsa87(_) => MlDsaAlg::Dsa87,
        }
    }

    pub(crate) fn verify(&self, message: &[u8], sig: &[u8]) -> bool {
        match self {
            Self::Dsa44(pk) => sig
                .try_into()
                .ok()
                .is_some_and(|s: &[u8; ml_dsa_44::SIG_LEN]| pk.verify(message, s, &[])),
            Self::Dsa65(pk) => sig
                .try_into()
                .ok()
                .is_some_and(|s: &[u8; ml_dsa_65::SIG_LEN]| pk.verify(message, s, &[])),
            Self::Dsa87(pk) => sig
                .try_into()
                .ok()
                .is_some_and(|s: &[u8; ml_dsa_87::SIG_LEN]| pk.verify(message, s, &[])),
        }
    }
}

#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum MlDsaPrivateKey {
    Dsa44(ml_dsa_44::PrivateKey),
    Dsa65(ml_dsa_65::PrivateKey),
    Dsa87(ml_dsa_87::PrivateKey),
}

impl fmt::Debug for MlDsaPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Dsa44(_) => "MlDsaPrivateKey(ML-DSA-44)",
            Self::Dsa65(_) => "MlDsaPrivateKey(ML-DSA-65)",
            Self::Dsa87(_) => "MlDsaPrivateKey(ML-DSA-87)",
        })
    }
}

impl MlDsaPrivateKey {
    fn alg(&self) -> MlDsaAlg {
        match self {
            Self::Dsa44(_) => MlDsaAlg::Dsa44,
            Self::Dsa65(_) => MlDsaAlg::Dsa65,
            Self::Dsa87(_) => MlDsaAlg::Dsa87,
        }
    }

    fn from_seed(alg: MlDsaAlg, seed: &[u8; 32]) -> Self {
        match alg {
            MlDsaAlg::Dsa44 => Self::Dsa44(ml_dsa_44::KG::keygen_from_seed(seed).1),
            MlDsaAlg::Dsa65 => Self::Dsa65(ml_dsa_65::KG::keygen_from_seed(seed).1),
            MlDsaAlg::Dsa87 => Self::Dsa87(ml_dsa_87::KG::keygen_from_seed(seed).1),
        }
    }

    fn from_expanded(alg: MlDsaAlg, raw: &[u8]) -> Result<Self> {
        match alg {
            MlDsaAlg::Dsa44 => {
                let arr: [u8; ml_dsa_44::SK_LEN] = raw
                    .try_into()
                    .map_err(|_| anyhow!("invalid ML-DSA-44 private key length {}", raw.len()))?;
                Ok(Self::Dsa44(
                    ml_dsa_44::PrivateKey::try_from_bytes(arr)
                        .map_err(|e| anyhow!("invalid ML-DSA-44 private key: {e}"))?,
                ))
            }
            MlDsaAlg::Dsa65 => {
                let arr: [u8; ml_dsa_65::SK_LEN] = raw
                    .try_into()
                    .map_err(|_| anyhow!("invalid ML-DSA-65 private key length {}", raw.len()))?;
                Ok(Self::Dsa65(
                    ml_dsa_65::PrivateKey::try_from_bytes(arr)
                        .map_err(|e| anyhow!("invalid ML-DSA-65 private key: {e}"))?,
                ))
            }
            MlDsaAlg::Dsa87 => {
                let arr: [u8; ml_dsa_87::SK_LEN] = raw
                    .try_into()
                    .map_err(|_| anyhow!("invalid ML-DSA-87 private key length {}", raw.len()))?;
                Ok(Self::Dsa87(
                    ml_dsa_87::PrivateKey::try_from_bytes(arr)
                        .map_err(|e| anyhow!("invalid ML-DSA-87 private key: {e}"))?,
                ))
            }
        }
    }

    pub(crate) fn sign_pure(&self, message: &[u8]) -> std::result::Result<Vec<u8>, TlsError> {
        match self {
            Self::Dsa44(sk) => sk
                .try_sign(message, &[])
                .map(|s| s.to_vec())
                .map_err(|e| TlsError::General(format!("ML-DSA-44 sign failed: {e}"))),
            Self::Dsa65(sk) => sk
                .try_sign(message, &[])
                .map(|s| s.to_vec())
                .map_err(|e| TlsError::General(format!("ML-DSA-65 sign failed: {e}"))),
            Self::Dsa87(sk) => sk
                .try_sign(message, &[])
                .map(|s| s.to_vec())
                .map_err(|e| TlsError::General(format!("ML-DSA-87 sign failed: {e}"))),
        }
    }

    /// Parse a FIPS 204 ML-DSA PKCS#8 `PrivateKeyInfo` DER blob (RFC 9881 seed,
    /// expanded key, or both-sequence encoding). Rejects classical keys fail-closed.
    pub(crate) fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        let (outer, rest) = read_der_tlv(der)?;
        if outer.tag != 0x30 || !rest.is_empty() {
            bail!("PKCS#8 PrivateKeyInfo must be a single DER SEQUENCE");
        }
        let mut inner = outer.value;
        let (ver, next) = read_der_tlv(inner)?;
        if ver.tag != 0x02 {
            bail!("PKCS#8 version must be an INTEGER");
        }
        inner = next;

        let (alg_seq, next) = read_der_tlv(inner)?;
        if alg_seq.tag != 0x30 {
            bail!("PKCS#8 AlgorithmIdentifier must be a SEQUENCE");
        }
        let (oid_tlv, _) = read_der_tlv(alg_seq.value)?;
        if oid_tlv.tag != 0x06 {
            bail!("PKCS#8 AlgorithmIdentifier missing OID");
        }
        let alg = MlDsaAlg::from_oid(oid_tlv.value)
            .ok_or_else(|| anyhow!("refusing non-ML-DSA client private key (Pure-PQ required)"))?;
        inner = next;

        let (pk_oct, _) = read_der_tlv(inner)?;
        if pk_oct.tag != 0x04 {
            bail!("PKCS#8 privateKey must be an OCTET STRING");
        }
        let body = pk_oct.value;

        // Form 1: raw 32-byte seed.
        if body.len() == 32 {
            let seed: [u8; 32] = body.try_into().unwrap();
            return Ok(Self::from_seed(alg, &seed));
        }

        // Form 2: [0] IMPLICIT OCTET STRING (RFC 9881 / Go 1.27 seed encoding).
        if let Ok((tlv, rem)) = read_der_tlv(body) {
            if rem.is_empty() {
                if tlv.tag == 0x80 && tlv.value.len() == 32 {
                    let seed: [u8; 32] = tlv.value.try_into().unwrap();
                    return Ok(Self::from_seed(alg, &seed));
                }
                // Form 3: OCTET STRING wrapping expanded key.
                if tlv.tag == 0x04 {
                    return Self::from_expanded(alg, tlv.value);
                }
                // Form 4: SEQUENCE { OCTET STRING(seed), OCTET STRING(expanded) }.
                if tlv.tag == 0x30 {
                    let (first, _) = read_der_tlv(tlv.value)?;
                    if first.tag == 0x04 && first.value.len() == 32 {
                        let seed: [u8; 32] = first.value.try_into().unwrap();
                        return Ok(Self::from_seed(alg, &seed));
                    }
                }
            }
        }

        // Form 5: raw expanded secret key directly inside PKCS#8 privateKey OCTET STRING.
        Self::from_expanded(alg, body)
    }
}

/// Minimal zero-unsafe ASN.1 DER TLV slice.
struct DerTlv<'a> {
    tag: u8,
    full: &'a [u8],
    value: &'a [u8],
}

fn read_der_tlv(input: &[u8]) -> Result<(DerTlv<'_>, &[u8])> {
    if input.len() < 2 {
        bail!("truncated DER TLV");
    }
    let tag = input[0];
    let first_len = input[1];
    let (len, hdr_len) = if first_len & 0x80 == 0 {
        (first_len as usize, 2usize)
    } else {
        let count = (first_len & 0x7F) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            bail!("invalid DER length encoding");
        }
        let mut val = 0usize;
        for &b in &input[2..2 + count] {
            val = (val << 8) | (b as usize);
        }
        (val, 2 + count)
    };
    let end = hdr_len
        .checked_add(len)
        .ok_or_else(|| anyhow!("DER length overflow"))?;
    if end > input.len() {
        bail!("DER element runs past buffer ({end} > {})", input.len());
    }
    Ok((
        DerTlv {
            tag,
            full: &input[..end],
            value: &input[hdr_len..end],
        },
        &input[end..],
    ))
}

#[derive(Debug, Clone)]
struct ParsedMlDsaCert {
    tbs_raw: Vec<u8>,
    sig_alg: MlDsaAlg,
    sig_bytes: Vec<u8>,
    issuer_raw: Vec<u8>,
    subject_raw: Vec<u8>,
    subject_cn: Option<String>,
    san_dns_names: Vec<String>,
    not_before_unix: i64,
    not_after_unix: i64,
    public_key: MlDsaPublicKey,
}

fn parse_mldsa_cert_der(der: &[u8]) -> Result<ParsedMlDsaCert> {
    let (cert_seq, rest) = read_der_tlv(der)?;
    if cert_seq.tag != 0x30 || !rest.is_empty() {
        bail!("X.509 certificate must be a single DER SEQUENCE");
    }
    let (tbs_tlv, after_tbs) = read_der_tlv(cert_seq.value)?;
    if tbs_tlv.tag != 0x30 {
        bail!("X.509 TBSCertificate must be a SEQUENCE");
    }
    let (sig_alg_tlv, after_sig_alg) = read_der_tlv(after_tbs)?;
    if sig_alg_tlv.tag != 0x30 {
        bail!("X.509 signatureAlgorithm must be a SEQUENCE");
    }
    let (sig_oid, _) = read_der_tlv(sig_alg_tlv.value)?;
    if sig_oid.tag != 0x06 {
        bail!("X.509 signatureAlgorithm missing OID");
    }
    let sig_alg = MlDsaAlg::from_oid(sig_oid.value)
        .ok_or_else(|| anyhow!("refusing non-ML-DSA certificate signature (Pure-PQ required)"))?;

    let (sig_bits, _) = read_der_tlv(after_sig_alg)?;
    if sig_bits.tag != 0x03 || sig_bits.value.is_empty() || sig_bits.value[0] != 0 {
        bail!("X.509 signatureValue must be a byte-aligned BIT STRING");
    }
    let sig_bytes = sig_bits.value[1..].to_vec();

    // Parse TBSCertificate fields.
    let mut cur = tbs_tlv.value;
    let (first, rem) = read_der_tlv(cur)?;
    cur = if first.tag == 0xA0 {
        // Skip optional [0] EXPLICIT version, then read serialNumber.
        let (_serial, r2) = read_der_tlv(rem)?;
        r2
    } else {
        rem
    };
    // signature AlgorithmIdentifier inside TBS
    let (_tbs_sig, cur) = read_der_tlv(cur)?;
    // issuer Name
    let (issuer_tlv, cur) = read_der_tlv(cur)?;
    // validity SEQUENCE { notBefore, notAfter }
    let (validity_tlv, cur) = read_der_tlv(cur)?;
    let (not_before_unix, not_after_unix) = parse_validity(validity_tlv.value)?;
    // subject Name
    let (subject_tlv, cur) = read_der_tlv(cur)?;
    let subject_cn = extract_common_name(subject_tlv.value);
    // subjectPublicKeyInfo
    let (spki_tlv, mut cur) = read_der_tlv(cur)?;
    let public_key = parse_mldsa_spki(spki_tlv.value)?;

    // Optional issuerUniqueID [1], subjectUniqueID [2], extensions [3].
    let mut san_dns_names = Vec::new();
    while !cur.is_empty() {
        let (field, next) = read_der_tlv(cur)?;
        cur = next;
        if field.tag == 0xA3 {
            extract_san_dns_names(field.value, &mut san_dns_names);
        }
    }

    Ok(ParsedMlDsaCert {
        tbs_raw: tbs_tlv.full.to_vec(),
        sig_alg,
        sig_bytes,
        issuer_raw: issuer_tlv.full.to_vec(),
        subject_raw: subject_tlv.full.to_vec(),
        subject_cn,
        san_dns_names,
        not_before_unix,
        not_after_unix,
        public_key,
    })
}

fn parse_mldsa_spki(spki_val: &[u8]) -> Result<MlDsaPublicKey> {
    let (alg_seq, rem) = read_der_tlv(spki_val)?;
    if alg_seq.tag != 0x30 {
        bail!("SPKI AlgorithmIdentifier must be a SEQUENCE");
    }
    let (oid, _) = read_der_tlv(alg_seq.value)?;
    if oid.tag != 0x06 {
        bail!("SPKI missing algorithm OID");
    }
    let alg = MlDsaAlg::from_oid(oid.value)
        .ok_or_else(|| anyhow!("refusing non-ML-DSA certificate public key (Pure-PQ required)"))?;
    let (bits, _) = read_der_tlv(rem)?;
    if bits.tag != 0x03 || bits.value.is_empty() || bits.value[0] != 0 {
        bail!("SPKI subjectPublicKey must be a byte-aligned BIT STRING");
    }
    MlDsaPublicKey::from_bytes(alg, &bits.value[1..])
}

fn parse_validity(val: &[u8]) -> Result<(i64, i64)> {
    let (nb, rem) = read_der_tlv(val)?;
    let (na, _) = read_der_tlv(rem)?;
    Ok((parse_x509_time(&nb)?, parse_x509_time(&na)?))
}

fn parse_x509_time(tlv: &DerTlv<'_>) -> Result<i64> {
    let s = std::str::from_utf8(tlv.value).context("non-UTF-8 X.509 time")?;
    let trimmed = s.strip_suffix('Z').unwrap_or(s);
    match tlv.tag {
        // UTCTime: YYMMDDHHMMSSZ (RFC 5280: YY >= 50 -> 19YY, else 20YY)
        0x17 if trimmed.len() == 12 => {
            let yy: u32 = trimmed[..2].parse().context("UTCTime year")?;
            let full = format!(
                "{}{}",
                if yy >= 50 { 1900 + yy } else { 2000 + yy },
                &trimmed[2..]
            );
            let dt = NaiveDateTime::parse_from_str(&full, "%Y%m%d%H%M%S")
                .context("parsing X.509 UTCTime")?;
            Ok(dt.and_utc().timestamp())
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        0x18 if trimmed.len() == 14 => {
            let dt = NaiveDateTime::parse_from_str(trimmed, "%Y%m%d%H%M%S")
                .context("parsing X.509 GeneralizedTime")?;
            Ok(dt.and_utc().timestamp())
        }
        other => bail!("unsupported X.509 time tag {other:#04x} ({s:?})"),
    }
}

fn extract_common_name(name_val: &[u8]) -> Option<String> {
    let mut cur = name_val;
    while !cur.is_empty() {
        let Ok((rdn_set, next)) = read_der_tlv(cur) else {
            break;
        };
        cur = next;
        let mut rdn_cur = rdn_set.value;
        while !rdn_cur.is_empty() {
            let Ok((atv_seq, rdn_next)) = read_der_tlv(rdn_cur) else {
                break;
            };
            rdn_cur = rdn_next;
            if let Ok((oid, rest)) = read_der_tlv(atv_seq.value) {
                if oid.tag == 0x06 && oid.value == OID_COMMON_NAME {
                    if let Ok((val, _)) = read_der_tlv(rest) {
                        if let Ok(s) = std::str::from_utf8(val.value) {
                            return Some(s.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

fn extract_san_dns_names(ext_wrapper: &[u8], out: &mut Vec<String>) {
    let Ok((exts_seq, _)) = read_der_tlv(ext_wrapper) else {
        return;
    };
    let mut cur = exts_seq.value;
    while !cur.is_empty() {
        let Ok((ext_seq, next)) = read_der_tlv(cur) else {
            break;
        };
        cur = next;
        let Ok((oid, rem)) = read_der_tlv(ext_seq.value) else {
            continue;
        };
        if oid.tag != 0x06 || oid.value != OID_SUBJECT_ALT_NAME {
            continue;
        }
        let Ok((maybe_crit, rem2)) = read_der_tlv(rem) else {
            continue;
        };
        let oct = if maybe_crit.tag == 0x01 {
            match read_der_tlv(rem2) {
                Ok((v, _)) => v,
                Err(_) => continue,
            }
        } else {
            maybe_crit
        };
        if oct.tag != 0x04 {
            continue;
        }
        let Ok((gn_seq, _)) = read_der_tlv(oct.value) else {
            continue;
        };
        let mut gcur = gn_seq.value;
        while !gcur.is_empty() {
            let Ok((gn, gnext)) = read_der_tlv(gcur) else {
                break;
            };
            gcur = gnext;
            // GeneralName [2] IMPLICIT IA5String (dNSName)
            if gn.tag == 0x82 {
                if let Ok(dns) = std::str::from_utf8(gn.value) {
                    out.push(dns.to_ascii_lowercase());
                }
            }
        }
    }
}

fn dns_name_matches(pattern: &str, host: &str) -> bool {
    let p = pattern.trim().to_ascii_lowercase();
    let h = host.trim().to_ascii_lowercase();
    if p == h {
        return true;
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        if let Some((first_label, rest)) = h.split_once('.') {
            return !first_label.is_empty() && rest == suffix;
        }
    }
    false
}

// ---- rustls ServerCertVerifier & Client SigningKey --------------------------

#[derive(Debug)]
struct MlDsaServerCertVerifier {
    roots: Vec<ParsedMlDsaCert>,
}

impl MlDsaServerCertVerifier {
    fn from_ca_ders(ca_ders: &[CertificateDer<'_>]) -> Result<Self> {
        let mut roots = Vec::with_capacity(ca_ders.len());
        for der in ca_ders {
            roots.push(parse_mldsa_cert_der(der.as_ref())?);
        }
        if roots.is_empty() {
            bail!("Pure-PQ CA bundle contains no ML-DSA root certificates");
        }
        Ok(Self { roots })
    }

    fn verify_chain_to_root(
        &self,
        leaf: &ParsedMlDsaCert,
        intermediates: &[ParsedMlDsaCert],
        now_unix: i64,
    ) -> std::result::Result<(), TlsError> {
        if now_unix < leaf.not_before_unix {
            return Err(TlsError::InvalidCertificate(CertificateError::NotValidYet));
        }
        if now_unix > leaf.not_after_unix {
            return Err(TlsError::InvalidCertificate(CertificateError::Expired));
        }

        let mut current = leaf;
        for depth in 0..=intermediates.len() {
            for root in &self.roots {
                if current.issuer_raw == root.subject_raw
                    && current.sig_alg == root.public_key.alg()
                    && root.public_key.verify(&current.tbs_raw, &current.sig_bytes)
                {
                    if now_unix < root.not_before_unix {
                        return Err(TlsError::InvalidCertificate(CertificateError::NotValidYet));
                    }
                    if now_unix > root.not_after_unix {
                        return Err(TlsError::InvalidCertificate(CertificateError::Expired));
                    }
                    return Ok(());
                }
            }
            if depth == intermediates.len() {
                break;
            }
            let Some(next) = intermediates.iter().find(|inter| {
                current.issuer_raw == inter.subject_raw
                    && current.sig_alg == inter.public_key.alg()
                    && inter
                        .public_key
                        .verify(&current.tbs_raw, &current.sig_bytes)
            }) else {
                break;
            };
            if now_unix < next.not_before_unix {
                return Err(TlsError::InvalidCertificate(CertificateError::NotValidYet));
            }
            if now_unix > next.not_after_unix {
                return Err(TlsError::InvalidCertificate(CertificateError::Expired));
            }
            current = next;
        }
        Err(TlsError::InvalidCertificate(
            CertificateError::UnknownIssuer,
        ))
    }
}

impl ServerCertVerifier for MlDsaServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        let leaf = parse_mldsa_cert_der(end_entity.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        let mut parsed_inters = Vec::with_capacity(intermediates.len());
        for inter in intermediates {
            parsed_inters.push(
                parse_mldsa_cert_der(inter.as_ref())
                    .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?,
            );
        }

        let now_unix = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        self.verify_chain_to_root(&leaf, &parsed_inters, now_unix)?;

        if let ServerName::DnsName(dns) = server_name {
            let expected = dns.as_ref();
            let matched = if !leaf.san_dns_names.is_empty() {
                leaf.san_dns_names
                    .iter()
                    .any(|p| dns_name_matches(p, expected))
            } else {
                leaf.subject_cn
                    .as_deref()
                    .is_some_and(|cn| dns_name_matches(cn, expected))
            };
            if !matched {
                return Err(TlsError::InvalidCertificate(
                    CertificateError::NotValidForName,
                ));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::InvalidCertificate(CertificateError::BadSignature))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        let parsed = parse_mldsa_cert_der(cert.as_ref())
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        if dss.scheme != parsed.public_key.alg().signature_scheme() {
            return Err(TlsError::InvalidCertificate(CertificateError::BadSignature));
        }
        if !parsed.public_key.verify(message, dss.signature()) {
            return Err(TlsError::InvalidCertificate(CertificateError::BadSignature));
        }
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ML_DSA_87,
            SignatureScheme::ML_DSA_44,
        ]
    }
}

#[derive(Debug)]
struct MlDsaSigningKey {
    key: Arc<MlDsaPrivateKey>,
}

impl SigningKey for MlDsaSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let scheme = self.key.alg().signature_scheme();
        if offered.contains(&scheme) {
            Some(Box::new(MlDsaSigner {
                key: Arc::clone(&self.key),
                scheme,
            }))
        } else {
            None
        }
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Unknown(0)
    }
}

#[derive(Debug)]
struct MlDsaSigner {
    key: Arc<MlDsaPrivateKey>,
    scheme: SignatureScheme,
}

impl Signer for MlDsaSigner {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, TlsError> {
        self.key.sign_pure(message)
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

// ---- PEM Decoding & ClientConfig Construction -------------------------------

pub(crate) fn decode_pem_blocks(pem: &[u8], expected_label: &str) -> Result<Vec<Vec<u8>>> {
    let begin = format!("-----BEGIN {expected_label}-----");
    let end = format!("-----END {expected_label}-----");
    let text = std::str::from_utf8(pem).context("PEM input is not valid UTF-8")?;
    let mut blocks = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(&begin) {
        let after_begin = &rest[start + begin.len()..];
        let Some(stop) = after_begin.find(&end) else {
            bail!("unterminated PEM block {expected_label}");
        };
        let b64: String = after_begin[..stop]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(b64.as_bytes())
            .with_context(|| format!("decoding base64 in PEM block {expected_label}"))?;
        blocks.push(der);
        rest = &after_begin[stop + end.len()..];
    }
    Ok(blocks)
}

/// Build a Strict Pure-PQ mTLS 1.3 `rustls::ClientConfig`:
/// - TLS 1.3 ONLY
/// - Pure FIPS 203 `ML-KEM-1024` (`0x0202`) ONLY
/// - Pure FIPS 204 `ML-DSA` (`ML-DSA-65`/`87`/`44`) certificates ONLY
/// - Empty ALPN (`alpn_protocols = []`) for raw native binary PQ ZAP (`0x82`/`0x83`/`0x84`)
pub(crate) fn build_pure_pq_client_config(bundle: &PurePqTlsBundle) -> Result<Arc<ClientConfig>> {
    let ca_pem = fs::read(&bundle.ca_path)
        .with_context(|| format!("reading Pure-PQ CA {}", bundle.ca_path.display()))?;
    let cert_pem = fs::read(&bundle.cert_path)
        .with_context(|| format!("reading Pure-PQ client cert {}", bundle.cert_path.display()))?;
    let key_pem = fs::read(&bundle.key_path)
        .with_context(|| format!("reading Pure-PQ client key {}", bundle.key_path.display()))?;

    let ca_ders: Vec<CertificateDer<'static>> = decode_pem_blocks(&ca_pem, "CERTIFICATE")?
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    let cert_chain: Vec<CertificateDer<'static>> = decode_pem_blocks(&cert_pem, "CERTIFICATE")?
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    if cert_chain.is_empty() {
        bail!(
            "Pure-PQ client cert {} is empty",
            bundle.cert_path.display()
        );
    }
    // Fail-closed: ensure client cert itself is ML-DSA before attempting handshake.
    let _ = parse_mldsa_cert_der(cert_chain[0].as_ref())?;

    let key_ders = decode_pem_blocks(&key_pem, "PRIVATE KEY")?;
    let key_der = key_ders
        .first()
        .ok_or_else(|| anyhow!("no PRIVATE KEY PEM block in {}", bundle.key_path.display()))?;
    let priv_key = MlDsaPrivateKey::from_pkcs8_der(key_der)?;

    let verifier = Arc::new(MlDsaServerCertVerifier::from_ca_ders(&ca_ders)?);
    let certified_key = CertifiedKey::new(
        cert_chain,
        Arc::new(MlDsaSigningKey {
            key: Arc::new(priv_key),
        }),
    );

    let mut cfg = ClientConfig::builder_with_provider(Arc::new(pure_pq_crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| anyhow!("configuring TLS 1.3 Pure-PQ client: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(Arc::new(SingleCertAndKey::from(certified_key)));
    // Pure native binary PQ ZAP requires empty ALPN (never h2/http/1.1).
    cfg.alpn_protocols.clear();
    Ok(Arc::new(cfg))
}

/// Dial `addr` (`host:port`) over TCP and complete a Strict Pure-PQ mTLS 1.3
/// (`ML-KEM-1024` + `ML-DSA-65`, empty ALPN) handshake, failing closed if the
/// negotiated key exchange group is anything other than `NamedGroup::MLKEM1024`.
pub(crate) async fn connect_pure_pq_tcp(
    addr: &str,
    bundle: &PurePqTlsBundle,
    timeout: Duration,
) -> Result<TlsStream<TcpStream>> {
    let cfg = build_pure_pq_client_config(bundle)?;
    let tcp = tokio::time::timeout(timeout, TcpStream::connect(addr))
        .await
        .with_context(|| format!("timed out connecting to Pure-PQ ZAP endpoint {addr}"))?
        .with_context(|| format!("connecting TCP to Pure-PQ ZAP endpoint {addr}"))?;
    let _ = tcp.set_nodelay(true);

    let sni = ServerName::try_from(bundle.server_name.clone())
        .map_err(|_| anyhow!("invalid Pure-PQ TLS server name {:?}", bundle.server_name))?;
    let connector = TlsConnector::from(cfg);
    let tls_stream = tokio::time::timeout(timeout, connector.connect(sni, tcp))
        .await
        .with_context(|| format!("timed out during Pure-PQ mTLS 1.3 handshake with {addr}"))?
        .with_context(|| format!("Pure-PQ mTLS 1.3 handshake failed with {addr}"))?;

    let negotiated = tls_stream
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(|g| g.name());
    if negotiated != Some(NamedGroup::MLKEM1024) {
        bail!("Pure-PQ mTLS 1.3 requires MLKEM1024; peer {addr} negotiated {negotiated:?}");
    }
    Ok(tls_stream)
}
