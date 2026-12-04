use super::canonical::{decode_hex_32, decode_hex_48, hex_encode, sha256_bytes, sha384_bytes};

/// Ratified Amendment A12 CNSA 2.0 cryptographic suite revision identifier.
pub const SUITE_CNSA2_V1: &str = "r5e.suite/cnsa2-v1";

/// Supported cryptographic hash algorithms for suite-governed digests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HashAlg {
    Sha384,
    Sha256,
}

impl HashAlg {
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Sha384 => "sha384",
            Self::Sha256 => "sha256",
        }
    }

    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha384 => 48,
            Self::Sha256 => 32,
        }
    }

    pub const fn hex_len(self) -> usize {
        self.digest_len() * 2
    }

    pub fn hash(self, data: &[u8]) -> DigestBytes {
        match self {
            Self::Sha384 => DigestBytes::Sha384(sha384_bytes(data)),
            Self::Sha256 => DigestBytes::Sha256(sha256_bytes(data)),
        }
    }

    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "sha384" => Some(Self::Sha384),
            "sha256" => Some(Self::Sha256),
            _ => None,
        }
    }
}

/// Fixed-size stack-allocated digest bytes parameterized by hash algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestBytes {
    Sha384([u8; 48]),
    Sha256([u8; 32]),
}

impl DigestBytes {
    pub const fn hash_alg(&self) -> HashAlg {
        match self {
            Self::Sha384(_) => HashAlg::Sha384,
            Self::Sha256(_) => HashAlg::Sha256,
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Sha384(b) => b.as_slice(),
            Self::Sha256(b) => b.as_slice(),
        }
    }

    pub fn to_hex(&self) -> String {
        hex_encode(self.as_slice())
    }

    pub fn to_tagged(&self) -> String {
        format!("{}:{}", self.hash_alg().tag(), self.to_hex())
    }

    pub fn parse_hex(hex_str: &str, alg: HashAlg) -> Option<Self> {
        match alg {
            HashAlg::Sha384 => decode_hex_48(hex_str).map(Self::Sha384),
            HashAlg::Sha256 => decode_hex_32(hex_str).map(Self::Sha256),
        }
    }

    pub fn parse_tagged(s: &str, expected: HashAlg) -> Option<Self> {
        let (tag, hex_str) = s.split_once(':')?;
        if tag != expected.tag() {
            return None;
        }
        Self::parse_hex(hex_str, expected)
    }

    pub fn parse_ref_digest(s: &str, scheme: &str, expected: HashAlg) -> Option<Self> {
        let rest = s.strip_prefix(scheme)?.strip_prefix(':')?;
        Self::parse_tagged(rest, expected)
    }
}

/// Active cryptographic suite semantics enforced by the verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Suite {
    /// Ratified Amendment A12 CNSA 2.0 suite (`r5e.suite/cnsa2-v1`):
    /// SHA-384, `ml-dsa-87` for all non-root signers, `ml-dsa-87` / `es384` roots with
    /// `count(es384) < threshold`, `1 <= threshold <= 16`, uniform root quorum R1.
    #[default]
    Cnsa2V1,
    /// Opt-in historical pre-A12 Provenance v2 suite (`sha256`, `ed25519`/`es256`/`es384`).
    /// Never selected automatically as a fallback.
    LegacyV2Sha256,
}

impl Suite {
    pub const fn hash_alg(self) -> HashAlg {
        match self {
            Self::Cnsa2V1 => HashAlg::Sha384,
            Self::LegacyV2Sha256 => HashAlg::Sha256,
        }
    }

    pub const fn is_cnsa2_v1(self) -> bool {
        matches!(self, Self::Cnsa2V1)
    }

    pub const fn is_legacy(self) -> bool {
        matches!(self, Self::LegacyV2Sha256)
    }

    pub const fn suite_id(self) -> Option<&'static str> {
        match self {
            Self::Cnsa2V1 => Some(SUITE_CNSA2_V1),
            Self::LegacyV2Sha256 => None,
        }
    }

    /// Returns whether `alg` is registered at all under this suite.
    pub fn is_registered_algorithm(self, alg: &str) -> bool {
        match self {
            Self::Cnsa2V1 => matches!(alg, "ml-dsa-87" | "es384"),
            Self::LegacyV2Sha256 => matches!(alg, "ed25519" | "es256" | "es384"),
        }
    }

    /// Returns whether `alg` is allowed for a root key in `Deployment.body.roots` / `RootsChanged.body.roots`.
    pub fn is_root_algorithm(self, alg: &str) -> bool {
        self.is_registered_algorithm(alg)
    }

    /// Returns whether `alg` is allowed for non-root roles (all operational keys, `bootstrapKey`,
    /// `custodians[*].key`, `recoveryKeys`, `Deployment.claimedBy`, `Endorsement.subject`, `Badge`,
    /// `EpochSeal`, `DefinitionPublished`, workload/gateway records).
    pub fn is_non_root_algorithm(self, alg: &str) -> bool {
        match self {
            Self::Cnsa2V1 => alg == "ml-dsa-87",
            Self::LegacyV2Sha256 => matches!(alg, "ed25519" | "es256" | "es384"),
        }
    }

    /// Returns whether `alg` is the suite's post-quantum signature algorithm (`ml-dsa-87` for `cnsa2-v1`).
    pub fn is_pq_algorithm(self, alg: &str) -> bool {
        match self {
            Self::Cnsa2V1 => alg == "ml-dsa-87",
            Self::LegacyV2Sha256 => false,
        }
    }
}
