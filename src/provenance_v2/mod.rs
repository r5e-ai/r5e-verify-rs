pub mod authority;
pub mod canonical;
pub mod crypto;
pub mod definition;
pub mod retention;
pub mod start;
pub mod suite;
pub mod wasm_ffi;
pub mod wire_schema;

use authority::RootAuthority;
use canonical::{
    MAX_SAFE_INT, bytes_ref_for, decode_base64, decode_strict_base64, encode_canonical_json,
    evidence_ref_for, is_bytes_ref_for, is_event_ref_for, is_evidence_ref_for, is_keyid_for_hash,
    is_lower_hex_96, parse_canonical_json, parse_keyid, parse_typed_ref, parse_v2_integer,
    strict_json_parse,
};
use crypto::{
    DSSE_PAYLOAD_TYPE_V2, compute_keyid_for_suite, dsse_pae, merkle_root_for,
    verify_inclusion_proof_for, verify_signature_for_suite,
};
use definition::ParsedDefinition;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use start::PinnedChainOutcome;
pub use start::StartSummary;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;
pub use suite::{DigestBytes, HashAlg, SUITE_CNSA2_V1, Suite};
use wire_schema::{WireSchemaKind, validate_wire_schema, validate_wire_schema_for_suite};

pub const REPORT_FORMAT_V2: &str = "r5e.provenance-verify-report/v2";
pub const R5E_API_CHAIN_REF: &str =
    "evidence:sha256:7c45caf3de9a3014b662d67c44705b6fdb180c06492abbb9e4a216828ef686c5";
pub const R5E_API_PUBLISHER_PIN: &str =
    "key:es256:sha256:2685eeac8d06dd75811f6b14fb45bde55c657957e3adface2ff8b0379c31cc33=r5e.io";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputError(pub String);

impl std::fmt::Display for InputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for InputError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub ok: usize,
    pub failed: usize,
    pub incomplete: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub layer: u8,
    pub subject: String,
    pub check: String,
    pub result: String,
    pub code: String,
    pub about: Option<String>,
}

impl Finding {
    pub fn new(
        layer: u8,
        subject: impl Into<String>,
        check: impl Into<String>,
        result: impl Into<String>,
        code: impl Into<String>,
        about: Option<String>,
    ) -> Self {
        Self {
            layer,
            subject: subject.into(),
            check: check.into(),
            result: result.into(),
            code: code.into(),
            about,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportDefinition {
    pub kind: String,
    pub r5e_endorsed: bool,
    pub r5e_endorsement_ref: Option<String>,
    pub schema_ref: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub format: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub start: Option<StartSummary>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub definitions: Vec<ReportDefinition>,
    pub summary: Summary,
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn from_findings(findings: Vec<Finding>) -> Self {
        Self::from_findings_start_and_definitions(findings, None, Vec::new())
    }

    pub fn from_findings_and_start(findings: Vec<Finding>, start: Option<StartSummary>) -> Self {
        Self::from_findings_start_and_definitions(findings, start, Vec::new())
    }

    pub fn from_findings_start_and_definitions(
        mut findings: Vec<Finding>,
        start: Option<StartSummary>,
        mut definitions: Vec<ReportDefinition>,
    ) -> Self {
        findings.sort_by(|a, b| {
            a.layer
                .cmp(&b.layer)
                .then_with(|| a.subject.as_bytes().cmp(b.subject.as_bytes()))
                .then_with(|| a.check.as_bytes().cmp(b.check.as_bytes()))
                .then_with(|| a.code.as_bytes().cmp(b.code.as_bytes()))
                .then_with(|| {
                    a.about
                        .as_deref()
                        .unwrap_or("")
                        .as_bytes()
                        .cmp(b.about.as_deref().unwrap_or("").as_bytes())
                })
                .then_with(|| a.result.as_bytes().cmp(b.result.as_bytes()))
        });
        definitions.sort_by(|a, b| {
            a.kind
                .as_bytes()
                .cmp(b.kind.as_bytes())
                .then_with(|| a.schema_ref.as_bytes().cmp(b.schema_ref.as_bytes()))
        });

        let mut ok = 0usize;
        let mut failed = 0usize;
        let mut incomplete = 0usize;
        for f in &findings {
            match f.result.as_str() {
                "ok" => ok += 1,
                "failed" => failed += 1,
                "incomplete" => incomplete += 1,
                _ => {}
            }
        }

        Self {
            format: REPORT_FORMAT_V2.to_string(),
            start,
            definitions,
            summary: Summary {
                ok,
                failed,
                incomplete,
            },
            findings,
        }
    }

    pub fn is_sound(&self) -> bool {
        self.summary.failed == 0
    }

    pub fn is_established(&self) -> bool {
        self.summary.failed == 0 && self.summary.incomplete == 0
    }

    /// §10 CLI exit status (`0` established, `1` failed, `3` incomplete unless `allow_incomplete`).
    pub fn exit_code(&self, allow_incomplete: bool) -> i32 {
        if self.summary.failed > 0 {
            1
        } else if self.summary.incomplete > 0 && !allow_incomplete {
            3
        } else {
            0
        }
    }

    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).expect("Report serializes to JSON Value")
    }

    /// §9 Canonical JSON (§2.1) encoding of the report.
    pub fn to_canonical_json(&self) -> String {
        encode_canonical_json(&self.to_value())
            .expect("Report always fits restricted canonical JSON")
    }
}

/// Per-record definition authentication status:
/// - `core.r5e.io/*` and `provenance.r5e.io/*` MUST match their frozen built-in suite definitions.
/// - Non-base extension kinds require either a namespace-scoped trusted `DefinitionPublished` or a
///   reader-installed definition pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DefAuthStatus {
    /// Pinned base kind matches frozen built-in digest, OR non-base extension authenticated via
    /// trusted namespace-scoped `DefinitionPublished` or reader-installed definition.
    Authenticated,
    /// Record in reserved `core.r5e.io/*` or `provenance.r5e.io/*` namespace whose `schemaRef`
    /// does not match the frozen built-in definition for the active suite.
    CoreMismatch,
    /// Non-base extension record not authenticated and `publication` failed.
    Failed,
    /// Non-base extension record not authenticated and `publication` is incomplete.
    Incomplete,
}

pub(crate) fn is_reserved_base_namespace(kind_path: &str) -> bool {
    kind_path.starts_with("core.r5e.io/") || kind_path.starts_with("provenance.r5e.io/")
}

/// Frozen pre-A12 `legacy-v2-sha256` base definition digests for the 28 base kinds
/// (used only when explicitly opting in via `--suite-profile legacy-v2-sha256` or `--profile r5e-api`).
const LEGACY_BASE_REFS: [(&str, &str); 28] = [
    (
        "core.r5e.io/v1/Artifact",
        "bytes:sha256:c0245e19bae4ad88907b86a9b714fb5b1d2359b600c6409a676c199d643e4dd4",
    ),
    (
        "core.r5e.io/v1/KindDefinition",
        "bytes:sha256:c3d3d2feea558830c84b144179bce1ec045011b417e5d80548fd06e801ed3be4",
    ),
    (
        "provenance.r5e.io/v2/Badge",
        "bytes:sha256:47de1ec5b6251304b14c43433b8208035a40733bfa8daeeb5ca00ba08c08df5f",
    ),
    (
        "provenance.r5e.io/v2/ChainStarted",
        "bytes:sha256:8a2095f031e761d5dd606fdea9f1d6a5e4ca4c46860c621c2d7a51f3f3c3feb5",
    ),
    (
        "provenance.r5e.io/v2/Checkpoint",
        "bytes:sha256:9b8cb0bd2245e80fee471a9fdc1083affd78cad61aaffd3b4a1a238745f8d820",
    ),
    (
        "provenance.r5e.io/v2/DefinitionPublished",
        "bytes:sha256:3e83debc49b46aa26838559d0f33ba0fd225d305b792a20666f05716e0b209c9",
    ),
    (
        "provenance.r5e.io/v2/Deployment",
        "bytes:sha256:f1f731b69ef1b43e56f7818ec19f0ba241dcb13e329810b28d5f726da4d11915",
    ),
    (
        "provenance.r5e.io/v2/Disclosure",
        "bytes:sha256:b6941f90f798d87a63ad1a22520f1e836b7ea69980cecafbe729378740928e68",
    ),
    (
        "provenance.r5e.io/v2/Endorsement",
        "bytes:sha256:db4c300394eb395309caf0a23fee82eb78486685e52c18ecad47a33ff03ca0b9",
    ),
    (
        "provenance.r5e.io/v2/EpochSeal",
        "bytes:sha256:b0867d96e6bc35395dc0d78b8514cefe051d986a0f53f843d040918db4a5a5ad",
    ),
    (
        "provenance.r5e.io/v2/ModelCall",
        "bytes:sha256:5b53d5dfadc42ed6c16fbd8cb1ac8759194240a67639abf2851032e3b44bd93c",
    ),
    (
        "provenance.r5e.io/v2/ModelResponse",
        "bytes:sha256:147086a8b72c753bbe3c89bf63f3d3796a3b82221fa6165fea861d3a81f4af29",
    ),
    (
        "provenance.r5e.io/v2/Observation",
        "bytes:sha256:382a10f48f2dd4f202b00c13459bce02bf243177e9f9ea1cfe14272b6542b157",
    ),
    (
        "provenance.r5e.io/v2/PayloadDisposition",
        "bytes:sha256:6c3afdfa4e5adb47188e5027ed671830a0e399e17705d97653e40cd5a637cce5",
    ),
    (
        "provenance.r5e.io/v2/PolicyDecision",
        "bytes:sha256:06fa7e3e4188200a1ee7668c544954cdad1e98f0a483e55b0b896d5a4f537ebf",
    ),
    (
        "provenance.r5e.io/v2/Principal",
        "bytes:sha256:1c7539a0ae25c2bc1b9175a5a933d2d26122e588d8a210caa6ea6777d9996a01",
    ),
    (
        "provenance.r5e.io/v2/PublishedView",
        "bytes:sha256:fd0f5356c43c275c61045d537b6b201fea38a154501eab3ec875a2190a0127fd",
    ),
    (
        "provenance.r5e.io/v2/RetentionHold",
        "bytes:sha256:37d3d08f778c42f62685938e82cf2f0a3d185e574777ac1a83f6a12191c3443c",
    ),
    (
        "provenance.r5e.io/v2/RetentionHoldRelease",
        "bytes:sha256:44e73b344f8c8b70ac5b73873c72dc9a0b35b7da6b2c841f870c3b093d145862",
    ),
    (
        "provenance.r5e.io/v2/Revocation",
        "bytes:sha256:04a0eb543161e1d7d45e08e6f838bad52002aa3345a95aa6a19963055311d524",
    ),
    (
        "provenance.r5e.io/v2/RootChangeApproval",
        "bytes:sha256:413277956c0e8e5ffa475a8c74abda264b4537653de2fcea93b3cb37ac4bc8db",
    ),
    (
        "provenance.r5e.io/v2/RootsChanged",
        "bytes:sha256:44f32d8799989c7d8eb8afd734a59d8cd186c2b83ccec241d5dbb1eff3a11d98",
    ),
    (
        "provenance.r5e.io/v2/SessionClosed",
        "bytes:sha256:5feb99a5d12b59e513b61c81b377f215d1b1ad57e939ec159c654894e5f973b7",
    ),
    (
        "provenance.r5e.io/v2/SessionOpened",
        "bytes:sha256:6d75de43a06d6e425759ef692b9bd5665e72c91ed5b2c2d7b4cb7df6048b4615",
    ),
    (
        "provenance.r5e.io/v2/Succession",
        "bytes:sha256:f21f17796139f30c78601ac2b6c21b0549455752b3892b17de1c86512b3348a3",
    ),
    (
        "provenance.r5e.io/v2/ToolCall",
        "bytes:sha256:753c8b79b6ace378f9bc6b899564881c48cbef6c048608a37b1c6f7e4246c975",
    ),
    (
        "provenance.r5e.io/v2/ToolResult",
        "bytes:sha256:837142723e7ba7e5195fd8ca23352d7cccfc83374d872c4bbae9fb76f3c271a7",
    ),
    (
        "provenance.r5e.io/v2/Verification",
        "bytes:sha256:c6f76239086b22fe24cd6a311de6a45c17c2bdda4fd68a9d505bf31f92257cb2",
    ),
];

#[derive(Debug, Clone)]
pub struct BaseDefinitions {
    index_refs: BTreeSet<String>,
    by_kind: BTreeMap<String, String>,
    by_ref: BTreeMap<String, Vec<u8>>,
}

impl BaseDefinitions {
    pub fn from_index_and_files(
        index_json: &[u8],
        files_by_kind_path: &[(&str, &[u8])],
    ) -> Result<Self, InputError> {
        let idx_val = strict_json_parse(index_json)
            .ok_or_else(|| InputError("definitions/index.json is not valid JSON".into()))?;
        let idx_map = idx_val
            .as_object()
            .ok_or_else(|| InputError("definitions/index.json must be an object".into()))?;

        let mut index_refs = BTreeSet::new();
        let mut by_kind = BTreeMap::new();
        let mut default_alg: Option<HashAlg> = None;
        for (kind_path, ref_val) in idx_map {
            let r = ref_val.as_str().ok_or_else(|| {
                InputError(format!("index entry for {kind_path} must be a string"))
            })?;
            if default_alg.is_none()
                && let Some(("bytes", tag, _)) = parse_typed_ref(r)
            {
                default_alg = HashAlg::from_tag(tag);
            }
            index_refs.insert(r.to_string());
            by_kind.insert(kind_path.clone(), r.to_string());
        }
        let fallback_alg = default_alg.unwrap_or(HashAlg::Sha384);

        let mut by_ref = BTreeMap::new();
        for &(kind_path, raw_bytes) in files_by_kind_path {
            let entry_alg = idx_map
                .get(kind_path)
                .and_then(Value::as_str)
                .and_then(parse_typed_ref)
                .and_then(|(_, tag, _)| HashAlg::from_tag(tag))
                .unwrap_or(fallback_alg);
            let computed = bytes_ref_for(raw_bytes, entry_alg);
            if let Some(expected) = idx_map.get(kind_path).and_then(Value::as_str)
                && expected != computed
            {
                return Err(InputError(format!(
                    "base definition {kind_path} hashed to {computed}, expected {expected}"
                )));
            }
            by_ref.insert(computed, raw_bytes.to_vec());
        }

        Ok(Self {
            index_refs,
            by_kind,
            by_ref,
        })
    }

    pub fn get_bytes(&self, schema_ref: &str) -> Option<&[u8]> {
        let bytes = self.by_ref.get(schema_ref)?;
        let ("bytes", tag, _) = parse_typed_ref(schema_ref)? else {
            return None;
        };
        let alg = HashAlg::from_tag(tag)?;
        if bytes_ref_for(bytes, alg) == schema_ref {
            Some(bytes.as_slice())
        } else {
            None
        }
    }

    pub fn contains_index_ref(&self, r: &str) -> bool {
        self.index_refs.contains(r)
    }

    pub fn expected_ref_for_kind(&self, kind_path: &str) -> Option<&str> {
        self.by_kind.get(kind_path).map(String::as_str)
    }
}

fn base_ref_for_kind(kind_path: &str, suite: Suite) -> Option<&'static str> {
    match suite {
        Suite::Cnsa2V1 => DEFAULT_BASE_DEFINITIONS
            .expected_ref_for_kind(kind_path)
            .filter(|r| is_bytes_ref_for(r, HashAlg::Sha384)),
        Suite::LegacyV2Sha256 => LEGACY_BASE_REFS
            .iter()
            .find(|(k, _)| *k == kind_path)
            .map(|(_, r)| *r),
    }
}

static DEFAULT_BASE_DEFINITIONS: LazyLock<BaseDefinitions> = LazyLock::new(|| {
    let index_bytes = include_bytes!("../../vendor/provenance-v2/definitions/index.json");
    let files: &[(&str, &[u8])] = &[
        (
            "core.r5e.io/v1/Artifact",
            include_bytes!("../../vendor/provenance-v2/definitions/core.r5e.io/v1/Artifact.json"),
        ),
        (
            "core.r5e.io/v1/KindDefinition",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/core.r5e.io/v1/KindDefinition.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/Badge",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/Badge.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/ChainStarted",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/ChainStarted.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/Checkpoint",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/Checkpoint.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/DefinitionPublished",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/DefinitionPublished.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/Deployment",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/Deployment.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/Disclosure",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/Disclosure.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/Endorsement",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/Endorsement.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/EpochSeal",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/EpochSeal.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/ModelCall",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/ModelCall.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/ModelResponse",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/ModelResponse.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/Observation",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/Observation.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/PayloadDisposition",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/PayloadDisposition.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/PolicyDecision",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/PolicyDecision.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/Principal",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/Principal.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/PublishedView",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/PublishedView.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/RetentionHold",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/RetentionHold.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/RetentionHoldRelease",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/RetentionHoldRelease.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/Revocation",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/Revocation.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/RootChangeApproval",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/RootChangeApproval.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/RootsChanged",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/RootsChanged.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/SessionClosed",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/SessionClosed.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/SessionOpened",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/SessionOpened.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/Succession",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/Succession.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/ToolCall",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/ToolCall.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/ToolResult",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/ToolResult.json"
            ),
        ),
        (
            "provenance.r5e.io/v2/Verification",
            include_bytes!(
                "../../vendor/provenance-v2/definitions/provenance.r5e.io/v2/Verification.json"
            ),
        ),
    ];
    BaseDefinitions::from_index_and_files(index_bytes, files)
        .expect("embedded base definitions must match index.json")
});

pub fn default_base_definitions() -> &'static BaseDefinitions {
    &DEFAULT_BASE_DEFINITIONS
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublisherScope {
    AllDomains,
    Domains(BTreeSet<String>),
}

#[derive(Debug, Clone, Default)]
pub struct PublisherTrust {
    by_key: BTreeMap<String, PublisherScope>,
}

pub fn domain_covers_group(domain: &str, group: &str) -> bool {
    if group == domain {
        return true;
    }
    group
        .strip_suffix(domain)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

pub fn parse_publisher_entry(spec: &str) -> Result<(&str, Option<Vec<&str>>), InputError> {
    if spec.is_empty() {
        return Err(InputError("trusted publisher must not be empty".into()));
    }
    if let Some((key_id, domains_raw)) = spec.split_once('=') {
        if key_id.is_empty() {
            return Err(InputError(
                "trusted publisher must name a key id before '='".into(),
            ));
        }
        let domains: Vec<&str> = domains_raw.split(',').collect();
        if domains.is_empty()
            || domains
                .iter()
                .any(|d| d.is_empty() || d.contains(['=', '/', ' ', '\t', '\n', '\r']))
        {
            return Err(InputError(format!(
                "invalid domain list in trusted publisher '{spec}'"
            )));
        }
        Ok((key_id, Some(domains)))
    } else {
        Ok((spec, None))
    }
}

impl PublisherTrust {
    pub fn from_entries<'a>(entries: impl IntoIterator<Item = &'a String>) -> Self {
        let mut out = Self::default();
        for spec in entries {
            if let Ok((key_id, domains_opt)) = parse_publisher_entry(spec) {
                match domains_opt {
                    None => {
                        out.by_key
                            .insert(key_id.to_string(), PublisherScope::AllDomains);
                    }
                    Some(doms) => match out.by_key.get_mut(key_id) {
                        Some(PublisherScope::AllDomains) => {}
                        Some(PublisherScope::Domains(set)) => {
                            for d in doms {
                                set.insert(d.to_string());
                            }
                        }
                        None => {
                            let mut set = BTreeSet::new();
                            for d in doms {
                                set.insert(d.to_string());
                            }
                            out.by_key
                                .insert(key_id.to_string(), PublisherScope::Domains(set));
                        }
                    },
                }
            }
        }
        out
    }

    pub fn contains_publisher(&self, key_id: &str) -> bool {
        self.by_key.contains_key(key_id)
    }

    pub fn believes(&self, key_id: &str, kind_path: &str) -> bool {
        let Some(scope) = self.by_key.get(key_id) else {
            return false;
        };
        match scope {
            PublisherScope::AllDomains => true,
            PublisherScope::Domains(domains) => {
                let Some((group, _)) = kind_path.split_once('/') else {
                    return false;
                };
                if group.is_empty() {
                    return false;
                }
                domains.iter().any(|d| domain_covers_group(d, group))
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    pub suite: Suite,
    pub trusted_profiles: BTreeSet<String>,
    pub trusted_publishers: BTreeSet<String>,
    pub r5e_endorsers: BTreeSet<String>,
    pub trusted_roots: Option<BTreeSet<String>>,
    pub trusted_chain: Option<String>,
    pub min_start_seq: Option<u64>,
    pub installed_definitions: BTreeMap<String, Vec<u8>>,
    pub base_definitions: Option<BaseDefinitions>,
}

impl VerifyOptions {
    pub fn insert_installed_definition_bytes(&mut self, bytes: Vec<u8>) -> String {
        let r_sha384 = bytes_ref_for(&bytes, HashAlg::Sha384);
        let r_sha256 = bytes_ref_for(&bytes, HashAlg::Sha256);
        self.installed_definitions
            .insert(r_sha384.clone(), bytes.clone());
        self.installed_definitions.insert(r_sha256.clone(), bytes);
        if self.suite.is_cnsa2_v1() {
            r_sha384
        } else {
            r_sha256
        }
    }

    pub fn add_trusted_publisher(&mut self, spec: impl Into<String>) -> Result<(), InputError> {
        let s = spec.into();
        parse_publisher_entry(&s)?;
        self.trusted_publishers.insert(s);
        Ok(())
    }

    pub fn add_r5e_endorser(&mut self, key_id: impl Into<String>) -> Result<(), InputError> {
        let s = key_id.into();
        if s.is_empty() || s.contains(['=', ' ', '\t', '\n', '\r']) {
            return Err(InputError(format!("invalid r5e endorser key id '{s}'")));
        }
        self.r5e_endorsers.insert(s);
        Ok(())
    }

    /// Validates reader input invariants (`VERIFY-V2.md` §10 / `A6` §2.1 / `A9` §4 / `A12` §3.1 & §4.2).
    pub fn validate(&self) -> Result<(), InputError> {
        for pub_spec in &self.trusted_publishers {
            parse_publisher_entry(pub_spec)?;
        }
        for endorser in &self.r5e_endorsers {
            if endorser.is_empty() || endorser.contains(['=', ' ', '\t', '\n', '\r']) {
                return Err(InputError(format!(
                    "invalid r5e endorser key id '{endorser}'"
                )));
            }
        }
        if self.suite.is_cnsa2_v1() {
            if let Some(roots) = &self.trusted_roots {
                if self.trusted_chain.is_none() {
                    return Err(InputError(
                        "trustedRoots requires trustedChain under r5e.suite/cnsa2-v1".into(),
                    ));
                }
                if roots.is_empty() {
                    return Err(InputError(
                        "empty trustedRoots (--establish-authority) is not permitted under r5e.suite/cnsa2-v1; use trustedChain".into(),
                    ));
                }
            }
        } else if self.trusted_roots.is_some() && self.trusted_chain.is_some() {
            return Err(InputError(
                "trustedRoots and trustedChain are mutually exclusive".into(),
            ));
        }
        let hash_alg = self.suite.hash_alg();
        if let Some(tc) = &self.trusted_chain
            && !is_evidence_ref_for(tc, hash_alg)
        {
            return Err(InputError(format!(
                "trustedChain must be an evidence:{}:<{} lowercase hex> reference",
                hash_alg.tag(),
                hash_alg.hex_len()
            )));
        }
        if let Some(ms) = self.min_start_seq
            && !(2..=MAX_SAFE_INT as u64).contains(&ms)
        {
            return Err(InputError("minStartSeq must be an integer >= 2".into()));
        }
        Ok(())
    }
}

/// Parses raw bundle JSON bytes strictly (rejecting invalid UTF-8, syntax errors,
/// duplicate keys, and `-0`), validates reader options, and verifies the bundle
/// offline with zero OS/clock calls.
pub fn verify_bundle_bytes(
    bundle_bytes: &[u8],
    opts: &VerifyOptions,
) -> Result<Report, InputError> {
    opts.validate()?;
    let bundle_val = strict_json_parse(bundle_bytes)
        .ok_or_else(|| InputError("bundle is not readable JSON".into()))?;
    Ok(verify_bundle_value(&bundle_val, opts))
}

struct AvailableKey {
    algorithm: String,
    bytes: Vec<u8>,
}

pub(crate) struct OpenedRecord {
    pub(crate) rec_ref: String,
    pub(crate) payload: Value,
    pub(crate) signers: Vec<String>,
    pub(crate) all_sigs_ok: bool,
}

impl OpenedRecord {
    pub(crate) fn kind_path(&self) -> Option<String> {
        let api_version = self.payload.get("apiVersion")?.as_str()?;
        let kind = self.payload.get("kind")?.as_str()?;
        Some(format!("{api_version}/{kind}"))
    }
}

struct PublishedStatement {
    pub_ref: String,
    issuer: String,
    kind_path: String,
    definition_ref: String,
}

fn has_matching_issuer_binding(
    bindings_val: &Value,
    rec_stream: Option<&str>,
    rec_actor: Option<&str>,
    rec_issuer: &str,
) -> bool {
    let (Some(stream), Some(actor), Some(bindings)) =
        (rec_stream, rec_actor, bindings_val.as_array())
    else {
        return false;
    };
    bindings.iter().any(|binding| {
        let stream_ok = binding
            .get("streamPrefix")
            .and_then(Value::as_str)
            .is_some_and(|sp| stream.starts_with(sp));
        let actor_ok = binding
            .get("actorPrefixes")
            .and_then(Value::as_array)
            .is_some_and(|aps| {
                aps.iter()
                    .any(|ap| ap.as_str().is_some_and(|p| actor.starts_with(p)))
            });
        let issuer_ok = binding
            .get("issuerKeys")
            .and_then(Value::as_array)
            .is_some_and(|iks| iks.iter().any(|ik| ik.as_str() == Some(rec_issuer)));
        stream_ok && actor_ok && issuer_ok
    })
}

fn has_matching_sealer_binding(
    profile_val: &Value,
    sealed_stream: Option<&str>,
    seal_issuer: &str,
) -> bool {
    let Some(stream) = sealed_stream else {
        return false;
    };
    let Some(bindings) = profile_val
        .get("authority")
        .and_then(|a| a.get("bindings"))
        .and_then(Value::as_array)
    else {
        return false;
    };
    bindings.iter().any(|binding| {
        let stream_ok = binding
            .get("streamPrefix")
            .and_then(Value::as_str)
            .is_some_and(|sp| stream.starts_with(sp));
        let sealer_ok = binding
            .get("sealerKeys")
            .and_then(Value::as_array)
            .is_some_and(|sks| sks.iter().any(|sk| sk.as_str() == Some(seal_issuer)));
        stream_ok && sealer_ok
    })
}

fn is_es384_allowed_at_signer_position(payload_val: &Value, sig_idx: usize) -> bool {
    let api_version = payload_val.get("apiVersion").and_then(Value::as_str);
    let kind = payload_val.get("kind").and_then(Value::as_str);
    let (Some(av), Some(k)) = (api_version, kind) else {
        return false;
    };
    if av != "provenance.r5e.io/v2" {
        return false;
    }
    match k {
        "RootsChanged" => {
            sig_idx == 0
                && payload_val
                    .get("body")
                    .and_then(|b| b.get("authorization"))
                    .and_then(Value::as_str)
                    == Some("quorum")
        }
        "RootChangeApproval" => sig_idx == 0,
        "Endorsement" => payload_val
            .get("body")
            .and_then(Value::as_object)
            .is_some_and(|b| !b.contains_key("parent")),
        "Revocation" => true,
        _ => false,
    }
}

fn is_es384_keyid_val(v: Option<&Value>) -> bool {
    v.and_then(Value::as_str)
        .and_then(parse_keyid)
        .is_some_and(|(alg, _, _)| alg == "es384")
}

fn is_es384_key_obj_val(v: Option<&Value>) -> bool {
    v.and_then(|o| o.get("algorithm")).and_then(Value::as_str) == Some("es384")
}

/// Checks whether a record body places an `es384` key in a strictly non-root (`ml-dsa-87`-only) role.
fn body_violates_non_root_algorithm(kind_path: &str, body: &Value) -> bool {
    let Some(obj) = body.as_object() else {
        return false;
    };
    match kind_path {
        "provenance.r5e.io/v2/ChainStarted" => {
            is_es384_keyid_val(obj.get("bootstrap"))
                || is_es384_key_obj_val(obj.get("bootstrapKey"))
                || is_es384_keyid_val(obj.get("publisher"))
        }
        "provenance.r5e.io/v2/Deployment" => {
            is_es384_keyid_val(obj.get("bootstrap"))
                || is_es384_keyid_val(obj.get("claimedBy"))
                || obj
                    .get("custodians")
                    .and_then(Value::as_array)
                    .is_some_and(|arr| arr.iter().any(|c| is_es384_keyid_val(c.get("key"))))
                || obj
                    .get("recoveryKeys")
                    .and_then(Value::as_array)
                    .is_some_and(|arr| arr.iter().any(|k| is_es384_keyid_val(Some(k))))
        }
        "provenance.r5e.io/v2/RootsChanged" => {
            let recovery_signer_es384 = obj.get("authorization").and_then(Value::as_str)
                == Some("recovery")
                && (is_es384_keyid_val(obj.get("signer"))
                    || is_es384_key_obj_val(obj.get("signerKey")));
            recovery_signer_es384
                || obj
                    .get("custodians")
                    .and_then(Value::as_array)
                    .is_some_and(|arr| arr.iter().any(|c| is_es384_keyid_val(c.get("key"))))
                || obj
                    .get("recoveryKeys")
                    .and_then(Value::as_array)
                    .is_some_and(|arr| arr.iter().any(|k| is_es384_keyid_val(Some(k))))
        }
        "provenance.r5e.io/v2/RootChangeApproval" => {
            is_es384_keyid_val(obj.get("custodianKey"))
                || is_es384_key_obj_val(obj.get("custodianPublicKey"))
        }
        "provenance.r5e.io/v2/Endorsement" => is_es384_keyid_val(obj.get("subject")),
        "provenance.r5e.io/v2/Badge" => {
            is_es384_keyid_val(obj.get("subject")) || is_es384_key_obj_val(obj.get("subjectKey"))
        }
        "provenance.r5e.io/v2/Succession" => {
            is_es384_keyid_val(obj.get("predecessor"))
                || is_es384_keyid_val(obj.get("successor"))
                || is_es384_key_obj_val(obj.get("successorKey"))
        }
        "provenance.r5e.io/v2/Principal" => {
            is_es384_keyid_val(obj.get("key")) || is_es384_key_obj_val(obj.get("publicKey"))
        }
        "provenance.r5e.io/v2/RetentionHoldRelease" => is_es384_keyid_val(obj.get("releasedBy")),
        _ => false,
    }
}

/// Enforces the active suite's hash tag and digest length across all top-level export
/// bundle arrays except `records[].ref`, `records[].envelope.signatures[].keyid`, and
/// `blobs[].ref` (which are isolated by Layer 1/2 `identity`, `signature`, and `content_hash`).
fn top_level_export_arrays_match_suite(bundle: &Value, hash_alg: HashAlg) -> bool {
    let is_exact = |s: &str| {
        is_bytes_ref_for(s, hash_alg)
            || is_evidence_ref_for(s, hash_alg)
            || is_event_ref_for(s, hash_alg)
    };
    if let Some(seals) = bundle.get("seals").and_then(Value::as_array)
        && !seals
            .iter()
            .all(|v| v.as_str().is_some_and(|s| is_evidence_ref_for(s, hash_alg)))
    {
        return false;
    }
    if let Some(cps) = bundle.get("checkpoints").and_then(Value::as_array)
        && !cps
            .iter()
            .all(|v| v.as_str().is_some_and(|s| is_evidence_ref_for(s, hash_alg)))
    {
        return false;
    }
    if let Some(omissions) = bundle.get("omissions").and_then(Value::as_array)
        && !omissions
            .iter()
            .all(|om| om.get("ref").and_then(Value::as_str).is_some_and(is_exact))
    {
        return false;
    }
    if let Some(keys) = bundle.get("keys").and_then(Value::as_array)
        && !keys.iter().all(|k| {
            k.get("keyid")
                .and_then(Value::as_str)
                .is_some_and(|s| is_keyid_for_hash(s, hash_alg))
        })
    {
        return false;
    }
    if let Some(pub_proofs) = bundle.get("publicationProofs").and_then(Value::as_array)
        && !pub_proofs.iter().all(|pp| {
            pp.get("targetProfileRef")
                .and_then(Value::as_str)
                .is_some_and(|s| is_bytes_ref_for(s, hash_alg))
                && pp
                    .get("commitment")
                    .and_then(Value::as_str)
                    .is_some_and(|s| is_evidence_ref_for(s, hash_alg))
                && pp
                    .get("proofRef")
                    .and_then(Value::as_str)
                    .is_some_and(|s| is_bytes_ref_for(s, hash_alg))
        })
    {
        return false;
    }
    if let Some(at) = bundle
        .get("scope")
        .and_then(|s| s.get("at"))
        .and_then(Value::as_array)
        && !at.iter().all(|e| {
            e.get("event")
                .and_then(Value::as_str)
                .is_some_and(|s| is_evidence_ref_for(s, hash_alg))
        })
    {
        return false;
    }
    if let Some(proofs) = bundle.get("proofs").and_then(Value::as_array)
        && !proofs.iter().all(|p| {
            p.get("record")
                .and_then(Value::as_str)
                .is_some_and(|s| is_evidence_ref_for(s, hash_alg))
                && p.get("seal")
                    .and_then(Value::as_str)
                    .is_some_and(|s| is_evidence_ref_for(s, hash_alg))
                && p.get("siblings")
                    .and_then(Value::as_array)
                    .is_some_and(|sibs| {
                        sibs.iter().all(|sv| {
                            sv.as_str()
                                .is_some_and(|s| DigestBytes::parse_tagged(s, hash_alg).is_some())
                        })
                    })
        })
    {
        return false;
    }
    true
}

/// Core pure verification entry point (`VERIFY-V2.md` §§3–9 + Amendment A12).
pub fn verify_bundle_value(bundle: &Value, opts: &VerifyOptions) -> Report {
    let suite = opts.suite;
    let hash_alg = suite.hash_alg();
    let base_defs = opts
        .base_definitions
        .as_ref()
        .unwrap_or_else(|| default_base_definitions());

    // §3. The bundle
    if !validate_wire_schema(WireSchemaKind::Export, bundle)
        || !top_level_export_arrays_match_suite(bundle, hash_alg)
    {
        return Report::from_findings(vec![Finding::new(
            1,
            "bundle",
            "shape",
            "failed",
            "malformed_bundle",
            None,
        )]);
    }

    let records_arr = bundle["records"].as_array().expect("export schema checked");
    {
        let mut seen_record_refs = BTreeSet::new();
        for entry in records_arr {
            let r = entry["ref"].as_str().expect("export schema checked");
            if !seen_record_refs.insert(r) {
                return Report::from_findings(vec![Finding::new(
                    1,
                    "bundle",
                    "shape",
                    "failed",
                    "malformed_bundle",
                    None,
                )]);
            }
        }
    }

    let mut findings: Vec<Finding> = Vec::new();

    // §4. Blobs and keys
    let mut valid_blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for blob in bundle["blobs"].as_array().expect("export schema checked") {
        let blob_ref = blob["ref"].as_str().expect("export schema checked");
        let b64 = blob["base64"].as_str().expect("export schema checked");
        match decode_base64(b64) {
            None => {
                findings.push(Finding::new(
                    2,
                    blob_ref,
                    "content_hash",
                    "failed",
                    "invalid_base64",
                    None,
                ));
            }
            Some(raw) => {
                if bytes_ref_for(&raw, hash_alg) != blob_ref {
                    findings.push(Finding::new(
                        2,
                        blob_ref,
                        "content_hash",
                        "failed",
                        "bytes_do_not_match_reference",
                        None,
                    ));
                } else {
                    valid_blobs.insert(blob_ref.to_string(), raw);
                }
            }
        }
    }

    let mut available_keys: BTreeMap<String, AvailableKey> = BTreeMap::new();
    for key_entry in bundle["keys"].as_array().expect("export schema checked") {
        let keyid = key_entry["keyid"].as_str().expect("export schema checked");
        let alg = key_entry["algorithm"]
            .as_str()
            .expect("export schema checked");
        let b64 = key_entry["bytes"].as_str().expect("export schema checked");
        let Some(raw) = decode_base64(b64) else {
            findings.push(Finding::new(
                1,
                keyid,
                "key",
                "failed",
                "conflicting_or_unreadable_key",
                None,
            ));
            continue;
        };
        if let Some(existing) = available_keys.get(keyid) {
            if existing.bytes != raw {
                findings.push(Finding::new(
                    1,
                    keyid,
                    "key",
                    "failed",
                    "conflicting_or_unreadable_key",
                    None,
                ));
            }
        } else {
            available_keys.insert(
                keyid.to_string(),
                AvailableKey {
                    algorithm: alg.to_string(),
                    bytes: raw,
                },
            );
        }
    }

    // §5. Layer 1: identity, suite, and signatures
    let mut opened_records: Vec<OpenedRecord> = Vec::new();
    let mut opened_by_ref: BTreeMap<String, usize> = BTreeMap::new();
    let mut any_sig_failed_by_idx: Vec<bool> = Vec::new();
    let mut suite_failed_by_idx: Vec<bool> = Vec::new();

    'records: for rec_entry in records_arr {
        let rec_ref = rec_entry["ref"].as_str().expect("export schema checked");
        let env = &rec_entry["envelope"];

        if !validate_wire_schema(WireSchemaKind::SignedEvidence, env) {
            findings.push(Finding::new(
                1,
                rec_ref,
                "identity",
                "failed",
                "malformed_envelope",
                None,
            ));
            continue;
        }

        let payload_b64 = env["payload"].as_str().expect("signed-evidence schema");
        let Some(payload_bytes) = decode_strict_base64(payload_b64) else {
            findings.push(Finding::new(
                1,
                rec_ref,
                "identity",
                "failed",
                "invalid_base64",
                None,
            ));
            continue;
        };

        let sig_entries = env["signatures"]
            .as_array()
            .expect("signed-evidence schema");
        let mut signers: Vec<String> = Vec::with_capacity(sig_entries.len());
        let mut sig_bytes_list: Vec<Vec<u8>> = Vec::with_capacity(sig_entries.len());
        for sig_entry in sig_entries {
            let sig_b64 = sig_entry["sig"].as_str().expect("signed-evidence schema");
            let Some(sb) = decode_strict_base64(sig_b64) else {
                findings.push(Finding::new(
                    1,
                    rec_ref,
                    "identity",
                    "failed",
                    "invalid_base64",
                    None,
                ));
                continue 'records;
            };
            let kid = sig_entry["keyid"].as_str().expect("signed-evidence schema");
            signers.push(kid.to_string());
            sig_bytes_list.push(sb);
        }

        let Some(payload_val) = parse_canonical_json(&payload_bytes) else {
            findings.push(Finding::new(
                1,
                rec_ref,
                "identity",
                "failed",
                "payload_not_canonical",
                None,
            ));
            continue;
        };

        let Some(payload_obj) = payload_val.as_object() else {
            findings.push(Finding::new(
                1,
                rec_ref,
                "identity",
                "failed",
                "payload_not_an_object",
                None,
            ));
            continue;
        };

        if payload_obj.get("issuer").and_then(Value::as_str) != Some(signers[0].as_str()) {
            findings.push(Finding::new(
                1,
                rec_ref,
                "identity",
                "failed",
                "issuer_is_not_signer",
                None,
            ));
            continue;
        }

        {
            let mut uniq_signers = BTreeSet::new();
            if signers.iter().any(|kid| !uniq_signers.insert(kid.as_str())) {
                findings.push(Finding::new(
                    1,
                    rec_ref,
                    "identity",
                    "failed",
                    "duplicate_signer",
                    None,
                ));
                continue;
            }
        }

        let computed_ref = evidence_ref_for(&payload_bytes, hash_alg);
        if computed_ref != rec_ref {
            findings.push(Finding::new(
                1,
                rec_ref,
                "identity",
                "failed",
                "payload_hashes_to_another_reference",
                Some(computed_ref),
            ));
            continue;
        }

        findings.push(Finding::new(1, rec_ref, "identity", "ok", "ok", None));

        // A12 §3.1 Layer 1 `suite` check for opened `ChainStarted` records (zero legacy fallback).
        let mut suite_failed = false;
        if suite.is_cnsa2_v1()
            && payload_obj.get("apiVersion").and_then(Value::as_str) == Some("provenance.r5e.io/v2")
            && payload_obj.get("kind").and_then(Value::as_str) == Some("ChainStarted")
        {
            match payload_obj
                .get("body")
                .and_then(Value::as_object)
                .and_then(|b| b.get("suite"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                None => {
                    suite_failed = true;
                    findings.push(Finding::new(
                        1,
                        rec_ref,
                        "suite",
                        "failed",
                        "missing_suite_revision",
                        None,
                    ));
                }
                Some(declared_suite) if declared_suite != SUITE_CNSA2_V1 => {
                    suite_failed = true;
                    findings.push(Finding::new(
                        1,
                        rec_ref,
                        "suite",
                        "failed",
                        "unsupported_suite_revision",
                        Some(declared_suite.to_string()),
                    ));
                }
                Some(_) => {
                    findings.push(Finding::new(
                        1,
                        rec_ref,
                        "suite",
                        "ok",
                        "ok",
                        Some(SUITE_CNSA2_V1.to_string()),
                    ));
                }
            }
        }

        let pae_msg = dsse_pae(DSSE_PAYLOAD_TYPE_V2, &payload_bytes);
        let mut all_sigs_ok = true;
        let mut any_sig_failed = false;
        for (sig_idx, (sig_kid, sig_bytes)) in signers.iter().zip(sig_bytes_list.iter()).enumerate()
        {
            if suite.is_cnsa2_v1() {
                let parsed_kid = parse_keyid(sig_kid);
                // (a) `sig.keyid` alg not in `{"ml-dsa-87", "es384"}` -> `unsupported_algorithm`
                if let Some((kid_alg, kid_hash, kid_hex)) = parsed_kid {
                    if !suite.is_registered_algorithm(kid_alg) {
                        all_sigs_ok = false;
                        any_sig_failed = true;
                        findings.push(Finding::new(
                            1,
                            rec_ref,
                            "signature",
                            "failed",
                            "unsupported_algorithm",
                            Some(sig_kid.clone()),
                        ));
                        continue;
                    }
                    // (b) `es384` outside allowed root-signer positions -> `algorithm_not_allowed_for_role`
                    if kid_alg == "es384"
                        && !is_es384_allowed_at_signer_position(&payload_val, sig_idx)
                    {
                        all_sigs_ok = false;
                        any_sig_failed = true;
                        findings.push(Finding::new(
                            1,
                            rec_ref,
                            "signature",
                            "failed",
                            "algorithm_not_allowed_for_role",
                            Some(sig_kid.clone()),
                        ));
                        continue;
                    }
                    // (c) `sig.keyid` hash != `sha384` or hex len != 96 -> `key_mismatch`
                    if kid_hash != "sha384" || !is_lower_hex_96(kid_hex) {
                        all_sigs_ok = false;
                        any_sig_failed = true;
                        findings.push(Finding::new(
                            1,
                            rec_ref,
                            "signature",
                            "failed",
                            "key_mismatch",
                            Some(sig_kid.clone()),
                        ));
                        continue;
                    }
                } else {
                    all_sigs_ok = false;
                    any_sig_failed = true;
                    findings.push(Finding::new(
                        1,
                        rec_ref,
                        "signature",
                        "failed",
                        "key_mismatch",
                        Some(sig_kid.clone()),
                    ));
                    continue;
                }
            }

            // (d) missing key
            match available_keys.get(sig_kid) {
                None => {
                    all_sigs_ok = false;
                    findings.push(Finding::new(
                        1,
                        rec_ref,
                        "signature",
                        "incomplete",
                        "missing_key",
                        Some(sig_kid.clone()),
                    ));
                }
                Some(akey) => {
                    // (e) `akey.algorithm` not in suite algorithms
                    if suite.is_cnsa2_v1() && !suite.is_registered_algorithm(&akey.algorithm) {
                        all_sigs_ok = false;
                        any_sig_failed = true;
                        findings.push(Finding::new(
                            1,
                            rec_ref,
                            "signature",
                            "failed",
                            "unsupported_algorithm",
                            Some(sig_kid.clone()),
                        ));
                    } else if compute_keyid_for_suite(&akey.algorithm, &akey.bytes, suite)
                        .as_deref()
                        != Some(sig_kid.as_str())
                    {
                        // (f) keyid derivation mismatch / inadmissible pk
                        all_sigs_ok = false;
                        any_sig_failed = true;
                        findings.push(Finding::new(
                            1,
                            rec_ref,
                            "signature",
                            "failed",
                            "key_mismatch",
                            Some(sig_kid.clone()),
                        ));
                    } else if !verify_signature_for_suite(
                        &akey.algorithm,
                        &akey.bytes,
                        sig_bytes,
                        &pae_msg,
                        suite,
                    ) {
                        // (g) cryptographic verification failure
                        all_sigs_ok = false;
                        any_sig_failed = true;
                        findings.push(Finding::new(
                            1,
                            rec_ref,
                            "signature",
                            "failed",
                            "bad_signature",
                            Some(sig_kid.clone()),
                        ));
                    } else {
                        // (h) ok
                        findings.push(Finding::new(
                            1,
                            rec_ref,
                            "signature",
                            "ok",
                            "ok",
                            Some(sig_kid.clone()),
                        ));
                    }
                }
            }
        }

        let idx = opened_records.len();
        opened_by_ref.insert(rec_ref.to_string(), idx);
        any_sig_failed_by_idx.push(any_sig_failed);
        suite_failed_by_idx.push(suite_failed);
        opened_records.push(OpenedRecord {
            rec_ref: rec_ref.to_string(),
            payload: payload_val,
            signers,
            all_sigs_ok,
        });
    }

    let publisher_trust = PublisherTrust::from_entries(&opts.trusted_publishers);

    // §6.2a Collect verified `DefinitionPublished` statements across opened records whose
    // own `body` passes validation and code-level Core 11 signer bindings.
    // Any statement attempting to redefine a `core.r5e.io/*` or `provenance.r5e.io/*` kind away
    // from the frozen built-in suite definition is ignored.
    let mut published_statements: Vec<PublishedStatement> = Vec::new();
    for rec in &opened_records {
        if rec.all_sigs_ok
            && rec.kind_path().as_deref() == Some("provenance.r5e.io/v2/DefinitionPublished")
            && check_record_body(rec, base_defs, opts, &valid_blobs, suite).result == "ok"
            && let Some(defs) = rec
                .payload
                .get("body")
                .and_then(|b| b.get("definitions"))
                .and_then(Value::as_array)
        {
            for entry in defs {
                if let (Some(k), Some(d)) = (
                    entry.get("kind").and_then(Value::as_str),
                    entry.get("definition").and_then(Value::as_str),
                ) {
                    if is_reserved_base_namespace(k) && base_ref_for_kind(k, suite) != Some(d) {
                        continue;
                    }
                    published_statements.push(PublishedStatement {
                        pub_ref: rec.rec_ref.clone(),
                        issuer: rec.signers[0].clone(),
                        kind_path: k.to_string(),
                        definition_ref: d.to_string(),
                    });
                }
            }
        }
    }
    published_statements.sort_by(|a, b| a.pub_ref.as_bytes().cmp(b.pub_ref.as_bytes()));

    // Pre-index omissions by `ref` (preserving first reason if repeated).
    let mut omissions_by_ref: BTreeMap<String, String> = BTreeMap::new();
    for om in bundle["omissions"].as_array().expect("export schema") {
        let om_ref = om["ref"].as_str().expect("export schema");
        let om_reason = om["reason"].as_str().expect("export schema");
        omissions_by_ref
            .entry(om_ref.to_string())
            .or_insert_with(|| om_reason.to_string());
    }

    // §6. Layer 2: per-record checks
    // Pass 1: evaluate `body` across all opened records first so `ChainStarted`'s
    // `publication` check (`A6` §3 Row 2) can inspect `P`'s `body` finding regardless
    // of record ordering in `bundle.records`.
    let emit_profile_authority = opts.trusted_roots.is_none() && opts.trusted_chain.is_none();
    let mut body_result_by_idx: Vec<String> = Vec::with_capacity(opened_records.len());
    let mut body_code_by_idx: Vec<String> = Vec::with_capacity(opened_records.len());
    let mut multi_sig_mismatch_by_idx: Vec<bool> = Vec::with_capacity(opened_records.len());
    for rec in &opened_records {
        // §6.1 & §6.2: `body` finding
        let body_finding = check_record_body(rec, base_defs, opts, &valid_blobs, suite);
        body_result_by_idx.push(body_finding.result.clone());
        body_code_by_idx.push(body_finding.code.clone());
        findings.push(body_finding);
        multi_sig_mismatch_by_idx.push(has_multi_signer_count_mismatch(
            rec,
            base_defs,
            opts,
            &valid_blobs,
            suite,
        ));
    }

    let mut profile_bounds_ok_by_idx = vec![false; opened_records.len()];
    let mut authority_ok_by_idx = vec![false; opened_records.len()];
    let mut def_auth_by_idx = vec![DefAuthStatus::Incomplete; opened_records.len()];

    for (rec_idx, rec) in opened_records.iter().enumerate() {
        // §6.2a & A6 §3 & A9 §4: `publication` finding
        let pub_finding = if let Some(cs_pub) = start::check_chain_started_publication(
            rec_idx,
            &opened_records,
            &opened_by_ref,
            &any_sig_failed_by_idx,
            &body_result_by_idx,
            &publisher_trust,
        ) {
            cs_pub
        } else {
            check_record_publication(
                rec,
                &published_statements,
                &publisher_trust,
                &opts.r5e_endorsers,
            )
        };
        let pub_res = pub_finding.result.clone();
        findings.push(pub_finding);

        let schema_ref = rec.payload.get("schemaRef").and_then(Value::as_str);
        let kind_path = rec.kind_path();
        let def_auth = if body_code_by_idx[rec_idx] == "core_definition_mismatch" {
            DefAuthStatus::CoreMismatch
        } else if let Some(kp) = kind_path
            .as_deref()
            .filter(|k| is_reserved_base_namespace(k))
        {
            if base_ref_for_kind(kp, suite) == schema_ref {
                DefAuthStatus::Authenticated
            } else {
                DefAuthStatus::CoreMismatch
            }
        } else {
            let is_installed_match = schema_ref.is_some_and(|sr| {
                opts.installed_definitions
                    .get(sr)
                    .is_some_and(|b| bytes_ref_for(b, hash_alg) == sr)
            });
            if pub_res == "ok" || is_installed_match {
                DefAuthStatus::Authenticated
            } else if pub_res == "failed" {
                DefAuthStatus::Failed
            } else {
                DefAuthStatus::Incomplete
            }
        };
        def_auth_by_idx[rec_idx] = def_auth;

        // §6.3 / A6 §2.2: `profile_bounds` (and §6.3 `authority` when neither `trusted_roots`
        // nor `trusted_chain` is supplied)
        let (bounds_ok, prof_auth_ok) = check_record_profile(
            rec,
            &valid_blobs,
            &opts.trusted_profiles,
            emit_profile_authority,
            body_result_by_idx[rec_idx] == "ok",
            def_auth,
            suite,
            &mut findings,
        );
        profile_bounds_ok_by_idx[rec_idx] = bounds_ok;
        if prof_auth_ok {
            authority_ok_by_idx[rec_idx] = true;
        }
    }

    // §6.5: Links within a stream
    let mut streams: BTreeMap<String, BTreeMap<i64, Vec<&OpenedRecord>>> = BTreeMap::new();
    for rec in &opened_records {
        if let (Some(stream), Some(seq)) = (
            rec.payload.get("stream").and_then(Value::as_str),
            rec.payload.get("seq").and_then(parse_v2_integer),
        ) && seq >= 1
        {
            streams
                .entry(stream.to_string())
                .or_default()
                .entry(seq)
                .or_default()
                .push(rec);
        }
    }
    for (stream, by_seq) in &streams {
        for (&seq, recs_at_pos) in by_seq {
            if recs_at_pos.len() >= 2 {
                findings.push(Finding::new(
                    2,
                    stream,
                    "fork",
                    "failed",
                    "two_records_at_one_position",
                    Some(format!("seq:{seq}")),
                ));
            } else if recs_at_pos.len() == 1
                && seq > 1
                && let Some(prev_recs) = by_seq.get(&(seq - 1))
                && prev_recs.len() == 1
            {
                let cur_rec = recs_at_pos[0];
                let prior_rec = prev_recs[0];
                if cur_rec.payload.get("previous").and_then(Value::as_str)
                    == Some(prior_rec.rec_ref.as_str())
                {
                    findings.push(Finding::new(
                        2,
                        &cur_rec.rec_ref,
                        "previous",
                        "ok",
                        "ok",
                        Some(prior_rec.rec_ref.clone()),
                    ));
                } else {
                    findings.push(Finding::new(
                        2,
                        &cur_rec.rec_ref,
                        "previous",
                        "failed",
                        "previous_is_not_the_prior_record",
                        Some(prior_rec.rec_ref.clone()),
                    ));
                }
            }
        }
    }

    // §7. Layer 3: seals
    let mut seal_refs: Vec<String> = Vec::new();
    let mut seen_seals: BTreeSet<String> = BTreeSet::new();
    for s in bundle["seals"].as_array().expect("export schema") {
        let sref = s.as_str().expect("export schema");
        if seen_seals.insert(sref.to_string()) {
            seal_refs.push(sref.to_string());
        }
    }
    let proofs_arr = bundle["proofs"].as_array().expect("export schema");
    for p in proofs_arr {
        let sref = p["seal"].as_str().expect("export schema");
        if seen_seals.insert(sref.to_string()) {
            seal_refs.push(sref.to_string());
        }
    }

    struct CheckedSealChainEntry {
        seal_ref: String,
        stream: Option<String>,
        range: Option<(i64, i64)>,
        pred_finding: Option<Finding>,
        covered_events: Option<Vec<String>>,
    }

    let mut seal_covered_records: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut sealer_ok_seal_refs: BTreeSet<String> = BTreeSet::new();
    let mut disqualified_coverage_seals: BTreeSet<String> = BTreeSet::new();
    let mut checked_epoch_seals: Vec<CheckedSealChainEntry> = Vec::new();

    for seal_ref in &seal_refs {
        let Some(&seal_idx) = opened_by_ref.get(seal_ref) else {
            disqualified_coverage_seals.insert(seal_ref.to_string());
            findings.push(Finding::new(
                3,
                seal_ref,
                "seal",
                "incomplete",
                "seal_record_not_carried",
                None,
            ));
            continue;
        };
        let seal_rec = &opened_records[seal_idx];
        if seal_rec.kind_path().as_deref() != Some("provenance.r5e.io/v2/EpochSeal") {
            disqualified_coverage_seals.insert(seal_ref.to_string());
            findings.push(Finding::new(
                3,
                seal_ref,
                "seal",
                "failed",
                "not_an_epoch_seal",
                None,
            ));
            continue;
        }

        // Sealer finding
        let seal_pref_opt = seal_rec.payload.get("profileRef").and_then(Value::as_str);
        let seal_prof_opt = seal_pref_opt
            .and_then(|pr| valid_blobs.get(pr))
            .and_then(|b| parse_canonical_json(b));
        match seal_prof_opt {
            None => {
                findings.push(Finding::new(
                    3,
                    seal_ref,
                    "sealer",
                    "incomplete",
                    "profile_not_available",
                    seal_pref_opt.map(str::to_string),
                ));
            }
            Some(prof_val) => {
                let sealed_stream = seal_rec
                    .payload
                    .get("body")
                    .and_then(|b| b.get("stream"))
                    .and_then(Value::as_str);
                let seal_issuer = seal_rec.signers[0].as_str();
                if has_matching_sealer_binding(&prof_val, sealed_stream, seal_issuer) {
                    sealer_ok_seal_refs.insert(seal_ref.to_string());
                    findings.push(Finding::new(
                        3,
                        seal_ref,
                        "sealer",
                        "ok",
                        "ok",
                        Some(seal_issuer.to_string()),
                    ));
                } else {
                    findings.push(Finding::new(
                        3,
                        seal_ref,
                        "sealer",
                        "failed",
                        "unauthorized_seal",
                        Some(seal_issuer.to_string()),
                    ));
                }
            }
        }

        // Epoch finding (§7) and predecessor seal_chain check (§7a / A9 §3)
        let (epoch_finding, covered_events_opt) = check_seal_epoch(
            seal_rec,
            &valid_blobs,
            &opened_records,
            &opened_by_ref,
            suite,
        );
        if epoch_finding.result == "failed" {
            disqualified_coverage_seals.insert(seal_ref.to_string());
        }
        findings.push(epoch_finding);

        let seal_body = seal_rec.payload.get("body").unwrap_or(&json!(null));
        let stream = seal_body
            .get("stream")
            .and_then(Value::as_str)
            .map(str::to_string);
        let range = match (
            seal_body.get("firstSeq").and_then(parse_v2_integer),
            seal_body.get("lastSeq").and_then(parse_v2_integer),
        ) {
            (Some(fs), Some(ls)) if fs >= 1 && fs <= ls => Some((fs, ls)),
            _ => None,
        };
        let pred_finding = check_seal_chain(seal_rec, &opened_records, &opened_by_ref);
        checked_epoch_seals.push(CheckedSealChainEntry {
            seal_ref: seal_ref.to_string(),
            stream,
            range,
            pred_finding,
            covered_events: covered_events_opt,
        });
    }

    // Finalize `seal_chain` findings (applying §7a overlap check) and populate `seal_covered_records`.
    for (idx, entry) in checked_epoch_seals.iter().enumerate() {
        let pred_failed = entry
            .pred_finding
            .as_ref()
            .is_some_and(|f| f.result == "failed");

        let final_sc_finding = if pred_failed {
            entry.pred_finding.clone()
        } else if let (Some(stream_a), Some((first_a, last_a))) = (&entry.stream, entry.range) {
            let min_overlap_ref = checked_epoch_seals
                .iter()
                .enumerate()
                .filter(|(j, other)| {
                    *j != idx
                        && other.stream.as_ref() == Some(stream_a)
                        && other
                            .range
                            .is_some_and(|(first_b, last_b)| first_a <= last_b && first_b <= last_a)
                })
                .map(|(_, other)| other.seal_ref.as_str())
                .min_by(|x, y| x.as_bytes().cmp(y.as_bytes()));

            if let Some(other_ref) = min_overlap_ref {
                Some(Finding::new(
                    3,
                    &entry.seal_ref,
                    "seal_chain",
                    "failed",
                    "seal_ranges_overlap",
                    Some(other_ref.to_string()),
                ))
            } else {
                entry.pred_finding.clone()
            }
        } else {
            entry.pred_finding.clone()
        };

        if final_sc_finding
            .as_ref()
            .is_some_and(|f| f.result == "failed")
        {
            disqualified_coverage_seals.insert(entry.seal_ref.clone());
        }
        if let Some(sc_f) = final_sc_finding {
            findings.push(sc_f);
        }
        if let Some(ref covered_events) = entry.covered_events
            && !disqualified_coverage_seals.contains(&entry.seal_ref)
        {
            seal_covered_records
                .entry(entry.seal_ref.clone())
                .or_default()
                .extend(covered_events.iter().cloned());
        }
    }

    // §8. Layer 3: membership proofs
    for proof in proofs_arr {
        let rec_ref = proof["record"].as_str().expect("export schema");
        let seal_ref = proof["seal"].as_str().expect("export schema");
        let index = parse_v2_integer(&proof["index"]).expect("export schema");
        let siblings_arr = proof["siblings"].as_array().expect("export schema");

        let (Some(&seal_idx), Some(&rec_idx)) =
            (opened_by_ref.get(seal_ref), opened_by_ref.get(rec_ref))
        else {
            findings.push(Finding::new(
                3,
                rec_ref,
                "membership",
                "incomplete",
                "seal_or_record_not_carried",
                Some(seal_ref.to_string()),
            ));
            continue;
        };

        let seal_rec = &opened_records[seal_idx];
        let cov_rec = &opened_records[rec_idx];
        let seal_body = seal_rec.payload.get("body").unwrap_or(&json!(null));
        let sealed_stream = seal_body.get("stream").and_then(Value::as_str);
        let first_seq = seal_body.get("firstSeq").and_then(parse_v2_integer);
        let rec_stream = cov_rec.payload.get("stream").and_then(Value::as_str);
        let rec_seq = cov_rec.payload.get("seq").and_then(parse_v2_integer);

        let pos_matches = match (rec_stream, sealed_stream, rec_seq, first_seq) {
            (Some(rs), Some(ss), Some(rseq), Some(fseq)) => {
                rs == ss && (rseq as i128) == (fseq as i128) + (index as i128)
            }
            _ => false,
        };
        if !pos_matches {
            findings.push(Finding::new(
                3,
                rec_ref,
                "membership",
                "failed",
                "position_does_not_match_seal",
                Some(seal_ref.to_string()),
            ));
            continue;
        }

        let Some(first_seq_i) = first_seq else {
            findings.push(Finding::new(
                3,
                rec_ref,
                "membership",
                "failed",
                "position_does_not_match_seal",
                Some(seal_ref.to_string()),
            ));
            continue;
        };
        let last_seq_opt = seal_body.get("lastSeq").and_then(parse_v2_integer);
        let root_digest_opt = seal_body
            .get("root")
            .and_then(Value::as_str)
            .and_then(|s| DigestBytes::parse_tagged(s, hash_alg));
        let leaf_digest_opt = DigestBytes::parse_ref_digest(rec_ref, "evidence", hash_alg);
        let siblings_opt: Option<Vec<DigestBytes>> = siblings_arr
            .iter()
            .map(|sv| {
                sv.as_str()
                    .and_then(|s| DigestBytes::parse_tagged(s, hash_alg))
            })
            .collect();

        let proof_ok = match (last_seq_opt, root_digest_opt, leaf_digest_opt, siblings_opt) {
            (Some(last_seq_i), Some(expected_root), Some(leaf_digest), Some(siblings)) => {
                let tree_size_i128 = (last_seq_i as i128) - (first_seq_i as i128) + 1;
                if index >= 0
                    && tree_size_i128 >= 1
                    && let Ok(tree_size) = u64::try_from(tree_size_i128)
                {
                    verify_inclusion_proof_for(
                        &leaf_digest,
                        index as u64,
                        tree_size,
                        &siblings,
                        &expected_root,
                    )
                } else {
                    false
                }
            }
            _ => false,
        };

        if !proof_ok {
            findings.push(Finding::new(
                3,
                rec_ref,
                "membership",
                "failed",
                "proof_does_not_reach_root",
                Some(seal_ref.to_string()),
            ));
        } else {
            if !disqualified_coverage_seals.contains(seal_ref) {
                seal_covered_records
                    .entry(seal_ref.to_string())
                    .or_default()
                    .insert(rec_ref.to_string());
            }
            findings.push(Finding::new(
                3,
                rec_ref,
                "membership",
                "ok",
                "ok",
                Some(seal_ref.to_string()),
            ));
        }
    }

    // Layer 3: Cross-suite citations on `Checkpoint` records (`A12` §5).
    if suite.is_cnsa2_v1() {
        for (idx, rec) in opened_records.iter().enumerate() {
            if rec.kind_path().as_deref() != Some("provenance.r5e.io/v2/Checkpoint")
                || body_result_by_idx[idx] != "ok"
            {
                continue;
            }
            if let Some(citations) = rec
                .payload
                .get("body")
                .and_then(|b| b.get("crossSuiteCitations"))
                .and_then(Value::as_array)
            {
                for entry in citations {
                    if let (Some(chain), Some(root)) = (
                        entry.get("chain").and_then(Value::as_str),
                        entry.get("root").and_then(Value::as_str),
                    ) {
                        findings.push(Finding::new(
                            3,
                            &rec.rec_ref,
                            "cross_suite_citation",
                            "incomplete",
                            "cross_suite_membership_unchecked",
                            Some(format!("chain:{chain}/{root}")),
                        ));
                    }
                }
            }
        }
    }

    // §6.3b: Deployment start, root changes, and chain pinning (Amendment A6 Slice 1 & Slice 2 + A12).
    let start_eval = start::evaluate_start(
        &opened_records,
        &opened_by_ref,
        &any_sig_failed_by_idx,
        &suite_failed_by_idx,
        &body_result_by_idx,
        &def_auth_by_idx,
        &seal_covered_records,
        opts,
        suite,
    );
    findings.extend(start_eval.findings);

    // §6.3a / §6.3b / A7 §3 / A12 §4: Authority from pinned chain (A6/A12, optionally narrowed by
    // `--trusted-root`) or standalone trusted roots (explicit legacy opt-in only).
    let a5_qualifying_seal_refs = if opts.trusted_chain.is_some() {
        match start_eval.pinned_outcome {
            PinnedChainOutcome::NotPinned => BTreeSet::new(),
            PinnedChainOutcome::Established(root_auth) => authority::compute_authority_findings(
                &opened_records,
                &opened_by_ref,
                &any_sig_failed_by_idx,
                &body_result_by_idx,
                &def_auth_by_idx,
                &multi_sig_mismatch_by_idx,
                &seal_covered_records,
                &root_auth,
                &mut authority_ok_by_idx,
                &mut findings,
            ),
            PinnedChainOutcome::Incomplete => {
                if let Some(tc) = opts.trusted_chain.as_deref() {
                    authority::emit_incomplete_chain_authority_findings(
                        &opened_records,
                        tc,
                        &mut findings,
                    );
                }
                BTreeSet::new()
            }
            PinnedChainOutcome::Failed => {
                let empty_auth = RootAuthority::empty_for_suite(suite);
                authority::compute_authority_findings(
                    &opened_records,
                    &opened_by_ref,
                    &any_sig_failed_by_idx,
                    &body_result_by_idx,
                    &def_auth_by_idx,
                    &multi_sig_mismatch_by_idx,
                    &seal_covered_records,
                    &empty_auth,
                    &mut authority_ok_by_idx,
                    &mut findings,
                )
            }
        }
    } else if opts.trusted_roots.is_some() {
        authority::compute_authority_findings(
            &opened_records,
            &opened_by_ref,
            &any_sig_failed_by_idx,
            &body_result_by_idx,
            &def_auth_by_idx,
            &multi_sig_mismatch_by_idx,
            &seal_covered_records,
            &start_eval.trusted_roots_authority,
            &mut authority_ok_by_idx,
            &mut findings,
        )
    } else {
        BTreeSet::new()
    };

    // §6.4 / §6.4a (`A7` §§4–5): Content, scoped legal holds, releases, and payload disposition.
    retention::evaluate_content_findings(
        &opened_records,
        &opened_by_ref,
        &body_result_by_idx,
        &profile_bounds_ok_by_idx,
        &authority_ok_by_idx,
        base_defs,
        &valid_blobs,
        &omissions_by_ref,
        &seal_covered_records,
        &sealer_ok_seal_refs,
        &a5_qualifying_seal_refs,
        opts,
        suite,
        &mut findings,
    );

    // Report visibility of non-base extension definition revisions and separate R5E endorsement
    // claim (omitted when the bundle carries only base `core.r5e.io/*` & `provenance.r5e.io/*`
    // records).
    let mut ext_def_keys: BTreeSet<(String, String)> = BTreeSet::new();
    for rec in &opened_records {
        if let (Some(kp), Some(sr)) = (
            rec.kind_path(),
            rec.payload.get("schemaRef").and_then(Value::as_str),
        ) && !is_reserved_base_namespace(&kp)
        {
            ext_def_keys.insert((kp, sr.to_string()));
        }
    }
    let report_definitions: Vec<ReportDefinition> = ext_def_keys
        .into_iter()
        .map(|(kind, schema_ref)| {
            let r5e_ref = published_statements
                .iter()
                .find(|s| {
                    opts.r5e_endorsers.contains(&s.issuer)
                        && s.kind_path == kind
                        && s.definition_ref == schema_ref
                })
                .map(|s| s.pub_ref.clone());
            ReportDefinition {
                kind,
                r5e_endorsed: r5e_ref.is_some(),
                r5e_endorsement_ref: r5e_ref,
                schema_ref,
            }
        })
        .collect();

    Report::from_findings_start_and_definitions(
        findings,
        start_eval.report_start,
        report_definitions,
    )
}

fn has_multi_signer_count_mismatch(
    rec: &OpenedRecord,
    base_defs: &BaseDefinitions,
    opts: &VerifyOptions,
    valid_blobs: &BTreeMap<String, Vec<u8>>,
    suite: Suite,
) -> bool {
    let Some(schema_ref) = rec.payload.get("schemaRef").and_then(Value::as_str) else {
        return false;
    };
    let Some(kind_path) = rec.kind_path() else {
        return false;
    };
    if is_reserved_base_namespace(&kind_path)
        && base_ref_for_kind(&kind_path, suite) != Some(schema_ref)
    {
        return false;
    }
    let Some(def_bytes) =
        obtain_definition_bytes(&kind_path, schema_ref, base_defs, opts, valid_blobs, suite)
    else {
        return false;
    };
    let Some(parsed_def) = ParsedDefinition::parse(def_bytes) else {
        return false;
    };
    parsed_def.signatures > 1 && rec.signers.len() != parsed_def.signatures
}

fn obtain_definition_bytes<'a>(
    kind_path: &str,
    schema_ref: &str,
    base_defs: &'a BaseDefinitions,
    opts: &'a VerifyOptions,
    valid_blobs: &'a BTreeMap<String, Vec<u8>>,
    suite: Suite,
) -> Option<&'a [u8]> {
    let hash_alg = suite.hash_alg();
    if !is_bytes_ref_for(schema_ref, hash_alg) {
        return None;
    }
    if is_reserved_base_namespace(kind_path) {
        if base_ref_for_kind(kind_path, suite) != Some(schema_ref) {
            return None;
        }
        if suite.is_cnsa2_v1() {
            return DEFAULT_BASE_DEFINITIONS.get_bytes(schema_ref);
        }
        // Opt-in `legacy-v2-sha256`: `schema_ref` already matches the frozen SHA-256 digest in
        // `LEGACY_BASE_REFS`; obtain the hash-verified bytes from `base_defs`, `installed_definitions`,
        // or `valid_blobs`.
        if let Some(b) = base_defs.get_bytes(schema_ref) {
            return Some(b);
        }
        if let Some(b) = opts.installed_definitions.get(schema_ref)
            && bytes_ref_for(b, hash_alg) == schema_ref
        {
            return Some(b.as_slice());
        }
        if let Some(b) = valid_blobs.get(schema_ref)
            && bytes_ref_for(b, hash_alg) == schema_ref
        {
            return Some(b.as_slice());
        }
        return None;
    }
    if let Some(b) = opts.installed_definitions.get(schema_ref)
        && bytes_ref_for(b, hash_alg) == schema_ref
    {
        return Some(b.as_slice());
    }
    if let Some(b) = valid_blobs.get(schema_ref)
        && bytes_ref_for(b, hash_alg) == schema_ref
    {
        return Some(b.as_slice());
    }
    None
}

fn key_obj_derives_id(body: &Value, field: &str, expected_kid: &str, suite: Suite) -> bool {
    let Some(obj) = body.get(field).and_then(Value::as_object) else {
        return false;
    };
    let (Some(alg), Some(b64)) = (
        obj.get("algorithm").and_then(Value::as_str),
        obj.get("bytes").and_then(Value::as_str),
    ) else {
        return false;
    };
    let Some(raw) = decode_strict_base64(b64) else {
        return false;
    };
    compute_keyid_for_suite(alg, &raw, suite).as_deref() == Some(expected_kid)
}

/// Code-level required signature count for the 11 interpreted core Provenance v2 kinds,
/// enforced independently of any carried definition document.
fn core_sig_count_ok(rec: &OpenedRecord, kind_path: &str, suite: Suite) -> bool {
    let n = rec.signers.len();
    match kind_path {
        "provenance.r5e.io/v2/ChainStarted"
        | "provenance.r5e.io/v2/RootsChanged"
        | "provenance.r5e.io/v2/EpochSeal"
        | "provenance.r5e.io/v2/Checkpoint"
        | "provenance.r5e.io/v2/DefinitionPublished" => n == 1,
        "provenance.r5e.io/v2/Deployment"
        | "provenance.r5e.io/v2/RootChangeApproval"
        | "provenance.r5e.io/v2/Succession"
        | "provenance.r5e.io/v2/Badge" => n == 2,
        "provenance.r5e.io/v2/Endorsement" => {
            let has_parent = rec
                .payload
                .get("body")
                .and_then(Value::as_object)
                .is_some_and(|b| b.contains_key("parent"));
            if has_parent || !suite.is_cnsa2_v1() {
                n == 1
            } else {
                (1..=16).contains(&n)
            }
        }
        "provenance.r5e.io/v2/Revocation" => {
            if suite.is_cnsa2_v1() {
                (1..=16).contains(&n)
            } else {
                n == 1
            }
        }
        _ => true,
    }
}

/// Code-level envelope signer position & key-derivation bindings for the 11 interpreted core
/// Provenance v2 kinds, enforced independently of any definition document.
fn core_signer_bindings_hold(rec: &OpenedRecord, kind_path: &str, suite: Suite) -> bool {
    let Some(issuer) = rec.payload.get("issuer").and_then(Value::as_str) else {
        return false;
    };
    if rec.signers.first().map(String::as_str) != Some(issuer) {
        return false;
    }
    let body = &rec.payload["body"];
    match kind_path {
        "provenance.r5e.io/v2/ChainStarted" => {
            body.get("bootstrap").and_then(Value::as_str) == Some(rec.signers[0].as_str())
                && key_obj_derives_id(body, "bootstrapKey", &rec.signers[0], suite)
        }
        "provenance.r5e.io/v2/Deployment" => {
            rec.signers.len() >= 2
                && body.get("bootstrap").and_then(Value::as_str) == Some(rec.signers[0].as_str())
                && body.get("claimedBy").and_then(Value::as_str) == Some(rec.signers[1].as_str())
        }
        "provenance.r5e.io/v2/RootsChanged" => {
            body.get("signer").and_then(Value::as_str) == Some(rec.signers[0].as_str())
                && key_obj_derives_id(body, "signerKey", &rec.signers[0], suite)
        }
        "provenance.r5e.io/v2/RootChangeApproval" => {
            rec.signers.len() >= 2
                && body.get("root").and_then(Value::as_str) == Some(rec.signers[0].as_str())
                && body.get("custodianKey").and_then(Value::as_str) == Some(rec.signers[1].as_str())
                && key_obj_derives_id(body, "custodianPublicKey", &rec.signers[1], suite)
        }
        "provenance.r5e.io/v2/Succession" => {
            rec.signers.len() >= 2
                && body.get("predecessor").and_then(Value::as_str) == Some(rec.signers[0].as_str())
                && body.get("successor").and_then(Value::as_str) == Some(rec.signers[1].as_str())
                && key_obj_derives_id(body, "successorKey", &rec.signers[1], suite)
        }
        "provenance.r5e.io/v2/Badge" => {
            rec.signers.len() >= 2
                && body.get("subject").and_then(Value::as_str) == Some(rec.signers[1].as_str())
                && key_obj_derives_id(body, "subjectKey", &rec.signers[1], suite)
        }
        _ => true,
    }
}

fn check_record_body(
    rec: &OpenedRecord,
    base_defs: &BaseDefinitions,
    opts: &VerifyOptions,
    valid_blobs: &BTreeMap<String, Vec<u8>>,
    suite: Suite,
) -> Finding {
    // 1. Validate against `schemas/evidence-envelope.schema.json` (suite hash enforced).
    if !validate_wire_schema_for_suite(WireSchemaKind::EvidenceEnvelope, &rec.payload, Some(suite))
    {
        return Finding::new(
            2,
            &rec.rec_ref,
            "body",
            "failed",
            "envelope_does_not_match_schema",
            None,
        );
    }

    // 2. If `causes` is present, sorted by byte order and no duplicates.
    if let Some(causes_val) = rec.payload.get("causes") {
        let Some(causes_arr) = causes_val.as_array() else {
            return Finding::new(
                2,
                &rec.rec_ref,
                "body",
                "failed",
                "causes_not_sorted_and_unique",
                None,
            );
        };
        let mut prev_cause: Option<&[u8]> = None;
        for c in causes_arr {
            let Some(cs) = c.as_str() else {
                return Finding::new(
                    2,
                    &rec.rec_ref,
                    "body",
                    "failed",
                    "causes_not_sorted_and_unique",
                    None,
                );
            };
            if let Some(prev) = prev_cause
                && prev >= cs.as_bytes()
            {
                return Finding::new(
                    2,
                    &rec.rec_ref,
                    "body",
                    "failed",
                    "causes_not_sorted_and_unique",
                    None,
                );
            }
            prev_cause = Some(cs.as_bytes());
        }
    }

    // 3. Body against its definition (§6.2).
    let Some(schema_ref) = rec.payload.get("schemaRef").and_then(Value::as_str) else {
        return Finding::new(
            2,
            &rec.rec_ref,
            "body",
            "failed",
            "envelope_does_not_match_schema",
            None,
        );
    };
    let Some(kind_path) = rec.kind_path() else {
        return Finding::new(
            2,
            &rec.rec_ref,
            "body",
            "failed",
            "envelope_does_not_match_schema",
            None,
        );
    };

    // Core (`core.r5e.io/*`) and Provenance (`provenance.r5e.io/*`) definitions are frozen and
    // pinned per suite; no bundle blob, installed file, or trusted publisher may redefine them.
    if is_reserved_base_namespace(&kind_path)
        && base_ref_for_kind(&kind_path, suite) != Some(schema_ref)
    {
        return Finding::new(
            2,
            &rec.rec_ref,
            "body",
            "failed",
            "core_definition_mismatch",
            Some(schema_ref.to_string()),
        );
    }

    let Some(def_bytes) =
        obtain_definition_bytes(&kind_path, schema_ref, base_defs, opts, valid_blobs, suite)
    else {
        return Finding::new(
            2,
            &rec.rec_ref,
            "body",
            "incomplete",
            "definition_not_available",
            Some(schema_ref.to_string()),
        );
    };

    let Some(parsed_def) = ParsedDefinition::parse(def_bytes) else {
        return Finding::new(
            2,
            &rec.rec_ref,
            "body",
            "incomplete",
            "definition_not_available",
            Some(schema_ref.to_string()),
        );
    };

    if parsed_def.kind != kind_path {
        return Finding::new(
            2,
            &rec.rec_ref,
            "body",
            "failed",
            "definition_is_for_another_kind",
            None,
        );
    }

    // §6.2 step 4 / A12 §4.2 + Core 11 code-level signature count enforcement.
    let allows_quorum_multi_sig = suite.is_cnsa2_v1()
        && ((kind_path == "provenance.r5e.io/v2/Endorsement"
            && rec
                .payload
                .get("body")
                .and_then(Value::as_object)
                .is_some_and(|b| !b.contains_key("parent")))
            || kind_path == "provenance.r5e.io/v2/Revocation");
    let sig_count_ok = if allows_quorum_multi_sig {
        (1..=16).contains(&rec.signers.len())
    } else {
        rec.signers.len() == parsed_def.signatures
    };
    if !sig_count_ok || !core_sig_count_ok(rec, &kind_path, suite) {
        return Finding::new(
            2,
            &rec.rec_ref,
            "body",
            "failed",
            "signature_count_differs_from_definition",
            None,
        );
    }

    if !parsed_def.validate_body_for_suite(&rec.payload["body"], &rec.signers, suite)
        || !core_signer_bindings_hold(rec, &kind_path, suite)
    {
        return Finding::new(
            2,
            &rec.rec_ref,
            "body",
            "failed",
            "body_does_not_match_definition",
            None,
        );
    }

    // 4. `SessionOpened` / `SessionClosed` session equality.
    let bare_kind = rec.payload["kind"]
        .as_str()
        .expect("evidence-envelope schema");
    if (bare_kind == "SessionOpened" || bare_kind == "SessionClosed")
        && let (Some(env_session), Some(body_session)) = (
            rec.payload.get("session"),
            rec.payload["body"].get("session"),
        )
        && env_session != body_session
    {
        return Finding::new(
            2,
            &rec.rec_ref,
            "body",
            "failed",
            "session_differs_from_body",
            None,
        );
    }

    // 5. A12 §4.1 role-based algorithm check on non-root body key fields (`ml-dsa-87` only).
    if suite.is_cnsa2_v1() && body_violates_non_root_algorithm(&kind_path, &rec.payload["body"]) {
        return Finding::new(
            2,
            &rec.rec_ref,
            "body",
            "failed",
            "algorithm_not_allowed_for_role",
            None,
        );
    }

    Finding::new(2, &rec.rec_ref, "body", "ok", "ok", Some(kind_path))
}

fn check_record_publication(
    rec: &OpenedRecord,
    published_statements: &[PublishedStatement],
    publisher_trust: &PublisherTrust,
    r5e_endorsers: &BTreeSet<String>,
) -> Finding {
    let kind_path = rec.kind_path().unwrap_or_default();
    if kind_path == "provenance.r5e.io/v2/DefinitionPublished" {
        let issuer = &rec.signers[0];
        let believed_for_all_listed = r5e_endorsers.contains(issuer)
            || (publisher_trust.contains_publisher(issuer)
                && rec
                    .payload
                    .get("body")
                    .and_then(|b| b.get("definitions"))
                    .and_then(Value::as_array)
                    .is_none_or(|defs| {
                        defs.iter().all(|item| {
                            item.get("kind")
                                .and_then(Value::as_str)
                                .is_none_or(|k| publisher_trust.believes(issuer, k))
                        })
                    }));
        if !believed_for_all_listed {
            return Finding::new(
                2,
                &rec.rec_ref,
                "publication",
                "incomplete",
                "publisher_not_trusted",
                Some(rec.rec_ref.clone()),
            );
        }
    }

    let schema_ref_opt = rec
        .payload
        .get("schemaRef")
        .and_then(Value::as_str)
        .map(str::to_string);

    let stmts_for_kind: Vec<&PublishedStatement> = published_statements
        .iter()
        .filter(|s| s.kind_path == kind_path)
        .collect();

    if let Some(trusted_match) = stmts_for_kind.iter().find(|s| {
        publisher_trust.believes(&s.issuer, &kind_path)
            && schema_ref_opt.as_deref() == Some(s.definition_ref.as_str())
    }) {
        return Finding::new(
            2,
            &rec.rec_ref,
            "publication",
            "ok",
            "ok",
            Some(trusted_match.pub_ref.clone()),
        );
    }

    if let Some(first_trusted) = stmts_for_kind
        .iter()
        .find(|s| publisher_trust.believes(&s.issuer, &kind_path))
    {
        return Finding::new(
            2,
            &rec.rec_ref,
            "publication",
            "failed",
            "definition_differs_from_published",
            Some(first_trusted.pub_ref.clone()),
        );
    }

    if let Some(untrusted_match) = stmts_for_kind.iter().find(|s| {
        !publisher_trust.believes(&s.issuer, &kind_path)
            && schema_ref_opt.as_deref() == Some(s.definition_ref.as_str())
    }) {
        return Finding::new(
            2,
            &rec.rec_ref,
            "publication",
            "incomplete",
            "publisher_not_trusted",
            Some(untrusted_match.pub_ref.clone()),
        );
    }

    Finding::new(
        2,
        &rec.rec_ref,
        "publication",
        "incomplete",
        "publication_not_carried",
        schema_ref_opt,
    )
}

#[allow(clippy::too_many_arguments)]
fn check_record_profile(
    rec: &OpenedRecord,
    valid_blobs: &BTreeMap<String, Vec<u8>>,
    trusted_profiles: &BTreeSet<String>,
    emit_profile_authority: bool,
    body_ok: bool,
    def_auth: DefAuthStatus,
    suite: Suite,
    findings: &mut Vec<Finding>,
) -> (bool, bool) {
    let profile_ref_opt = rec.payload.get("profileRef").and_then(Value::as_str);
    let Some(profile_bytes) = profile_ref_opt.and_then(|pr| valid_blobs.get(pr)) else {
        findings.push(Finding::new(
            2,
            &rec.rec_ref,
            "profile_bounds",
            "incomplete",
            "profile_not_available",
            profile_ref_opt.map(str::to_string),
        ));
        return (false, false);
    };

    let pref_str = profile_ref_opt.unwrap().to_string();
    let Some(prof_val) = parse_canonical_json(profile_bytes).filter(|pv| {
        pv.is_object()
            && validate_wire_schema_for_suite(WireSchemaKind::CaptureProfile, pv, Some(suite))
    }) else {
        findings.push(Finding::new(
            2,
            &rec.rec_ref,
            "profile_bounds",
            "failed",
            "unreadable_profile",
            Some(pref_str),
        ));
        return (false, false);
    };

    let kind_path = rec.kind_path().unwrap_or_default();
    let schema_ref = rec.payload.get("schemaRef").and_then(Value::as_str);
    let rec_stream = rec.payload.get("stream").and_then(Value::as_str);
    let rec_actor = rec.payload.get("actor").and_then(Value::as_str);
    let rec_issuer = rec.signers[0].as_str();

    let policy_required = prof_val["policyRequiredKinds"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(kind_path.as_str())));

    let bounds_finding = if schema_ref.is_none()
        || prof_val["schemas"].get(&kind_path).and_then(Value::as_str) != schema_ref
    {
        Finding::new(
            2,
            &rec.rec_ref,
            "profile_bounds",
            "failed",
            "kind_not_in_profile",
            Some(pref_str.clone()),
        )
    } else if !has_matching_issuer_binding(
        &prof_val["authority"]["bindings"],
        rec_stream,
        rec_actor,
        rec_issuer,
    ) {
        Finding::new(
            2,
            &rec.rec_ref,
            "profile_bounds",
            "failed",
            "issuer_not_bound",
            Some(pref_str.clone()),
        )
    } else if policy_required
        && !rec
            .payload
            .get("body")
            .and_then(|b| b.get("policy"))
            .is_some_and(Value::is_object)
    {
        Finding::new(
            2,
            &rec.rec_ref,
            "profile_bounds",
            "failed",
            "policy_required",
            Some(pref_str.clone()),
        )
    } else {
        Finding::new(
            2,
            &rec.rec_ref,
            "profile_bounds",
            "ok",
            "ok",
            Some(pref_str.clone()),
        )
    };
    let bounds_ok = bounds_finding.result == "ok";
    findings.push(bounds_finding);

    let mut prof_auth_ok = false;
    if emit_profile_authority {
        if def_auth == DefAuthStatus::CoreMismatch {
            findings.push(Finding::new(
                2,
                &rec.rec_ref,
                "authority",
                "failed",
                "core_definition_mismatch",
                schema_ref.map(str::to_string),
            ));
        } else if body_ok && rec.all_sigs_ok && def_auth != DefAuthStatus::Authenticated {
            let res = if def_auth == DefAuthStatus::Failed {
                "failed"
            } else {
                "incomplete"
            };
            findings.push(Finding::new(
                2,
                &rec.rec_ref,
                "authority",
                res,
                "unauthenticated_definition",
                schema_ref.map(str::to_string),
            ));
        } else if trusted_profiles.contains(&pref_str) {
            prof_auth_ok = true;
            findings.push(Finding::new(
                2,
                &rec.rec_ref,
                "authority",
                "ok",
                "ok",
                Some(pref_str),
            ));
        } else {
            findings.push(Finding::new(
                2,
                &rec.rec_ref,
                "authority",
                "incomplete",
                "profile_not_trusted",
                Some(pref_str),
            ));
        }
    }
    (bounds_ok, prof_auth_ok)
}

fn check_seal_epoch(
    seal_rec: &OpenedRecord,
    valid_blobs: &BTreeMap<String, Vec<u8>>,
    opened_records: &[OpenedRecord],
    opened_by_ref: &BTreeMap<String, usize>,
    suite: Suite,
) -> (Finding, Option<Vec<String>>) {
    let hash_alg = suite.hash_alg();
    let seal_ref = &seal_rec.rec_ref;
    let seal_body = seal_rec.payload.get("body").unwrap_or(&json!(null));
    let manifest_ref_opt = seal_body.get("manifestRef").and_then(Value::as_str);

    let Some(manifest_bytes) = manifest_ref_opt.and_then(|mr| valid_blobs.get(mr)) else {
        return (
            Finding::new(
                3,
                seal_ref,
                "epoch",
                "incomplete",
                "manifest_not_carried",
                manifest_ref_opt.map(str::to_string),
            ),
            None,
        );
    };

    let mref_str = manifest_ref_opt.unwrap().to_string();
    let Some(manifest_val) = parse_canonical_json(manifest_bytes).filter(|mv| {
        validate_wire_schema_for_suite(WireSchemaKind::EpochManifest, mv, Some(suite))
    }) else {
        return (
            Finding::new(
                3,
                seal_ref,
                "epoch",
                "failed",
                "unreadable_manifest",
                Some(mref_str),
            ),
            None,
        );
    };

    let events_arr = manifest_val["events"]
        .as_array()
        .expect("epoch-manifest schema");
    if events_arr
        .iter()
        .any(|ev| ev.as_str().is_none_or(|er| !opened_by_ref.contains_key(er)))
    {
        return (
            Finding::new(
                3,
                seal_ref,
                "epoch",
                "incomplete",
                "not_every_covered_record_is_carried",
                None,
            ),
            None,
        );
    }

    if manifest_val.get("format").and_then(Value::as_str) != Some("r5e.provenance-epoch/v2") {
        return (
            Finding::new(
                3,
                seal_ref,
                "epoch",
                "failed",
                "epoch_manifest_format",
                None,
            ),
            None,
        );
    }

    let manifest_hash_matches = encode_canonical_json(&manifest_val)
        .is_some_and(|enc| bytes_ref_for(enc.as_bytes(), hash_alg) == mref_str);
    if !manifest_hash_matches {
        return (
            Finding::new(3, seal_ref, "epoch", "failed", "epoch_manifest_ref", None),
            None,
        );
    }

    let first_seq_opt = seal_body.get("firstSeq").and_then(parse_v2_integer);
    let last_seq_opt = seal_body.get("lastSeq").and_then(parse_v2_integer);
    let (Some(first_seq), Some(last_seq)) = (first_seq_opt, last_seq_opt) else {
        return (
            Finding::new(3, seal_ref, "epoch", "failed", "epoch_range_length", None),
            None,
        );
    };
    if (last_seq as i128) - (first_seq as i128) + 1 != (events_arr.len() as i128) {
        return (
            Finding::new(3, seal_ref, "epoch", "failed", "epoch_range_length", None),
            None,
        );
    }

    let mut leaf_digests: Vec<DigestBytes> = Vec::with_capacity(events_arr.len());
    for ev in events_arr {
        let er = ev.as_str().expect("epoch-manifest schema");
        let Some(d) = DigestBytes::parse_ref_digest(er, "evidence", hash_alg) else {
            return (
                Finding::new(3, seal_ref, "epoch", "failed", "epoch_root", None),
                None,
            );
        };
        leaf_digests.push(d);
    }
    let computed_root = merkle_root_for(hash_alg, &leaf_digests).to_tagged();
    if seal_body.get("root").and_then(Value::as_str) != Some(computed_root.as_str()) {
        return (
            Finding::new(3, seal_ref, "epoch", "failed", "epoch_root", None),
            None,
        );
    }

    let sealed_stream = seal_body.get("stream").and_then(Value::as_str);
    let mut covered_events: Vec<String> = Vec::with_capacity(events_arr.len());
    for (idx, ev) in events_arr.iter().enumerate() {
        let er = ev.as_str().expect("epoch-manifest schema");
        let cov = &opened_records[opened_by_ref[er]];

        if sealed_stream.is_none()
            || cov.payload.get("stream").and_then(Value::as_str) != sealed_stream
        {
            return (
                Finding::new(3, seal_ref, "epoch", "failed", "epoch_stream", None),
                None,
            );
        }

        let expected_seq = (first_seq as i128) + (idx as i128);
        if cov
            .payload
            .get("seq")
            .and_then(parse_v2_integer)
            .map(|s| s as i128)
            != Some(expected_seq)
        {
            return (
                Finding::new(3, seal_ref, "epoch", "failed", "epoch_sequence", None),
                None,
            );
        }

        if idx == 0 {
            if first_seq == 1 && !cov.payload.get("previous").is_some_and(Value::is_null) {
                return (
                    Finding::new(3, seal_ref, "epoch", "failed", "epoch_previous", None),
                    None,
                );
            }
        } else {
            let prev_ref = events_arr[idx - 1].as_str().expect("epoch-manifest schema");
            if cov.payload.get("previous").and_then(Value::as_str) != Some(prev_ref) {
                return (
                    Finding::new(3, seal_ref, "epoch", "failed", "epoch_previous", None),
                    None,
                );
            }
        }
        covered_events.push(er.to_string());
    }

    (
        Finding::new(
            3,
            seal_ref,
            "epoch",
            "ok",
            "ok",
            Some(format!("seq:{first_seq}-{last_seq}")),
        ),
        Some(covered_events),
    )
}

fn check_seal_chain(
    seal_rec: &OpenedRecord,
    opened_records: &[OpenedRecord],
    opened_by_ref: &BTreeMap<String, usize>,
) -> Option<Finding> {
    let seal_ref = &seal_rec.rec_ref;
    let seal_body = seal_rec.payload.get("body").unwrap_or(&json!(null));
    let first_seq = seal_body.get("firstSeq").and_then(parse_v2_integer)?;
    let prev_val = seal_body.get("previousSeal").filter(|v| !v.is_null());

    if first_seq == 1 {
        if prev_val.is_some() {
            return Some(Finding::new(
                3,
                seal_ref,
                "seal_chain",
                "failed",
                "first_seal_names_a_predecessor",
                None,
            ));
        }
        return None;
    }

    if first_seq > 1 {
        let Some(prev_v) = prev_val else {
            return Some(Finding::new(
                3,
                seal_ref,
                "seal_chain",
                "failed",
                "seal_predecessor_missing",
                None,
            ));
        };
        let prev_ref = prev_v.as_str()?;
        let &prev_idx = opened_by_ref.get(prev_ref)?;
        let prev_rec = &opened_records[prev_idx];
        let prev_body = prev_rec.payload.get("body").unwrap_or(&json!(null));
        let cur_stream = seal_body.get("stream").and_then(Value::as_str);
        let prev_stream = prev_body.get("stream").and_then(Value::as_str);
        let prev_last_seq = prev_body.get("lastSeq").and_then(parse_v2_integer);

        let adjoins = prev_rec.kind_path().as_deref() == Some("provenance.r5e.io/v2/EpochSeal")
            && cur_stream.is_some()
            && cur_stream == prev_stream
            && prev_last_seq == Some(first_seq - 1);

        if adjoins {
            return Some(Finding::new(
                3,
                seal_ref,
                "seal_chain",
                "ok",
                "ok",
                Some(prev_ref.to_string()),
            ));
        } else {
            return Some(Finding::new(
                3,
                seal_ref,
                "seal_chain",
                "failed",
                "seal_predecessor_does_not_adjoin",
                Some(prev_ref.to_string()),
            ));
        }
    }

    None
}
