//! Language packs and scrub walk for pattern-based detectors.
//!
//! Universal detectors (secrets first) always run. Locale packs add national
//! IDs / phones / street addresses / NL and UK postcodes. Counts always include every
//! [`PiiType`] key (0 when unused). `person` stays 0 until key-aware masking
//! lands (issue #52); in-process NER is out of scope for this crate.
//!
//! MCP binary content is left unscrubbed (foro-pii `binaryKey` parity): on an
//! object with `type` of `image` or `audio` and a string `data`, that `data`
//! field is passed through; on an object with string `uri` and string `blob`,
//! `blob` is passed through. Sibling string fields are still scrubbed. Matched
//! by shape, not key alone. Binary leaves are excluded from the
//! `MAX_SCRUB_BYTES` string-leaf sum.

use crate::detectors::{detectors_for, PiiCategory};
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashSet};
use std::rc::Rc;
use thiserror::Error;

pub const MAX_SCRUB_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_DEPTH: usize = 200;

pub const PII_TYPES: &[&str] = &[
    "email",
    "iban",
    "credit_card",
    "bic",
    "mac",
    "imei",
    "ip",
    "location",
    "bsn",
    "ssn",
    "tax_id",
    "vat_id",
    "passport",
    "phone",
    "person",
    "address",
    "license_plate",
    "date_of_birth",
    "secret",
];

pub type PiiType = &'static str;
pub type PiiCounts = BTreeMap<String, u32>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LanguageCode {
    En,
    Nl,
    De,
}

impl LanguageCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Nl => "nl",
            Self::De => "de",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.to_ascii_lowercase().as_str() {
            "en" => Ok(Self::En),
            "nl" => Ok(Self::Nl),
            "de" => Ok(Self::De),
            _ => Err(format!(
                "unknown language {raw:?}; supported: [\"de\", \"en\", \"nl\"]"
            )),
        }
    }
}

pub const DEFAULT_LANGUAGES: &[LanguageCode] = &[LanguageCode::En, LanguageCode::Nl];

#[derive(Debug, Error)]
pub enum PiiScrubError {
    #[error("{0}")]
    Message(String),
}

impl PiiScrubError {
    pub fn new(message: impl Into<String>) -> Self {
        Self::Message(message.into())
    }
}

#[derive(Debug, Clone)]
pub struct ScrubResult {
    pub text: String,
    pub found: bool,
    pub counts: PiiCounts,
}

pub fn empty_pii_counts() -> PiiCounts {
    PII_TYPES.iter().map(|t| ((*t).to_string(), 0u32)).collect()
}

pub fn total_pii_count(counts: &PiiCounts) -> u32 {
    PII_TYPES
        .iter()
        .map(|t| counts.get(*t).copied().unwrap_or(0))
        .sum()
}

/// Normalize language list. `None` → default `en`+`nl`; empty → no locale packs.
pub fn normalize_languages(
    languages: Option<&[String]>,
) -> Result<Vec<LanguageCode>, PiiScrubError> {
    match languages {
        None => Ok(DEFAULT_LANGUAGES.to_vec()),
        Some(list) if list.is_empty() => Ok(Vec::new()),
        Some(list) => {
            let mut out = Vec::new();
            let mut seen = Vec::new();
            for raw in list {
                let code = LanguageCode::parse(raw).map_err(PiiScrubError::new)?;
                if !seen.contains(&code) {
                    seen.push(code);
                    out.push(code);
                }
            }
            Ok(out)
        }
    }
}

/// Per-call scrub options. `Default` is today's behaviour: default
/// languages, every type, nothing allowed.
///
/// `types`: `None` masks every [`PII_TYPES`] entry, `Some(vec![])` masks
/// nothing; names are lower-cased and de-duplicated. `allow`: literal values
/// never masked, compared lower-cased and exactly against the detected span;
/// never applies to `secret`. A type not in `types` or an allowed value is
/// *protected*: left in place, not counted, and still shielded from every
/// later detector.
#[derive(Debug, Clone, Default)]
pub struct ScrubOptions {
    pub languages: Option<Vec<String>>,
    pub types: Option<Vec<String>>,
    pub allow: Vec<String>,
}

/// Normalized `types` / `allow`; `None` when neither option is set.
#[derive(Debug)]
struct Filter {
    types: Option<Vec<&'static str>>,
    allow: HashSet<String>,
}

fn normalize_filter(opts: &ScrubOptions) -> Result<Option<Rc<Filter>>, PiiScrubError> {
    if opts.types.is_none() && opts.allow.is_empty() {
        return Ok(None);
    }
    let types = match &opts.types {
        None => None,
        Some(list) => {
            let mut out: Vec<&'static str> = Vec::new();
            for raw in list {
                let lower = raw.to_lowercase();
                let Some(t) = PII_TYPES.iter().copied().find(|t| *t == lower) else {
                    let mut supported = PII_TYPES.to_vec();
                    supported.sort_unstable();
                    let supported: Vec<String> =
                        supported.iter().map(|t| format!("'{t}'")).collect();
                    return Err(PiiScrubError::new(format!(
                        "unknown type '{raw}'; supported: [{}]",
                        supported.join(", ")
                    )));
                };
                if !out.contains(&t) {
                    out.push(t);
                }
            }
            Some(out)
        }
    };
    let allow = opts.allow.iter().map(|v| v.to_lowercase()).collect();
    Ok(Some(Rc::new(Filter { types, allow })))
}

const PUA_START: u32 = 0xE000;
const PUA_LEN: usize = 0xF8FF - 0xE000 + 1;

fn pua_index(c: char) -> Option<usize> {
    (c as u32)
        .checked_sub(PUA_START)
        .map(|i| i as usize)
        .filter(|&i| i < PUA_LEN)
}

fn pua_char(i: usize) -> char {
    char::from_u32(PUA_START + i as u32).expect("private-use code point")
}

/// State for one `scrub_text` call with options set. `sentinel` is the first
/// private-use code point absent from the input (`None`: all are used, which
/// errors only once something is protected).
struct CallCtx {
    filter: Rc<Filter>,
    sentinel: Option<char>,
    stash: Vec<String>,
    failed: Option<&'static str>,
}

thread_local! {
    static CTX: RefCell<Option<CallCtx>> = const { RefCell::new(None) };
}

/// Clears [`CTX`] on drop so no state outlives its call, even on a panic.
struct CtxGuard;

impl Drop for CtxGuard {
    fn drop(&mut self) {
        CTX.with(|c| c.borrow_mut().take());
    }
}

/// Write `placeholder` for a detected `value`, or a protecting token.
///
/// Returns `(replacement, masked)`; callers count the hit only when
/// `masked`. Outside a call with options this is `(placeholder, true)`. A
/// protected value becomes `S + c1 + c2` (stash index `i` as
/// `U+E000 + i / 6400`, `U+E000 + i % 6400`), restored after all detectors ran.
pub(crate) fn emit<'a>(placeholder: &'a str, value: &str) -> (Cow<'a, str>, bool) {
    CTX.with(|c| {
        let mut slot = c.borrow_mut();
        let Some(ctx) = slot.as_mut() else {
            return (Cow::Borrowed(placeholder), true);
        };
        let kind = placeholder
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        let disabled = ctx
            .filter
            .types
            .as_ref()
            .is_some_and(|t| !t.contains(&kind.as_str()));
        let allowed = kind != "secret" && ctx.filter.allow.contains(&value.to_lowercase());
        if !(disabled || allowed) {
            return (Cow::Borrowed(placeholder), true);
        }
        let i = ctx.stash.len();
        let Some(sentinel) = ctx.sentinel else {
            ctx.failed = Some("no unused private-use character to protect a value with");
            return (Cow::Borrowed(placeholder), true);
        };
        if i >= PUA_LEN * PUA_LEN {
            ctx.failed = Some("too many protected values in one string");
            return (Cow::Borrowed(placeholder), true);
        }
        ctx.stash.push(value.to_owned());
        let token: String = [sentinel, pua_char(i / PUA_LEN), pua_char(i % PUA_LEN)]
            .into_iter()
            .collect();
        (Cow::Owned(token), false)
    })
}

fn free_sentinel(text: &str) -> Option<char> {
    let mut used = vec![false; PUA_LEN];
    for i in text.chars().filter_map(pua_index) {
        used[i] = true;
    }
    used.iter().position(|u| !u).map(pua_char)
}

fn restore(text: &str, sentinel: char, stash: &[String]) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut k = 0;
    while k < chars.len() {
        if chars[k] == sentinel && k + 2 < chars.len() {
            if let (Some(hi), Some(lo)) = (pua_index(chars[k + 1]), pua_index(chars[k + 2])) {
                if let Some(orig) = stash.get(hi * PUA_LEN + lo) {
                    out.push_str(orig);
                    k += 3;
                    continue;
                }
            }
        }
        out.push(chars[k]);
        k += 1;
    }
    out
}

fn bump_count(counts: &mut PiiCounts, cat: PiiCategory, n: u32) {
    if n == 0 {
        return;
    }
    // Keys are pre-seeded by [`empty_pii_counts`]; avoid re-allocating the key.
    if let Some(slot) = counts.get_mut(cat.as_str()) {
        *slot += n;
    }
}

/// Mask pattern-detectable PII in a string using an already-normalized language pack.
pub fn scrub_text_langs(
    text: &str,
    langs: &[LanguageCode],
    check_size: bool,
) -> Result<ScrubResult, PiiScrubError> {
    scrub_text_filtered(text, langs, None, check_size)
}

fn scrub_text_filtered(
    text: &str,
    langs: &[LanguageCode],
    filter: Option<&Rc<Filter>>,
    check_size: bool,
) -> Result<ScrubResult, PiiScrubError> {
    if check_size && text.len() > MAX_SCRUB_BYTES {
        return Err(PiiScrubError::new(format!(
            "scrub input exceeds the {MAX_SCRUB_BYTES}-byte size cap"
        )));
    }
    let Some(filter) = filter else {
        return Ok(run_detectors(text, langs));
    };
    let sentinel = free_sentinel(text);
    let _guard = CtxGuard;
    CTX.with(|c| {
        *c.borrow_mut() = Some(CallCtx {
            filter: Rc::clone(filter),
            sentinel,
            stash: Vec::new(),
            failed: None,
        })
    });
    let mut result = run_detectors(text, langs);
    let ctx = CTX.with(|c| c.borrow_mut().take()).expect("scrub context");
    if let Some(msg) = ctx.failed {
        return Err(PiiScrubError::new(msg));
    }
    if let (Some(s), false) = (ctx.sentinel, ctx.stash.is_empty()) {
        result.text = restore(&result.text, s, &ctx.stash);
    }
    Ok(result)
}

fn run_detectors(text: &str, langs: &[LanguageCode]) -> ScrubResult {
    let mut counts = empty_pii_counts();
    let mut out: Cow<'_, str> = Cow::Borrowed(text);
    for detector in detectors_for(langs) {
        let (next, n) = (detector.scrub)(out.as_ref());
        bump_count(&mut counts, detector.category, n);
        if let Some(s) = next {
            out = Cow::Owned(s);
        }
    }
    ScrubResult {
        found: total_pii_count(&counts) > 0,
        text: out.into_owned(),
        counts,
    }
}

/// Mask pattern-detectable PII in a string.
pub fn scrub_text(
    text: &str,
    languages: Option<&[String]>,
    check_size: bool,
) -> Result<ScrubResult, PiiScrubError> {
    let langs = normalize_languages(languages)?;
    scrub_text_langs(text, &langs, check_size)
}

/// Mask pattern-detectable PII in a string with [`ScrubOptions`].
pub fn scrub_text_with(
    text: &str,
    opts: &ScrubOptions,
    check_size: bool,
) -> Result<ScrubResult, PiiScrubError> {
    let langs = normalize_languages(opts.languages.as_deref())?;
    let filter = normalize_filter(opts)?;
    scrub_text_filtered(text, &langs, filter.as_ref(), check_size)
}

#[cfg(feature = "payload")]
mod payload {
    use super::*;
    use serde_json::Value;

    /// Return the MCP binary field to leave unscrubbed, or `None`.
    ///
    /// Matching foro-pii: `data` when `type` is `image` or `audio` and `data`
    /// is a string; `blob` when both `uri` and `blob` are strings.
    fn binary_key(map: &serde_json::Map<String, Value>) -> Option<&'static str> {
        let is_media = matches!(
            map.get("type").and_then(Value::as_str),
            Some("image") | Some("audio")
        );
        if is_media && map.get("data").map(Value::is_string).unwrap_or(false) {
            return Some("data");
        }
        if map.get("uri").map(Value::is_string).unwrap_or(false)
            && map.get("blob").map(Value::is_string).unwrap_or(false)
        {
            return Some("blob");
        }
        None
    }

    fn payload_string_bytes(value: &Value, depth: usize) -> Result<usize, PiiScrubError> {
        if depth > MAX_DEPTH {
            return Err(PiiScrubError::new(format!(
                "payload nests past the {MAX_DEPTH}-level scrub limit"
            )));
        }
        match value {
            Value::String(s) => Ok(s.len()),
            Value::Array(items) => {
                let mut total = 0usize;
                for item in items {
                    total += payload_string_bytes(item, depth + 1)?;
                }
                Ok(total)
            }
            Value::Object(map) => {
                let skip = binary_key(map);
                let mut total = 0usize;
                for (key, item) in map {
                    if skip == Some(key.as_str()) {
                        continue;
                    }
                    total += payload_string_bytes(item, depth + 1)?;
                }
                Ok(total)
            }
            _ => Ok(0),
        }
    }

    fn scrub_walk(
        value: Value,
        counts: &mut PiiCounts,
        depth: usize,
        langs: &[LanguageCode],
        filter: Option<&Rc<Filter>>,
    ) -> Result<Value, PiiScrubError> {
        if depth > MAX_DEPTH {
            return Err(PiiScrubError::new(format!(
                "payload nests past the {MAX_DEPTH}-level scrub limit"
            )));
        }
        match value {
            Value::String(s) => {
                let result = scrub_text_filtered(&s, langs, filter, false)?;
                for t in PII_TYPES {
                    if let Some(slot) = counts.get_mut(*t) {
                        *slot += result.counts.get(*t).copied().unwrap_or(0);
                    }
                }
                Ok(Value::String(result.text))
            }
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(scrub_walk(item, counts, depth + 1, langs, filter)?);
                }
                Ok(Value::Array(out))
            }
            Value::Object(map) => {
                let skip = binary_key(&map).map(str::to_owned);
                let mut out = serde_json::Map::new();
                for (key, item) in map {
                    if skip.as_deref() == Some(key.as_str()) {
                        out.insert(key, item);
                    } else {
                        out.insert(key, scrub_walk(item, counts, depth + 1, langs, filter)?);
                    }
                }
                Ok(Value::Object(out))
            }
            other => Ok(other),
        }
    }

    #[derive(Debug, Clone)]
    pub struct PayloadScrubResult {
        pub payload: Value,
        pub found: bool,
        pub counts: PiiCounts,
    }

    /// Walk a JSON value and mask string leaves. MCP binary fields (`data` on
    /// image/audio, `blob` on resources) are left unchanged; see the module docs.
    pub fn scrub_payload(
        payload: Value,
        languages: Option<&[String]>,
    ) -> Result<PayloadScrubResult, PiiScrubError> {
        let opts = ScrubOptions {
            languages: languages.map(<[String]>::to_vec),
            ..ScrubOptions::default()
        };
        scrub_payload_with(payload, &opts)
    }

    /// [`scrub_payload`] with [`ScrubOptions`]; each string leaf is scrubbed
    /// on its own, as [`scrub_text_with`] would.
    pub fn scrub_payload_with(
        payload: Value,
        opts: &ScrubOptions,
    ) -> Result<PayloadScrubResult, PiiScrubError> {
        if payload_string_bytes(&payload, 0)? > MAX_SCRUB_BYTES {
            return Err(PiiScrubError::new(format!(
                "scrub input exceeds the {MAX_SCRUB_BYTES}-byte size cap"
            )));
        }
        let langs = normalize_languages(opts.languages.as_deref())?;
        let filter = normalize_filter(opts)?;
        let mut counts = empty_pii_counts();
        let scrubbed = scrub_walk(payload, &mut counts, 0, &langs, filter.as_ref())?;
        Ok(PayloadScrubResult {
            found: total_pii_count(&counts) > 0,
            payload: scrubbed,
            counts,
        })
    }
}

#[cfg(feature = "payload")]
pub use payload::{scrub_payload, scrub_payload_with, PayloadScrubResult};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_uk_nino_as_ssn_in_en_pack() {
        let en = [LanguageCode::En];
        for value in [
            "AB123456C",
            "AB 12 34 56 C",
            "ab 12 34 56 d",
            "jg103759a",
            "AB 12 34 56",
            "AB 123456 C",
            "AB123456 C",
            "AB 12 34 56C",
            "AB\u{a0}12\u{a0}34\u{a0}56\u{a0}C",
        ] {
            let r = scrub_text_langs(&format!("NINO {value} on file"), &en, true).unwrap();
            assert_eq!(r.text, "NINO [SSN] on file", "{value}");
            assert_eq!(r.counts["ssn"], 1);
        }
        let r = scrub_text_langs(r#"{"ni": "JG103759A"}"#, &en, true).unwrap();
        assert_eq!(r.text, r#"{"ni": "[SSN]"}"#);
        let r = scrub_text_langs("a,JG 10 37 59 A,b", &en, true).unwrap();
        assert_eq!(r.text, "a,[SSN],b");
        let nl = [LanguageCode::Nl];
        let r = scrub_text_langs("NINO AB123456C", &nl, true).unwrap();
        assert_eq!(r.counts["ssn"], 0);
        let r = scrub_text_langs("AB 12 34 56 Cat", &en, true).unwrap();
        assert_eq!(r.text, "[SSN] Cat");
        let r = scrub_text_langs("AB 12 34 56 C 7 days", &en, true).unwrap();
        assert_eq!(r.text, "[SSN] 7 days");
        let r = scrub_text_langs("nino=AB123456C", &en, true).unwrap();
        assert_eq!(r.text, "nino=[SSN]");
        let r = scrub_text_langs("NINO AB 12 34 56 C/JG 10 37 59 A", &en, true).unwrap();
        assert_eq!(r.text, "NINO [SSN]/[SSN]");
        let r = scrub_text_langs("AB 12 34 56 C-2024", &en, true).unwrap();
        assert_eq!(r.text, "[SSN]-2024");
        for (text, expected) in [
            ("GET /api/claimants/AB123456C HTTP/1.1", "GET /api/claimants/[SSN] HTTP/1.1"),
            ("https://x.gov.uk/ni/AB123456C", "https://x.gov.uk/ni/[SSN]"),
            ("NINO:AB123456C/2", "NINO:[SSN]/2"),
        ] {
            let r = scrub_text_langs(text, &en, true).unwrap();
            assert_eq!(r.text, expected, "{text}");
        }
        for value in [
            "QQ123456C",
            "QQ 12 34 56 C",
            "GB123456A",
            "ZZ 12 34 56 A",
            "DA123456A",
            "AO123456A",
            "AB123456E",
            "AB123456",
            "AB 123456",
            "ab 12 34 56",
            "meet at 10 15 20",
            "rose by 100000 a year",
            "at 123456 b",
            "AB 12 34 56 78",
            "xAB123456C",
            "AB123456Cx",
            "sku_AB123456C",
            "ORD-AB123456C",
            "AB123456C-2",
            "aGVsbG8AB123456Cd29ybGQ=",
            "AB123456C=",
        ] {
            let text = format!("ref {value}");
            let r = scrub_text_langs(&text, &en, true).unwrap();
            assert_eq!(r.text, text, "{value}");
        }
    }

    #[test]
    fn rejects_every_unissued_nino_prefix_and_masks_thin_space_forms() {
        let en = [LanguageCode::En];
        let mut bad: Vec<String> = "DFIQUV".chars().map(|c| format!("{c}A")).collect();
        bad.extend("DFIOQUV".chars().map(|c| format!("A{c}")));
        bad.extend(["BG", "GB", "KN", "NK", "NT", "TN", "ZZ"].map(String::from));
        for prefix in bad {
            let value = format!("{prefix}123456A");
            let r = scrub_text_langs(&value, &en, true).unwrap();
            assert_eq!(r.text, value, "{prefix}");
        }
        for value in [
            "AB\u{2009}12\u{2009}34\u{2009}56\u{2009}C",
            "AB\u{202f}12\u{202f}34\u{202f}56",
            "AB12 34 56 C",
        ] {
            let r = scrub_text_langs(value, &en, true).unwrap();
            assert_eq!(r.text, "[SSN]", "{value}");
        }
    }

    #[test]
    fn masks_grouped_nhs_numbers_as_ssn_in_en_pack() {
        let en = [LanguageCode::En];
        for value in ["943 476 5919", "943-476-5919", "943\u{a0}476\u{a0}5919"] {
            let r = scrub_text_langs(&format!("NHS {value} on file"), &en, true).unwrap();
            assert_eq!(r.text, "NHS [SSN] on file");
            assert_eq!(r.counts["ssn"], 1);
            assert_eq!(r.counts["phone"], 0);
        }
        let r = scrub_text_langs(r#"{"nhs": "943-476-5919"}"#, &en, true).unwrap();
        assert_eq!(r.text, r#"{"nhs": "[SSN]"}"#);
        for value in [
            "943 476 5918",
            "111 111 1111",
            "1-943-476-5919",
            "1 943 476 5919",
            "943-476 5919",
        ] {
            let r = scrub_text_langs(value, &en, true).unwrap();
            assert_eq!(r.text, "[PHONE]", "{value}");
            assert_eq!(r.counts["ssn"], 0, "{value}");
        }
        let r = scrub_text_langs("ts 9434765919", &en, true).unwrap();
        assert_eq!(r.text, "ts 9434765919");
        for (text, expected) in [
            ("943 476 5919 943 476 5919", "[SSN] [SSN]"),
            ("401-023-2137 401-023-2137", "[SSN] [SSN]"),
            ("Patient 2 943 476 5919", "Patient 2 [SSN]"),
            ("NHS 401 023 2137 2 visits", "NHS [SSN] 2 visits"),
            ("ward 11 943 476 5919", "ward 11 [SSN]"),
        ] {
            let r = scrub_text_langs(text, &en, true).unwrap();
            assert_eq!(r.text, expected, "{text}");
            assert_eq!(r.counts["phone"], 0, "{text}");
        }
        for (text, expected) in [
            ("401-023-2137 401-023-2137", "[SSN] [SSN]"),
            ("401 023 2137 943 476 5919", "[SSN] [SSN]"),
            ("NHS 401 023 2137 049", "NHS [SSN] 049"),
        ] {
            let r = scrub_text(text, None, true).unwrap();
            assert_eq!(r.text, expected, "{text}");
        }
        let r = scrub_text("bel 020 794 6095", None, true).unwrap();
        assert_eq!(r.text, "bel [PHONE]");
        assert_eq!(r.counts["ssn"], 0);
    }

    #[test]
    fn masks_only_valid_german_vat_ids_in_de_pack() {
        let de = [LanguageCode::De];
        for value in ["DE136695976", "DE 136 695 976", "DE.136.695.976"] {
            let r = scrub_text_langs(&format!("VAT {value} on file"), &de, true).unwrap();
            assert_eq!(r.text, "VAT [VAT_ID] on file");
            assert_eq!(r.counts["vat_id"], 1);
        }
        for value in [
            "DE136695977",
            "DE036695976",
            "de136695976",
            "xDE136695976",
            "DE136695976x",
        ] {
            let r = scrub_text_langs(value, &de, true).unwrap();
            assert_eq!(r.text, value);
            assert_eq!(r.counts["vat_id"], 0);
        }
        let r = scrub_text("DE136695976", None, true).unwrap();
        assert_eq!(r.text, "DE136695976");
    }

    #[test]
    fn masks_only_valid_uk_vat_numbers_in_en_pack() {
        let en = [LanguageCode::En];
        for value in [
            "GB123456782",
            "GB 123 4567 82",
            "XI123456782",
            "GB123456727",
            "GB123456740",
            "GB099999948",
            "GB123456782001",
            "GB 123 4567 82 001",
            "GB 001 7891 92 882",
        ] {
            let r = scrub_text_langs(&format!("VAT {value} on file"), &en, true).unwrap();
            assert_eq!(r.text, "VAT [VAT_ID] on file");
            assert_eq!(r.counts["vat_id"], 1);
        }
        for value in [
            "GB123456783",
            "GB099999990",
            "GB802311781",
            "gb123456782",
            "xGB123456782",
            "GB123456782x",
            "GB1234567820",
        ] {
            let r = scrub_text_langs(value, &en, true).unwrap();
            assert_eq!(r.text, value);
            assert_eq!(r.counts["vat_id"], 0);
        }
        let nl_de = [LanguageCode::Nl, LanguageCode::De];
        let r = scrub_text_langs("GB123456782", &nl_de, true).unwrap();
        assert_eq!(r.text, "GB123456782");
        let all = [LanguageCode::En, LanguageCode::Nl, LanguageCode::De];
        let r = scrub_text_langs("VAT GB 123456782", &all, true).unwrap();
        assert_eq!(r.text, "VAT [VAT_ID]");
        assert_eq!(r.counts["bsn"], 0);
        assert_eq!(r.counts["ssn"], 0);
    }

    #[test]
    fn ipv6_embedded_in_unicode_word_stays_outside_the_word() {
        let text = "Hauptstraße64:ff9b::142.227.134.185";
        let r = scrub_text(text, None, true).unwrap();
        assert_eq!(r.text, "Hauptstraße64:ff9b::[IP]");
    }

    #[test]
    fn decimal_location_backtracks_its_optional_tails() {
        // Python's order: drop the E/W group, then the degree sign.
        let r = scrub_text("52.3676, 4.9041°Ex", None, true).unwrap();
        assert_eq!(r.text, "[LOCATION]°Ex");
        let r = scrub_text("52.3676, 4.904152°22", None, true).unwrap();
        assert_eq!(r.text, "[LOCATION]°22");
        // Only two cuts: a long space run before the tail stays linear
        // (400k spaces: milliseconds, where a full walk-back takes minutes).
        let spaces = " ".repeat(400_000);
        let text = format!("52.3676, 4.9041{spaces}Ex");
        let started = std::time::Instant::now();
        let r = scrub_text(&text, None, true).unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(r.text, format!("[LOCATION]{spaces}Ex"));
    }

    #[test]
    fn dms_seconds_glued_to_a_word_fall_back_to_minutes() {
        // Python's lookahead backtracks past the optional seconds; the
        // linear engine walks the end back instead.
        let r = scrub_text("N 52°22' E 4°54' 12\"x", None, true).unwrap();
        assert_eq!(r.text, "[LOCATION] 12\"x");
        for sep in ['\u{3000}', '\u{0c}', '\u{0b}', '\u{85}', '\u{2028}', '\u{2029}'] {
            let r = scrub_text(&format!("52°22'N{sep}4°54'E"), None, true).unwrap();
            assert_eq!(r.text, "[LOCATION]", "separator {sep:?}");
        }
    }

    #[test]
    fn email_before_at_backtracks_like_python() {
        // ``(?!@)`` emulation: the span Python's backtracking picks, even when
        // it lies past the shortening walk's cap.
        let text = format!("a@ex.com.{}.{}.xx@y", "1".repeat(63), "1".repeat(63));
        let r = scrub_text(&text, None, true).unwrap();
        assert_eq!(r.text, format!("[EMAIL]{}", &text["a@ex.com".len()..]));
        // No quadratic re-walk when a long domain runs into ``@``.
        let text = format!("{}@{}cc@", "a".repeat(64), "b.".repeat(2000));
        assert_eq!(scrub_text(&text, None, true).unwrap().text, text);
        // Capped walk: a long domain with a glued TLD is masked as found.
        let text = format!("a@{}{}", "b.".repeat(2000), "c".repeat(30));
        assert_eq!(scrub_text(&text, None, true).unwrap().text, "[EMAIL]cccccc");
    }

    #[test]
    fn masks_email() {
        let r = scrub_text("Contact ada@example.com for help", None, true).unwrap();
        assert_eq!(r.text, "Contact [EMAIL] for help");
        assert!(r.found);
        assert_eq!(r.counts["email"], 1);
    }

    #[test]
    fn masks_labelled_date_of_birth() {
        let en = scrub_text("Employee: Fatima Bouzid\nDOB: 1990-04-23", None, true).unwrap();
        assert_eq!(en.text, "Employee: Fatima Bouzid\nDOB: [DATE_OF_BIRTH]");
        assert_eq!(en.counts["date_of_birth"], 1);
        let nl = scrub_text(
            "Paspoort NWR5L3J81, geboren 14-07-1988 te Utrecht",
            Some(&["nl".to_string()]),
            true,
        )
        .unwrap();
        assert_eq!(nl.text, "Paspoort [PASSPORT], geboren [DATE_OF_BIRTH] te Utrecht");
        let de = scrub_text("geboren am 23. März 1990", Some(&["de".to_string()]), true).unwrap();
        assert_eq!(de.text, "geboren am [DATE_OF_BIRTH]");
        for text in [
            "invoice date 14-07-1988",
            "reborn 14-07-1988",
            "Date of birth\n1990-04-23",
            "DOB 13-13-1999",
        ] {
            assert_eq!(scrub_text(text, None, true).unwrap().text, text);
        }
        let nrn = scrub_text("geboren 85.07.30-033.28", Some(&["nl".to_string()]), true).unwrap();
        assert_eq!(nrn.text, "geboren [BSN]");
    }

    #[test]
    fn labelled_date_of_birth_forms() {
        for (text, langs, want) in [
            ("geboren 85.07.30 033.28", &["nl"][..], "geboren [BSN]"),
            ("DOB 13-13-1999 DOB 12-12-1999", &["en"][..], "DOB 13-13-1999 DOB [DATE_OF_BIRTH]"),
            ("Date Of  Birth: 14/07/1988", &["en"][..], "Date Of  Birth: [DATE_OF_BIRTH]"),
            ("Geb.-Datum: 14.07.1988 geb.datum 14-07-1988", &["nl", "de"][..], "Geb.-Datum: [DATE_OF_BIRTH] geb.datum [DATE_OF_BIRTH]"),
            ("DOB 23-Apr-90 born May 5 '88 DOB 23 04 1990", &["en"][..], "DOB [DATE_OF_BIRTH] born [DATE_OF_BIRTH] DOB [DATE_OF_BIRTH]"),
            ("DOB 1990-Apr-23 DOB 19900423 geb. 23. 04. 1990", &["en", "de"][..], "DOB [DATE_OF_BIRTH] DOB [DATE_OF_BIRTH] geb. [DATE_OF_BIRTH]"),
            ("DOB 23\u{2013}04\u{2013}1990 DOB\u{202f}14\u{a0}Jul\u{2009}1988", &["en"][..], "DOB [DATE_OF_BIRTH] DOB\u{202f}[DATE_OF_BIRTH]"),
            ("dob 12345678 dob 19901323", &["en"][..], "dob 12345678 dob 19901323"),
            ("_DOB_: 1990-04-23 __Date of birth:__ 23 April 1990", &["en"][..], "_DOB_: [DATE_OF_BIRTH] __Date of birth:__ [DATE_OF_BIRTH]"),
            ("<b>DOB:</b> 1990-04-23 <td>DOB</td><td>23/04/1990</td>", &["en"][..], "<b>DOB:</b> [DATE_OF_BIRTH] <td>DOB</td><td>[DATE_OF_BIRTH]</td>"),
            ("<dt>Date of birth</dt><dd>1990-04-23</dd>", &["en"][..], "<dt>Date of birth</dt><dd>[DATE_OF_BIRTH]</dd>"),
            ("Patient: Max Müller, Geb. Datum: 14.07.1988", &["de"][..], "Patient: Max Müller, Geb. Datum: [DATE_OF_BIRTH]"),
            ("DOB 14 07 88 DOB 1990 04 23", &["en"][..], "DOB [DATE_OF_BIRTH] DOB [DATE_OF_BIRTH]"),
            ("DOB 14-07-1988-5 DOB 14-07-19885", &["en"][..], "DOB 14-07-1988-5 DOB 14-07-19885"),
            ("**Date of Birth:** 23 April 1990 - **DOB**: `1990-04-23`", &["en"][..], "**Date of Birth:** [DATE_OF_BIRTH] - **DOB**: `[DATE_OF_BIRTH]`"),
            ("<dob>1990-04-23</dob> dob: \u{201c}1990-04-23\u{201d}", &["en"][..], "<dob>[DATE_OF_BIRTH]</dob> dob: \u{201c}[DATE_OF_BIRTH]\u{201d}"),
            ("{\\\"dob\\\":\\\"1990-04-23\\\"}", &["en"][..], "{\\\"dob\\\":\\\"[DATE_OF_BIRTH]\\\"}"),
            ("geb. am 23.04.1990 geb. op 14-07-1988", &["nl", "de"][..], "geb. am [DATE_OF_BIRTH] geb. op [DATE_OF_BIRTH]"),
            ("geb. 14-7-'88, DOB 4/23/'90", &["nl", "en"][..], "geb. [DATE_OF_BIRTH], DOB [DATE_OF_BIRTH]"),
            ("date of birth is 12 March 1985, geboortedatum is 12 maart 1985", &["en", "nl"][..], "date of birth is [DATE_OF_BIRTH], geboortedatum is [DATE_OF_BIRTH]"),
            ("Geburtsdatum ist 12.03.1985, DOB: island 1990", &["en", "de"][..], "Geburtsdatum ist [DATE_OF_BIRTH], DOB: island 1990"),
            ("Date of bırth: 14-07-1988; BİRTH DATE 14-07-1988; born 5 Aprıl 1990", &["en"][..], "Date of bırth: 14-07-1988; BİRTH DATE 14-07-1988; born 5 Aprıl 1990"),
        ] {
            let langs: Vec<String> = langs.iter().map(|l| l.to_string()).collect();
            assert_eq!(scrub_text(text, Some(&langs), true).unwrap().text, want, "{text}");
        }
        for (gap, masked) in [(24, 1), (25, 0)] {
            let text = format!("DOB{}14-07-1988", " ".repeat(gap));
            assert_eq!(scrub_text(&text, None, true).unwrap().counts["date_of_birth"], masked);
        }
    }

    #[test]
    fn masks_percent_encoded_emails_in_urls() {
        for (text, expected) in [
            ("/account?email=klant%40example.nl&ref=abc123", "/account?email=[EMAIL]&ref=abc123"),
            ("?email=jos%C3%A9.o%2Bnews%40mail.example.co.uk#top", "?email=[EMAIL]#top"),
            ("?email=ada%40m%C3%BCnchen.de", "?email=[EMAIL]"),
            ("?next=%2Fa%3Femail%3Dada%40example.com%26x%3D1", "?next=%2Fa%3Femail%3D[EMAIL]%26x%3D1"),
            ("?to=ada%40example.com%2Cbob%40example.org", "?to=[EMAIL]%2C[EMAIL]"),
            ("smtp://ada%40example.com@localhost:25", "smtp://[EMAIL]@localhost:25"),
            ("https://registry.npmjs.org/%40babel%2Fcore", "https://registry.npmjs.org/%40babel%2Fcore"),
            ("/lodash%404.17.21/lodash.js", "/lodash%404.17.21/lodash.js"),
            ("?handle=%40example.nl&ratio=a%40b", "?handle=%40example.nl&ratio=a%40b"),
        ] {
            let r = scrub_text(text, Some(&[]), true).unwrap();
            assert_eq!(r.text, expected);
            assert_eq!(r.counts["email"], expected.matches("[EMAIL]").count() as u32);
        }
    }

    #[test]
    fn masks_glued_emails() {
        let r = scrub_text("a@b.comc@d.com", None, true).unwrap();
        assert_eq!(r.text, "[EMAIL][EMAIL]");
        assert_eq!(r.counts["email"], 2);
    }

    #[test]
    fn email_tld_does_not_eat_iban() {
        let r = scrub_text("ada@example.comNL91ABNA0417164300", None, true).unwrap();
        assert_eq!(r.text, "[EMAIL][IBAN]");
        assert_eq!(r.counts["email"], 1);
        assert_eq!(r.counts["iban"], 1);
    }

    #[test]
    fn iban_inside_a_rejected_candidate_is_still_masked() {
        // The compact pattern starts at the hex digit before ``NL`` and yields
        // ``bc4545667033NL09BSLW5753882578``, whose country code is not in the
        // registry; the real IBAN starts eight characters inside that span.
        let r = scrub_text(
            "18:c0:50:92:da:be4+4bc4545667033NL09BSLW5753882578",
            None,
            true,
        )
        .unwrap();
        assert_eq!(r.text, "18:c0:50:92:da:be4+4bc4545667033[IBAN]");
        assert_eq!(r.counts["iban"], 1);
    }

    #[test]
    fn iban_after_a_pseudo_country_code_is_masked() {
        let r = scrub_text("ac@LG180UU07GB89IWQY91132044634700", None, true).unwrap();
        assert_eq!(r.text, "ac@[PASSPORT][IBAN]");
        assert_eq!(r.counts["iban"], 1);
    }

    #[test]
    fn location_masks_the_first_valid_pair_not_the_leftmost() {
        // ``0.5741, -0.9633`` is leftmost but both components are within 1.0,
        // so it is rejected. The scan resumes after it, as Python does, so the
        // overlapping window ``-0.9633,-37.45816`` is never considered.
        let r = scrub_text("scale 0.5741, -0.9633,-37.45816,41.605875", None, true).unwrap();
        assert_eq!(r.text, "scale 0.5741, -0.9633,[LOCATION]");
        assert_eq!(r.counts["location"], 1);
    }

    #[test]
    fn masks_iban_and_card() {
        let r = scrub_text("Pay NL91ABNA0417164300 with 4111111111111111", None, true).unwrap();
        assert_eq!(r.text, "Pay [IBAN] with [CREDIT_CARD]");
    }

    #[test]
    fn masks_dashed_and_mixed_case_iban() {
        let dashed = scrub_text("Pay NL91-ABNA-0417-1643-00 please", None, true).unwrap();
        assert_eq!(dashed.text, "Pay [IBAN] please");
        assert_eq!(dashed.counts["iban"], 1);
        assert_eq!(dashed.counts["phone"], 0);

        let mixed = scrub_text("Pay Nl91 AbNa 0417 1643 00 please", None, true).unwrap();
        assert_eq!(mixed.text, "Pay [IBAN] please");
        assert_eq!(mixed.counts["iban"], 1);

        let slash = scrub_text("Pay NL91/ABNA/0417/1643/00 please", None, true).unwrap();
        assert_eq!(slash.text, "Pay [IBAN] please");
        assert_eq!(slash.counts["iban"], 1);
    }

    #[test]
    fn masks_grouped_card_separators_and_mapped_ip() {
        let card = scrub_text("card 4111.1111.1111.1111", None, true).unwrap();
        assert_eq!(card.text, "card [CREDIT_CARD]");
        assert_eq!(card.counts["credit_card"], 1);

        let mapped = scrub_text("peer ::ffff:192.0.2.1 ok", None, true).unwrap();
        assert_eq!(mapped.text, "peer [IP] ok");
        assert_eq!(mapped.counts["ip"], 1);
    }

    #[test]
    fn masks_card_iban_glue_email_ssn_degree_nanp_double_spaced_iban() {
        let glue = scrub_text("4111111111111111NL91ABNA0417164300", None, true).unwrap();
        assert_eq!(glue.text, "[CREDIT_CARD][IBAN]");

        let langs = vec!["en".to_string()];
        let email_ssn =
            scrub_text("ada@example.com078-05-1120", Some(&langs), true).unwrap();
        assert_eq!(email_ssn.text, "[EMAIL][SSN]");

        let loc = scrub_text("52.3676°, 4.9041°", None, true).unwrap();
        assert_eq!(loc.text, "[LOCATION]");

        let phone = scrub_text("(415)555-0132", Some(&langs), true).unwrap();
        assert_eq!(phone.text, "[PHONE]");

        let iban = scrub_text("NL91  ABNA  0417  1643  00", None, true).unwrap();
        assert_eq!(iban.text, "[IBAN]");
    }

    #[test]
    fn masks_email_ip_mac_location_slash_ssn_padded_ip() {
        assert_eq!(
            scrub_text("ada@example.com192.0.2.1", None, true)
                .unwrap()
                .text,
            "[EMAIL][IP]"
        );
        assert_eq!(
            scrub_text("ada@example.comaa:bb:cc:dd:ee:ff", None, true)
                .unwrap()
                .text,
            "[EMAIL][MAC]"
        );
        assert_eq!(
            scrub_text("ada@example.com52.3676,4.9041", None, true)
                .unwrap()
                .text,
            "[EMAIL][LOCATION]"
        );
        let en = vec!["en".to_string()];
        assert_eq!(
            scrub_text("078/05/1120", Some(&en), true).unwrap().text,
            "[SSN]"
        );
        assert_eq!(
            scrub_text("192.168.001.001", None, true).unwrap().text,
            "[IP]"
        );
        assert_eq!(
            scrub_text("52.3676 N, 4.9041 E", None, true)
                .unwrap()
                .text,
            "[LOCATION]"
        );
        assert_eq!(
            scrub_text("NL91\u{200b}ABNA0417164300", None, true)
                .unwrap()
                .text,
            "[IBAN]"
        );
    }

    #[test]
    fn masks_percent_encoded_international_phones() {
        let langs = vec!["en".to_string()];
        for (text, expected) in [
            ("?phone=%2B31612345678&ref=abc123", "?phone=[PHONE]&ref=abc123"),
            ("?phone=%2b31%206%2012345678", "?phone=[PHONE]"),
            ("?phone=%2B31+6+12345678&ref=a1", "?phone=[PHONE]&ref=a1"),
            ("?phone=%2B44%20%280%2920%207946%200958", "?phone=[PHONE]"),
            ("?next=%2Fa%3Ftel%3D%2B31612345678%26x%3D1", "?next=%2Fa%3Ftel%3D[PHONE]%26x%3D1"),
            ("?phone=0031%206%2012345678", "?phone=[PHONE]"),
            ("?phone=0031+6+12345678", "?phone=[PHONE]"),
            ("tel:+31%206%2012345678", "tel:[PHONE]"),
            ("?at=2026-03-01T10%3A00%3A00%2B01%3A00", "?at=2026-03-01T10%3A00%3A00%2B01%3A00"),
            ("?sum=1%2B12345678", "?sum=1%2B12345678"),
            ("?q=c%2B%2B%2017", "?q=c%2B%2B%2017"),
        ] {
            let r = scrub_text(text, Some(&langs), true).unwrap();
            assert_eq!(r.text, expected);
        }
    }

    #[test]
    fn masks_nl_phone_spaced_dash() {
        let langs = vec!["nl".to_string()];
        for value in ["06 - 12 34 56 78", "020 - 123 45 67", "0513 \u{2013} 123 456"] {
            let r = scrub_text(&format!("bel {value} graag"), Some(&langs), true).unwrap();
            assert_eq!(r.text, "bel [PHONE] graag", "{value}");
        }
    }

    #[test]
    fn masks_url_password_keeps_the_rest() {
        let key = format!("ghp_{}", "a".repeat(36));
        let cases = [
            (format!("postgres://app:{}@db.internal:5432/prod", "Sup3rS3cret!"), "postgres://app:[SECRET]@db.internal:5432/prod"),
            (format!("redis://:{}@cache:6379", "p4ssw0rd"), "redis://:[SECRET]@cache:6379"),
            (format!("mysql://app:{}@db/app", "p@ss:w0rd"), "mysql://app:[SECRET]@db/app"),
            (format!("see https://user:{}@example.com/x", "hunter2"), "see https://user:[SECRET]@example.com/x"),
            (format!("https://x:{key}@github.com"), "https://x:[SECRET]@github.com"),
        ];
        for (text, expected) in cases {
            let r = scrub_text(&text, None, true).unwrap();
            assert_eq!(r.text, expected);
            assert_eq!(r.counts["secret"], 1, "{text}");
            assert_eq!(r.counts["email"], 0, "{text}");
        }
        for text in ["ssh://git@github.com:22/org/repo.git", "https://example.com/a?b=c:d@e"] {
            assert_eq!(scrub_text(text, None, true).unwrap().counts["secret"], 0, "{text}");
        }
    }

    #[test]
    fn language_gate_bsn() {
        let langs = vec!["en".to_string()];
        let r = scrub_text("BSN 100000009 on file", Some(&langs), true).unwrap();
        assert_eq!(r.counts["bsn"], 0);
    }

    #[test]
    fn masks_bsn_grouped_4_2_3() {
        let langs = vec!["nl".to_string()];
        for value in ["1234.56.782", "1234 56 782", "1234-56-782"] {
            let r = scrub_text(&format!("BSN {value} on file"), Some(&langs), true).unwrap();
            assert_eq!(r.text, "BSN [BSN] on file", "{value}");
        }
        let r = scrub_text("ref 1234.56.789", Some(&langs), true).unwrap();
        assert_eq!(r.counts["bsn"], 0);
    }

    #[test]
    fn masks_grouped_itin_as_tax_id() {
        let langs = vec!["en".to_string()];
        for value in ["912-70-1234", "900 50 1234", "999\u{2013}94\u{2013}0001"] {
            let r = scrub_text(&format!("itin {value} on file"), Some(&langs), true).unwrap();
            assert_eq!(r.text, "itin [TAX_ID] on file", "{value}");
            assert_eq!(r.counts["tax_id"], 1, "{value}");
            assert_eq!(r.counts["ssn"], 0, "{value}");
        }
        for value in ["912-89-1234", "912-93-1234", "912701234", "912.70.1234"] {
            let text = format!("ref {value}");
            let r = scrub_text(&text, Some(&langs), true).unwrap();
            assert_eq!(r.text, text, "{value}");
        }
    }

    #[test]
    fn masks_grouped_be_nrn_as_bsn() {
        let langs = vec!["nl".to_string()];
        for value in ["85.07.30-033.28", "85 07 30-033 28", "05.07.15-123.95"] {
            let r = scrub_text(&format!("rrn {value} on file"), Some(&langs), true).unwrap();
            assert_eq!(r.text, "rrn [BSN] on file", "{value}");
            assert_eq!(r.counts["bsn"], 1, "{value}");
        }
        for value in ["85.07.30-033.29", "85.13.30-033.28", "85073003328"] {
            let text = format!("ref {value}");
            let r = scrub_text(&text, Some(&langs), true).unwrap();
            assert_eq!(r.text, text, "{value}");
        }
        let en = vec!["en".to_string()];
        let r = scrub_text("rrn 85.07.30-033.28 on file", Some(&en), true).unwrap();
        assert_eq!(r.text, "rrn 85.07.30-033.28 on file");
        assert_eq!(r.counts["bsn"], 0);
    }

    #[test]
    fn be_nrn_preferred_over_a_phone_before_a_digit() {
        for packs in [
            vec!["nl"],
            vec!["en", "nl"],
            vec!["de", "nl"],
            vec!["en", "nl", "de"],
        ] {
            let langs: Vec<String> = packs.iter().map(|s| s.to_string()).collect();
            let r = scrub_text("rrn 85.07.30-033.28 2 kinderen", Some(&langs), true).unwrap();
            assert_eq!(r.text, "rrn [BSN] 2 kinderen", "{packs:?}");
            assert_eq!(r.counts["phone"], 0, "{packs:?}");
        }
    }

    #[test]
    fn be_nrn_preferred_over_de_phone_when_both_packs() {
        let langs = vec!["de".to_string(), "nl".to_string()];
        let r = scrub_text("rrn 05.07.15-123.95 on file", Some(&langs), true).unwrap();
        assert_eq!(r.text, "rrn [BSN] on file");
        assert_eq!(r.counts["bsn"], 1);
        assert_eq!(r.counts["phone"], 0);
    }

    #[test]
    fn masks_uk_postcode_in_every_outward_shape() {
        let langs = vec!["en".to_string()];
        for value in [
            "M1 1AE", "B33 8TH", "W1A 0AX", "SW1A 1AA", "NW1 6XE", "GU30 7RS", "E1W 1AA",
            "JE2 3AA", "GY1 1AA", "ZE1 0AA", "NR1 3PS", "EC1A 1BB",
        ] {
            let r = scrub_text(&format!("postcode {value}"), Some(&langs), true).unwrap();
            assert_eq!(r.text, "postcode [ADDRESS]", "{value}");
            assert_eq!(r.counts["address"], 1, "{value}");
        }
    }

    #[test]
    fn masks_uk_postcode_across_whitespace_runs() {
        let langs = vec!["en".to_string()];
        for separator in [" ", "  ", "\t", "\u{a0}", "\u{202f}"] {
            let text = format!("postcode NW1{separator}6XE");
            let r = scrub_text(&text, Some(&langs), true).unwrap();
            assert_eq!(r.text, "postcode [ADDRESS]", "{separator:?}");
            assert_eq!(r.counts["address"], 1, "{separator:?}");
        }
    }

    #[test]
    fn masks_uk_postcode_after_a_street_address() {
        let langs = vec!["en".to_string()];
        let r = scrub_text(
            "Ship to 221B Baker Street, London NW1 6XE",
            Some(&langs),
            true,
        )
        .unwrap();
        assert_eq!(r.text, "Ship to [ADDRESS], London [ADDRESS]");
        assert_eq!(r.counts["address"], 2);
    }

    #[test]
    fn rejects_uk_postcode_areas_that_do_not_exist() {
        let langs = vec!["en".to_string()];
        for value in ["A4 2PK", "PS5 1TB", "A1 2PK"] {
            let text = format!("part {value} in stock");
            let r = scrub_text(&text, Some(&langs), true).unwrap();
            assert_eq!(r.text, text, "{value}");
            assert_eq!(r.counts["address"], 0, "{value}");
        }
    }

    #[test]
    fn rejects_uk_outward_shapes_that_do_not_exist() {
        let langs = vec!["en".to_string()];
        for value in ["AB12C 3DE", "M12C 3DE", "LA23J 2DX", "SW123 4AB"] {
            let text = format!("order {value} shipped");
            let r = scrub_text(&text, Some(&langs), true).unwrap();
            assert_eq!(r.counts["address"], 0, "{value}");
        }
    }

    #[test]
    fn uk_postcode_needs_the_en_pack() {
        let langs = vec!["nl".to_string()];
        let r = scrub_text("postcode NW1 6XE", Some(&langs), true).unwrap();
        assert_eq!(r.text, "postcode NW1 6XE");
        assert_eq!(r.counts["address"], 0);
    }

    #[test]
    fn uk_postcode_boundaries_are_ascii_alphanumeric_only() {
        // Python's ``(?<![A-Za-z0-9])…(?![A-Za-z0-9])``, not a Unicode ``\b``.
        let langs = vec!["en".to_string()];
        for (text, expected) in [
            ("_NW1 6XE", "_[ADDRESS]"),
            ("NW1 6XE_", "[ADDRESS]_"),
            ("__NW1 6XE__", "__[ADDRESS]__"),
            ("\u{e9}NW1 6XE", "\u{e9}[ADDRESS]"),
            ("NW1 6XE\u{e9}", "[ADDRESS]\u{e9}"),
            ("\u{416}NW1 6XE", "\u{416}[ADDRESS]"),
            ("NW1 6XE\u{663}", "[ADDRESS]\u{663}"),
            ("aNW1 6XE", "aNW1 6XE"),
            ("1NW1 6XE", "1NW1 6XE"),
            ("NW1 6XEa", "NW1 6XEa"),
        ] {
            let r = scrub_text(text, Some(&langs), true).unwrap();
            assert_eq!(r.text, expected, "{text:?}");
        }
    }

    #[test]
    fn masks_de_id_card_and_passport_numbers() {
        let langs = vec!["de".to_string()];
        for value in ["L01X00T47", "C01X00T47", "L01X00T471", "C01X00T478"] {
            let r = scrub_text(&format!("Ausweisnummer {value}"), Some(&langs), true).unwrap();
            assert_eq!(r.text, "Ausweisnummer [PASSPORT]", "{value}");
            assert_eq!(r.counts["passport"], 1, "{value}");
        }
    }

    #[test]
    fn rejects_de_passport_with_a_wrong_check_digit() {
        let langs = vec!["de".to_string()];
        let r = scrub_text("MRZ L01X00T470 end", Some(&langs), true).unwrap();
        assert_eq!(r.text, "MRZ L01X00T470 end");
        assert_eq!(r.counts["passport"], 0);
    }

    #[test]
    fn rejects_de_passport_glued_to_order_refs_and_base64_padding() {
        let langs = vec!["de".to_string()];
        for value in ["ORD-L01X00T47", "L01X00T47-2", "L01X00T47="] {
            let text = format!("ref {value}");
            let r = scrub_text(&text, Some(&langs), true).unwrap();
            assert_eq!(r.text, text, "{value}");
        }
    }

    #[test]
    fn de_passport_needs_the_de_pack() {
        let langs = vec!["en".to_string()];
        let r = scrub_text("Ausweisnummer L01X00T47", Some(&langs), true).unwrap();
        assert_eq!(r.text, "Ausweisnummer L01X00T47");
        assert_eq!(r.counts["passport"], 0);
    }

    #[test]
    fn masks_street_with_a_comma_before_the_house_number() {
        for (text, lang, expected) in [
            ("Birkhahnstraße, 676", "de", "[ADDRESS]"),
            ("Adresse: Kerkstraat, 12", "nl", "Adresse: [ADDRESS]"),
            ("518, Hollywater Road, Liphook", "en", "[ADDRESS], Liphook"),
            (
                "474, Lexington Drive, Colorado Springs",
                "en",
                "[ADDRESS], Colorado Springs",
            ),
            ("Kerkstraat,\u{a0}12", "nl", "[ADDRESS]"),
            ("Kerkstraat,  12", "nl", "[ADDRESS]"),
            ("Hauptstr., 12", "de", "[ADDRESS]"),
            ("Berliner Straße, 17", "de", "[ADDRESS]"),
            ("Laan van Meerdervoort, 52", "nl", "[ADDRESS]"),
            ("Kerkstraat, nr. 12", "nl", "[ADDRESS]"),
            ("221B, Baker Street", "en", "[ADDRESS]"),
        ] {
            let langs = vec![lang.to_string()];
            let r = scrub_text(text, Some(&langs), true).unwrap();
            assert_eq!(r.text, expected, "{text:?}");
            assert_eq!(r.counts["address"], 1, "{text:?}");
        }
    }

    #[test]
    fn street_comma_needs_a_street_word() {
        for (text, lang) in [("Foo, 12", "nl"), ("Foo, 12", "de"), ("12, Foo", "en")] {
            let langs = vec![lang.to_string()];
            let r = scrub_text(text, Some(&langs), true).unwrap();
            assert_eq!(r.text, text, "{text:?}");
            assert_eq!(r.counts["address"], 0, "{text:?}");
        }
    }

    /// A comma needs a space behind it, so CSV columns are not house numbers.
    #[test]
    fn csv_comma_is_a_field_separator() {
        for (text, lang) in [
            ("id,Kerkstraat,2024-01-15,active", "nl"),
            ("Kerkstraat,12", "nl"),
            ("Birkhahnstraße,676", "de"),
            ("id,518,Hollywater Road,x", "en"),
        ] {
            let langs = vec![lang.to_string()];
            let r = scrub_text(text, Some(&langs), true).unwrap();
            assert_eq!(r.text, text, "{text:?}");
            assert_eq!(r.counts["address"], 0, "{text:?}");
        }
    }

    #[test]
    fn street_comma_over_masks_like_the_comma_less_form() {
        for (text, lang, expected) in [
            ("Chapter 12, Main Street", "en", "Chapter [ADDRESS]"),
            ("Sections 3, Park Lane and 4", "en", "Sections [ADDRESS] and 4"),
            ("Kerkstraat, 2024", "nl", "[ADDRESS]"),
        ] {
            let langs = vec![lang.to_string()];
            let without = scrub_text(&text.replace(',', ""), Some(&langs), true).unwrap();
            assert_eq!(without.counts["address"], 1, "{text:?}");
            let r = scrub_text(text, Some(&langs), true).unwrap();
            assert_eq!(r.text, expected, "{text:?}");
        }
    }

    #[cfg(feature = "payload")]
    #[test]
    fn shared_scrub_options_cases() {
        use serde_json::Value;
        let strs = |v: &Value| -> Vec<String> {
            v.as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_owned()).collect()
        };
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../../eval/fixtures/scrub_options.json")).unwrap();
        assert!(!cases.is_empty());
        for case in &cases {
            let name = case["name"].as_str().unwrap();
            let o = &case["options"];
            let opts = ScrubOptions {
                languages: None,
                types: o.get("types").map(strs),
                allow: o.get("allow").map(strs).unwrap_or_default(),
            };
            let outcome = match case.get("payload") {
                Some(p) => scrub_payload_with(p.clone(), &opts).map(|r| (r.payload, r.counts)),
                None => scrub_text_with(case["text"].as_str().unwrap(), &opts, true)
                    .map(|r| (Value::String(r.text), r.counts)),
            };
            if let Some(err) = case.get("error") {
                let msg = outcome.expect_err(name).to_string();
                assert!(msg.contains(err.as_str().unwrap()), "{name}: {msg}");
                continue;
            }
            let (got, counts) = outcome.expect(name);
            let expected = &case["expected"];
            assert_eq!(got, *expected.get("payload").unwrap_or(&expected["text"]), "{name}");
            for t in PII_TYPES {
                let want = expected["counts"].get(*t).and_then(Value::as_u64).unwrap_or(0);
                assert_eq!(u64::from(counts[*t]), want, "{name}: {t}");
            }
        }
    }

    #[test]
    fn protect_errors_only_without_a_free_sentinel() {
        let all: String = (0..PUA_LEN).map(pua_char).collect();
        let allow = ScrubOptions { allow: vec!["a@b.com".into()], ..Default::default() };
        let r = scrub_text_with(&format!("{all} c@d.com"), &allow, true).unwrap();
        assert!(r.text.ends_with(" [EMAIL]"));
        assert!(scrub_text_with(&format!("{all} a@b.com"), &allow, true).is_err());
        assert_eq!(
            scrub_text_with("x a@b.com", &ScrubOptions::default(), true).unwrap().text,
            "x [EMAIL]"
        );
    }

    #[test]
    fn unknown_language() {
        let langs = vec!["fr".to_string()];
        let err = scrub_text("hi", Some(&langs), true).unwrap_err();
        assert!(err.to_string().contains("unknown language"));
    }

    #[test]
    fn clean_text_unchanged() {
        let t = "The server exposes a search tool and a fetch tool.";
        let r = scrub_text(t, None, true).unwrap();
        assert_eq!(r.text, t);
        assert!(!r.found);
    }

    #[cfg(feature = "payload")]
    #[test]
    fn skips_image_and_audio_data_scrubs_siblings() {
        const IMAGE_B64: &str = "AAAA4111111111111111BBBBada@example.comCCCC";
        const AUDIO_B64: &str = "ZZZZ NL91ABNA0417164300 YYYY";
        assert_ne!(
            scrub_text(IMAGE_B64, None, true).unwrap().text,
            IMAGE_B64
        );
        assert_ne!(
            scrub_text(AUDIO_B64, None, true).unwrap().text,
            AUDIO_B64
        );
        let payload = serde_json::json!({
            "content": [
                {
                    "type": "image",
                    "mimeType": "image/png",
                    "data": IMAGE_B64,
                    "alt": "mail bob@example.com",
                },
                {
                    "type": "audio",
                    "mimeType": "audio/wav",
                    "data": AUDIO_B64,
                    "transcript": "card 4111111111111111",
                },
                {"type": "text", "text": "reach me at +31 6 12345678"},
            ]
        });
        let r = scrub_payload(payload, None).unwrap();
        assert_eq!(
            r.payload,
            serde_json::json!({
                "content": [
                    {
                        "type": "image",
                        "mimeType": "image/png",
                        "data": IMAGE_B64,
                        "alt": "mail [EMAIL]",
                    },
                    {
                        "type": "audio",
                        "mimeType": "audio/wav",
                        "data": AUDIO_B64,
                        "transcript": "card [CREDIT_CARD]",
                    },
                    {"type": "text", "text": "reach me at [PHONE]"},
                ]
            })
        );
        assert_eq!(r.counts["email"], 1);
        assert_eq!(r.counts["credit_card"], 1);
        assert_eq!(r.counts["phone"], 1);
        assert_eq!(r.counts["iban"], 0);
    }

    #[cfg(feature = "payload")]
    #[test]
    fn payload_key_is_not_a_birth_label() {
        let payload = serde_json::json!({"dob": "1990-04-23", "note": "DOB: 1990-04-23"});
        let r = scrub_payload(payload, None).unwrap();
        assert_eq!(
            r.payload,
            serde_json::json!({"dob": "1990-04-23", "note": "DOB: [DATE_OF_BIRTH]"})
        );
    }

    #[cfg(feature = "payload")]
    #[test]
    fn skips_resource_blob_scrubs_siblings() {
        const BLOB_B64: &str = "WWWW +31 6 12345678 XXXX";
        assert_ne!(
            scrub_text(BLOB_B64, None, true).unwrap().text,
            BLOB_B64
        );
        let payload = serde_json::json!({
            "contents": [{
                "uri": "file:///secret.bin",
                "mimeType": "application/octet-stream",
                "blob": BLOB_B64,
                "name": "contact ada@example.com",
            }]
        });
        let r = scrub_payload(payload, None).unwrap();
        assert_eq!(
            r.payload,
            serde_json::json!({
                "contents": [{
                    "uri": "file:///secret.bin",
                    "mimeType": "application/octet-stream",
                    "blob": BLOB_B64,
                    "name": "contact [EMAIL]",
                }]
            })
        );
        assert_eq!(r.counts["email"], 1);
        assert_eq!(r.counts["phone"], 0);
    }

    #[cfg(feature = "payload")]
    #[test]
    fn data_without_media_type_is_scrubbed() {
        let r = scrub_payload(
            serde_json::json!({"data": "mail ada@example.com", "type": "text"}),
            None,
        )
        .unwrap();
        assert_eq!(
            r.payload,
            serde_json::json!({"data": "mail [EMAIL]", "type": "text"})
        );
        assert_eq!(r.counts["email"], 1);
    }

    #[cfg(feature = "payload")]
    #[test]
    fn blob_without_uri_is_scrubbed() {
        let r = scrub_payload(
            serde_json::json!({"blob": "mail ada@example.com"}),
            None,
        )
        .unwrap();
        assert_eq!(r.payload, serde_json::json!({"blob": "mail [EMAIL]"}));
        assert_eq!(r.counts["email"], 1);
    }
}
