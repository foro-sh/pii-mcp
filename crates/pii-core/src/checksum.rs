//! Checksum / structure validators for pattern detectors.

use regex::Regex;
use std::sync::OnceLock;

fn compact_iban_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$").unwrap())
}

fn nl_postcode_compact_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[1-9]\d{3}[A-Z]{2}$").unwrap())
}

fn fold_iban_mod97(chars: impl Iterator<Item = char>, mut remainder: u32) -> u32 {
    for ch in chars {
        if ch.is_ascii_alphabetic() {
            remainder = (remainder * 100 + (ch as u32 - 55)) % 97;
        } else {
            remainder = (remainder * 10 + (ch as u32 - 48)) % 97;
        }
    }
    remainder
}

// SWIFT IBAN registry: country code -> fixed IBAN length. Sorted for binary_search.
#[rustfmt::skip]
const IBAN_LENGTHS: &[(&str, usize)] = &[
    ("AD", 24), ("AE", 23), ("AL", 28), ("AT", 20), ("AZ", 28), ("BA", 20), ("BE", 16),
    ("BG", 22), ("BH", 22), ("BI", 27), ("BR", 29), ("BY", 28), ("CH", 21), ("CR", 22),
    ("CY", 28), ("CZ", 24), ("DE", 22), ("DJ", 27), ("DK", 18), ("DO", 28), ("EE", 20),
    ("EG", 29), ("ES", 24), ("FI", 18), ("FK", 18), ("FO", 18), ("FR", 27), ("GB", 22),
    ("GE", 22), ("GI", 23), ("GL", 18), ("GR", 27), ("GT", 28), ("HN", 28), ("HR", 21),
    ("HU", 28), ("IE", 22), ("IL", 23), ("IQ", 23), ("IS", 26), ("IT", 27), ("JO", 30),
    ("KW", 30), ("KZ", 20), ("LB", 28), ("LC", 32), ("LI", 21), ("LT", 20), ("LU", 20),
    ("LV", 21), ("LY", 25), ("MC", 27), ("MD", 24), ("ME", 22), ("MK", 19), ("MN", 20),
    ("MR", 27), ("MT", 31), ("MU", 30), ("NI", 28), ("NL", 18), ("NO", 15), ("OM", 23),
    ("PK", 24), ("PL", 28), ("PS", 29), ("PT", 25), ("QA", 29), ("RO", 24), ("RS", 22),
    ("RU", 33), ("SA", 24), ("SC", 31), ("SD", 18), ("SE", 24), ("SI", 19), ("SK", 24),
    ("SM", 27), ("SO", 23), ("ST", 25), ("SV", 28), ("TL", 23), ("TN", 24), ("TR", 26),
    ("UA", 29), ("VA", 22), ("VG", 24), ("XK", 20), ("YE", 30),
];

/// IBAN mod-97 plus registry length, after compacting whitespace/hyphens/slashes/soft-hyphens
/// and uppercasing.
pub fn iban_valid(value: &str) -> bool {
    // Max IBAN length is 34; keep a stack buffer for the ASCII path.
    let mut compact = [0u8; 34];
    let mut len = 0usize;
    for c in value.chars() {
        if c.is_whitespace()
            || c == '-'
            || c == '/'
            || c == '.'
            || c == '\u{00ad}'
            || c == '\u{200b}'
            || c == '\u{200c}'
            || c == '\u{200d}'
            || c == '\u{feff}'
        {
            continue;
        }
        if !c.is_ascii() || len >= compact.len() {
            return false;
        }
        compact[len] = (c as u8).to_ascii_uppercase();
        len += 1;
    }
    let compact = std::str::from_utf8(&compact[..len]).unwrap();
    if !compact_iban_re().is_match(compact) {
        return false;
    }
    // Registry length for the country: a hex digest slice passes mod-97 alone
    // about one time in 97.
    let Ok(i) = IBAN_LENGTHS.binary_search_by(|(cc, _)| (*cc).cmp(&compact[..2])) else {
        return false;
    };
    if IBAN_LENGTHS[i].1 != len {
        return false;
    }
    // Rearrange without allocating: body then first 4 chars.
    let remainder = fold_iban_mod97(compact[4..].chars(), 0);
    let remainder = fold_iban_mod97(compact[..4].chars(), remainder);
    remainder == 1
}

/// Luhn check for digit strings of length 13–19.
pub fn luhn_valid(digits: &str) -> bool {
    let len = digits.len();
    if !(13..=19).contains(&len) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut total = 0u32;
    let mut double = false;
    for b in digits.bytes().rev() {
        let mut d = (b - b'0') as u32;
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        total += d;
        double = !double;
    }
    total % 10 == 0
}

/// IMEI: exactly 15 digits after stripping spaces/hyphens/dots, Luhn-valid.
pub fn imei_valid(value: &str) -> bool {
    let mut digits = [0u8; 15];
    let mut len = 0usize;
    for b in value.bytes() {
        if b == b' ' || b == b'-' || b == b'.' || b == b'/' {
            continue;
        }
        if !b.is_ascii_digit() || len >= digits.len() {
            return false;
        }
        digits[len] = b;
        len += 1;
    }
    if len != 15 {
        return false;
    }
    luhn_valid(std::str::from_utf8(&digits).unwrap())
}

/// Dutch passport / NIK document number (RvIG): 9 chars, no letter O.
/// Case-insensitive: candidates are uppercased before structure checks.
pub fn nl_passport_valid(value: &str) -> bool {
    let mut buf = [0u8; 9];
    let bytes = value.as_bytes();
    if bytes.len() != 9 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        buf[i] = b.to_ascii_uppercase();
    }
    if !buf[0].is_ascii_uppercase() || !buf[1].is_ascii_uppercase() {
        return false;
    }
    if !buf[8].is_ascii_digit() {
        return false;
    }
    for &b in &buf {
        if b == b'O' {
            return false;
        }
        if !(b.is_ascii_uppercase() || b.is_ascii_digit()) {
            return false;
        }
    }
    true
}

/// German ID card / passport document number (BSI TR-03110 / ICAO Doc
/// 9303): 9 chars from the alphabet (vowels and digit look-alikes excluded;
/// first letter gated per document type at the regex), at least one digit
/// required (rejects all-letter license-key-shaped strings). An optional
/// 10th MRZ check digit (ICAO 9303: weights 7-3-1 cyclic, `A`=10 .. `Z`=35,
/// sum mod 10) is validated when present; without it the match is
/// format-only. Case-insensitive: candidates are uppercased first.
pub fn de_passport_valid(value: &str) -> bool {
    let upper: Vec<u8> = value.bytes().map(|b| b.to_ascii_uppercase()).collect();
    if upper.len() != 9 && upper.len() != 10 {
        return false;
    }
    if !upper[..9].iter().any(u8::is_ascii_digit) {
        return false;
    }
    if upper.len() == 10 {
        return de_passport_check_digit(&upper[..9]) == u32::from(upper[9] - b'0');
    }
    true
}

fn de_passport_check_digit(nine: &[u8]) -> u32 {
    const WEIGHTS: [u32; 3] = [7, 3, 1];
    let mut total = 0u32;
    for (i, &b) in nine.iter().enumerate() {
        let value = if b.is_ascii_digit() {
            u32::from(b - b'0')
        } else {
            10 + u32::from(b - b'A')
        };
        total += WEIGHTS[i % 3] * value;
    }
    total % 10
}

/// Group separators the national-id patterns accept: space, dot, hyphen,
/// slash, nbsp, thin / narrow nbsp, and unicode dashes / minus sign.
fn is_id_sep(c: char) -> bool {
    matches!(c, ' ' | '.' | '-' | '/') || is_group_sep(c)
}

/// Group separators word processors / PDFs substitute for a typed space or
/// hyphen in ids and phone numbers: nbsp, thin / narrow nbsp, unicode dashes
/// and the minus sign. The detector patterns build their classes from these.
pub(crate) const GROUP_SPACES: [char; 3] = ['\u{00a0}', '\u{2009}', '\u{202f}'];
pub(crate) const GROUP_DASHES: [char; 7] = [
    '\u{2010}', '\u{2011}', '\u{2012}', '\u{2013}', '\u{2014}', '\u{2015}', '\u{2212}',
];

pub(crate) fn is_group_sep(c: char) -> bool {
    GROUP_SPACES.contains(&c) || GROUP_DASHES.contains(&c)
}

/// Dutch BSN 11-check (8–9 digits, zero-padded to 9). Accepts spaced/dotted/hyphen groups.
pub fn bsn_valid(value: &str) -> bool {
    bsn_valid_with(value, |c| matches!(c, ' ' | '.' | '-'))
}

/// ``bsn_valid`` for scrub hits: group separators (see ``is_id_sep``) are
/// skipped wherever they appear, since the scrub patterns fix the grouping.
pub(crate) fn bsn_valid_grouped(value: &str) -> bool {
    bsn_valid_with(value, is_id_sep)
}

fn bsn_valid_with(value: &str, is_sep: fn(char) -> bool) -> bool {
    let mut digits = [0u8; 9];
    let mut len = 0usize;
    for c in value.chars() {
        if is_sep(c) {
            continue;
        }
        if !c.is_ascii_digit() || len >= 9 {
            return false;
        }
        digits[len] = c as u8;
        len += 1;
    }
    if !(8..=9).contains(&len) {
        return false;
    }
    let mut padded = [b'0'; 9];
    padded[9 - len..].copy_from_slice(&digits[..len]);
    if padded == *b"000000000" {
        return false;
    }
    let weights: [i32; 9] = [9, 8, 7, 6, 5, 4, 3, 2, -1];
    let total: i32 = padded
        .iter()
        .enumerate()
        .map(|(i, &b)| (b - b'0') as i32 * weights[i])
        .sum();
    total % 11 == 0
}

/// SSA rejects: area 000/666/9xx, group 00, serial 0000.
/// Also drops obvious fakes (all-same digit, 123456789 / 987654321).
pub fn ssn_valid(value: &str) -> bool {
    ssn_valid_with(value, |c| matches!(c, '-' | ' ' | '.' | '/'))
}

/// ``ssn_valid`` for scrub hits: group separators (see ``is_id_sep``) are
/// skipped wherever they appear, since the scrub patterns fix the grouping.
pub(crate) fn ssn_valid_grouped(value: &str) -> bool {
    ssn_valid_with(value, is_id_sep)
}

fn ssn_valid_with(value: &str, is_sep: fn(char) -> bool) -> bool {
    let mut digits = [0u8; 9];
    let mut len = 0usize;
    for c in value.chars() {
        if is_sep(c) {
            continue;
        }
        if !c.is_ascii_digit() || len >= 9 {
            return false;
        }
        digits[len] = c as u8;
        len += 1;
    }
    if len != 9 {
        return false;
    }
    if ssn_obviously_fake(&digits) {
        return false;
    }
    let area = (digits[0] - b'0') as u32 * 100
        + (digits[1] - b'0') as u32 * 10
        + (digits[2] - b'0') as u32;
    let group = (digits[3] - b'0') as u32 * 10 + (digits[4] - b'0') as u32;
    let serial = (digits[5] - b'0') as u32 * 1000
        + (digits[6] - b'0') as u32 * 100
        + (digits[7] - b'0') as u32 * 10
        + (digits[8] - b'0') as u32;
    if area == 0 || area == 666 || area >= 900 {
        return false;
    }
    if group == 0 || serial == 0 {
        return false;
    }
    true
}

/// US ITIN for scrub hits: 9 digits starting with 9, 4th–5th digits in
/// 50–65, 70–88, 90–92 or 94–99 (89 / 93 are other TINs). Group separators
/// (see ``is_id_sep``) are skipped, since the scrub patterns fix the grouping.
///
/// IRS, IRM 3.21.263: <https://www.irs.gov/irm/part3/irm_03-021-263r>
pub(crate) fn itin_valid_grouped(value: &str) -> bool {
    let mut digits = [0u8; 9];
    let mut len = 0usize;
    for c in value.chars() {
        if is_id_sep(c) {
            continue;
        }
        if !c.is_ascii_digit() || len >= 9 {
            return false;
        }
        digits[len] = c as u8 - b'0';
        len += 1;
    }
    if len != 9 || digits[0] != 9 {
        return false;
    }
    let group = digits[3] * 10 + digits[4];
    matches!(group, 50..=65 | 70..=88 | 90..=92 | 94..=99)
}

/// US EIN for scrub hits: 9 digits whose 2-digit prefix the IRS has issued.
/// Only `00`, `70` and `79` were never issued. Prefixes no longer assigned
/// were still issued and stay accepted, as does `69` (issued by mistake in
/// 2002). Group separators (see ``is_id_sep``) are skipped, since the scrub
/// pattern fixes the grouping.
///
/// Pinned against IRS "Valid EINs" (reviewed 2026-11-04,
/// <https://www.irs.gov/businesses/small-businesses-self-employed/valid-eins>)
/// and IRM 21.7.13.2.4.1 (<https://www.irs.gov/irm/part21/irm_21-007-013r>).
pub(crate) fn ein_valid_grouped(value: &str) -> bool {
    let digits: Vec<char> = value.chars().filter(|&c| !is_id_sep(c)).collect();
    if digits.len() != 9 || !digits.iter().all(char::is_ascii_digit) {
        return false;
    }
    !matches!((digits[0], digits[1]), ('0', '0') | ('7', '0') | ('7', '9'))
}

/// Belgian rijksregisternummer for scrub hits: 11 digits grouped
/// ``YY.MM.DD-SSS.CC``, mod-97 check digit against either the pre- or
/// post-2000 birth-year variant, with a plausible month (0-12) and day
/// (0-31). Group separators (see ``is_id_sep``) are skipped.
///
/// <https://nl.wikipedia.org/wiki/Rijksregisternummer>
pub(crate) fn be_nrn_valid_grouped(value: &str) -> bool {
    let mut digits = [0u32; 11];
    let mut len = 0usize;
    for c in value.chars() {
        if is_id_sep(c) {
            continue;
        }
        if !c.is_ascii_digit() || len >= 11 {
            return false;
        }
        digits[len] = c as u32 - '0' as u32;
        len += 1;
    }
    if len != 11 {
        return false;
    }
    let month = digits[2] * 10 + digits[3];
    let day = digits[4] * 10 + digits[5];
    if month > 12 || day > 31 {
        return false;
    }
    let n: u64 = digits[..9].iter().fold(0u64, |acc, &d| acc * 10 + d as u64);
    let check = (digits[9] * 10 + digits[10]) as u64;
    check == 97 - (n % 97) || check == 97 - ((2_000_000_000 + n) % 97)
}

/// UK NHS number for scrub hits: 10 digits, mod-11 check digit over weights
/// 10..2, where a remainder giving 10 is invalid. Repeated digits pass the
/// checksum and are rejected. Group separators (see ``is_id_sep``) are skipped.
///
/// NHS Data Dictionary: <https://www.datadictionary.nhs.uk/attributes/nhs_number.html>
pub(crate) fn nhs_valid_grouped(value: &str) -> bool {
    let mut digits = [0u32; 10];
    let mut len = 0usize;
    for c in value.chars() {
        if is_id_sep(c) {
            continue;
        }
        if !c.is_ascii_digit() || len >= 10 {
            return false;
        }
        digits[len] = c as u32 - u32::from(b'0');
        len += 1;
    }
    if len != 10 || digits.iter().all(|&d| d == digits[0]) {
        return false;
    }
    let total: u32 = digits[..9]
        .iter()
        .zip((2..=10u32).rev())
        .map(|(d, w)| d * w)
        .sum();
    let check = (11 - total % 11) % 11;
    check == digits[9]
}

fn ssn_obviously_fake(digits: &[u8; 9]) -> bool {
    if digits.iter().all(|&b| b == digits[0]) {
        return true;
    }
    digits == b"123456789" || digits == b"987654321"
}

/// German Steuer-IdNr: structure + mod-11/10 check digit (11 compact digits).
pub fn tax_id_valid(value: &str) -> bool {
    tax_id_valid_with(value, |_| false)
}

/// ``tax_id_valid`` for scrub hits: group separators (see ``is_id_sep``) are
/// skipped wherever they appear, since the scrub patterns fix the grouping.
pub(crate) fn tax_id_valid_grouped(value: &str) -> bool {
    tax_id_valid_with(value, is_id_sep)
}

fn tax_id_valid_with(value: &str, is_sep: fn(char) -> bool) -> bool {
    let mut buf = [0u8; 11];
    let mut len = 0usize;
    for c in value.chars() {
        if is_sep(c) {
            continue;
        }
        if !c.is_ascii_digit() || len >= 11 {
            return false;
        }
        buf[len] = c as u8;
        len += 1;
    }
    if len != 11 {
        return false;
    }
    if buf[0] == b'0' {
        return false;
    }
    let body = &buf[..10];
    let mut counts = [0u8; 10];
    for &b in body {
        counts[(b - b'0') as usize] += 1;
    }
    let mut repeat_kind = 0u8;
    let mut repeat_slots = 0u8;
    for &n in &counts {
        if n > 1 {
            repeat_slots += 1;
            repeat_kind = n;
        }
    }
    if repeat_slots != 1 || (repeat_kind != 2 && repeat_kind != 3) {
        return false;
    }
    let mut product: u32 = 10;
    for &b in body {
        let mut total = ((b - b'0') as u32 + product) % 10;
        if total == 0 {
            total = 10;
        }
        product = (2 * total) % 11;
    }
    let mut check = 11 - product;
    if check == 10 {
        check = 0;
    }
    check == (buf[10] - b'0') as u32
}

const NL_POSTCODE_REJECTS: &[&str] = &["SA", "SD", "SS"];

/// NL postcode `1234AB` / `1234 AB` with SA/SD/SS letter rejects.
pub fn nl_postcode_valid(value: &str) -> bool {
    let mut compact = [0u8; 6];
    let mut len = 0usize;
    for c in value.chars() {
        // Match Python/`\s`: strip any Unicode whitespace the detector may keep.
        if c.is_whitespace() {
            continue;
        }
        if !c.is_ascii() || len >= compact.len() {
            return false;
        }
        compact[len] = (c as u8).to_ascii_uppercase();
        len += 1;
    }
    if len != 6 {
        return false;
    }
    let compact = std::str::from_utf8(&compact).unwrap();
    if !nl_postcode_compact_re().is_match(compact) {
        return false;
    }
    !NL_POSTCODE_REJECTS.contains(&&compact[4..])
}

/// Royal Mail postcode areas, plus non-geographic `QC` and `GIR`.
const UK_POSTCODE_AREAS: &str = "\
AB AL B BA BB BD BH BL BN BR BS BT CA CB CF CH CM CO CR CT CV CW DA DD DE DG DH \
DL DN DT DY E EC EH EN EX FK FY G GL GU GY HA HD HG HP HR HS HU HX IG IM IP IV JE \
KA KT KW KY L LA LD LE LL LN LS LU M ME MK ML N NE NG NN NP NR NW OL OX PA PE PH \
PL PO PR QC RG RH RM S SA SE SG SK SL SM SN SO SP SR SS ST SW SY TA TD TF TN TQ TR \
TS TW UB W WA WC WD WF WN WR WS WV YO ZE GIR";

/// UK postcode `NW1 6XE`: the outward letters must be a known area, which
/// rejects product strings like `A4 2PK`.
pub fn uk_postcode_valid(value: &str) -> bool {
    let area = &value[..value.bytes().take_while(u8::is_ascii_uppercase).count()];
    UK_POSTCODE_AREAS
        .split_ascii_whitespace()
        .any(|a| a == area)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iban_nl_valid() {
        assert!(iban_valid("NL91ABNA0417164300"));
        assert!(iban_valid("NL91 ABNA 0417 1643 00"));
        assert!(iban_valid("NL91-ABNA-0417-1643-00"));
        assert!(iban_valid("Nl91 AbNa 0417 1643 00"));
        assert!(!iban_valid("NL91ABNA0417164301"));
    }

    #[test]
    fn luhn_visa_test() {
        assert!(luhn_valid("4111111111111111"));
        assert!(!luhn_valid("1234567812345678"));
    }

    #[test]
    fn imei_grouped() {
        assert!(imei_valid("49-015420-323751-8"));
        assert!(imei_valid("49 015420 323751 8"));
        assert!(imei_valid("49/015420/323751/8"));
        assert!(imei_valid("490154203237518"));
        assert!(!imei_valid("49-015420-323751-9"));
    }

    #[test]
    fn nl_passport_format() {
        assert!(nl_passport_valid("XR1001R58"));
        assert!(nl_passport_valid("xr1001r58"));
        assert!(!nl_passport_valid("XR1O01R58"));
        assert!(!nl_passport_valid("581001RXR"));
    }

    #[test]
    fn de_passport_format_only() {
        assert!(de_passport_valid("L01X00T47"));
        assert!(de_passport_valid("c01x00t47"));
        assert!(!de_passport_valid("LMNPRTVWX"));
    }

    #[test]
    fn de_passport_check_digit() {
        // BSI/ICAO 9303 specimen numbers.
        assert!(de_passport_valid("L01X00T471"));
        assert!(de_passport_valid("C01X00T478"));
        assert!(!de_passport_valid("L01X00T470"));
    }

    #[test]
    fn bsn_known() {
        assert!(bsn_valid("111222333"));
        assert!(!bsn_valid("123456789"));
    }

    #[test]
    fn ssn_rejects() {
        assert!(ssn_valid("078-05-1120"));
        assert!(!ssn_valid("000-12-3456"));
        assert!(!ssn_valid("123-00-1234"));
        assert!(!ssn_valid("123456789"));
        assert!(!ssn_valid("111111111"));
        assert!(!ssn_valid("987654321"));
    }

    #[test]
    fn bsn_hyphen_grouped() {
        assert!(bsn_valid("111-222-333"));
        assert!(bsn_valid("111.222.333"));
    }

    #[test]
    fn tax_id_known() {
        assert!(tax_id_valid("36574261809"));
        assert!(!tax_id_valid("36574261890"));
    }

    #[test]
    fn public_validators_keep_their_separator_rules() {
        // Scrub hits use the ``*_grouped`` variants; the public API does not
        // widen to every group separator.
        assert!(!tax_id_valid("36 574 261 809"));
        assert!(tax_id_valid_grouped("36 574 261 809"));
        assert!(!bsn_valid("111/222/333"));
        assert!(bsn_valid("111-222-333"));
        assert!(bsn_valid_grouped("111\u{2013}222\u{2013}333"));
        assert!(!ssn_valid("219\u{2013}09\u{2013}9999"));
        assert!(ssn_valid_grouped("219\u{2013}09\u{2013}9999"));
    }

    #[test]
    fn be_nrn_known() {
        assert!(be_nrn_valid_grouped("85.07.30-033.28"));
        assert!(be_nrn_valid_grouped("85 07 30-033 28"));
        assert!(be_nrn_valid_grouped("05.07.15-123.95"));
        assert!(!be_nrn_valid_grouped("85.07.30-033.29"));
        assert!(!be_nrn_valid_grouped("85.13.30-033.28"));
        assert!(!be_nrn_valid_grouped("85.07.32-033.28"));
        assert!(!be_nrn_valid_grouped("8507300332"));
        assert!(be_nrn_valid_grouped("85.00.30-033.76"));
        assert!(be_nrn_valid_grouped("85.07.00-028.60"));
    }

    #[test]
    fn itin_groups() {
        assert!(itin_valid_grouped("912-70-1234"));
        assert!(itin_valid_grouped("900\u{2013}50\u{2013}0001"));
        assert!(itin_valid_grouped("999 99 9999"));
        assert!(!itin_valid_grouped("912-89-1234"));
        assert!(!itin_valid_grouped("912-93-1234"));
        assert!(!itin_valid_grouped("912-49-1234"));
        assert!(!itin_valid_grouped("812-70-1234"));
        assert!(!itin_valid_grouped("912-70-123"));
    }

    #[test]
    fn ein_prefixes() {
        assert!(ein_valid_grouped("12-3456789"));
        assert!(ein_valid_grouped("69-1234567"));
        assert!(ein_valid_grouped("01\u{2013}2345678"));
        assert!(!ein_valid_grouped("00-1234567"));
        assert!(!ein_valid_grouped("70-1234567"));
        assert!(!ein_valid_grouped("79-1234567"));
        assert!(!ein_valid_grouped("12-345678"));
    }

    #[test]
    fn nl_postcode() {
        assert!(nl_postcode_valid("1012 AB"));
        assert!(nl_postcode_valid("2511VA"));
        assert!(!nl_postcode_valid("1234 SA"));
        // Detector `\s` can match NBSP; validator must still accept.
        assert!(nl_postcode_valid("1012\u{00a0}AB"));
    }

    #[test]
    fn uk_postcode() {
        assert!(uk_postcode_valid("NW1 6XE"));
        assert!(uk_postcode_valid("GU30 7RS"));
        assert!(uk_postcode_valid("EC1A 1BB"));
        assert!(uk_postcode_valid("GIR 0AA"));
        assert!(!uk_postcode_valid("A4 2PK"));
        assert!(!uk_postcode_valid("PS5 1TB"));
        // Real area, so masked; see `AMBIGUOUS` in eval/generators.py.
        assert!(uk_postcode_valid("M2 1TB"));
    }

    #[test]
    fn iban_unicode_space() {
        assert!(iban_valid("NL91\u{00a0}ABNA0417164300"));
    }
}
