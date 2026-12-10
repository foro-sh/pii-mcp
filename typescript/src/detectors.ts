/**
 * Pattern detectors: regex + checksum where one exists.
 *
 * Ported from foro-sh/platform ``infra/templates/foro-pii.mts``. Detector order
 * matters — earlier matches become digit-free placeholders before looser
 * numeric detectors run.
 *
 * Patterns:
 * - Email uses bounded quantifiers (unbounded local-part ``+`` is ReDoS-prone)
 *   and ``(?!@)`` so glued addresses (``a@b.comc@d.com``) backtrack to two hits.
 *   Local part, domain labels, and TLD accept Unicode letters (EAI / IDN).
 *   When a TLD absorbs a following IBAN/card/IP/MAC/location, the match is
 *   shortened so both hits still redact.
 * - Percent-encoded email (``ada%2Bnews%40example.com``, as query strings and
 *   URL userinfo carry it): ``%40`` between a local part and a dotted domain is
 *   masked whole. Only escapes an address can hold (``+ - . _`` and non-ASCII
 *   bytes) belong to it, so ``%3D`` / ``%2F`` / ``%2C`` / ``%22`` end it like the
 *   characters they stand for, and ``%40babel%2Fcore`` is left alone.
 * - Spaced IBANs use separate upper- and lower-case optional-space patterns so a
 *   trailing word is not swallowed by a mixed-case class. Further patterns allow
 *   mixed case and hyphen/tab/nbsp/slash separators, plus a single hyphen after
 *   check digits. Soft hyphens and zero-width characters are stripped before
 *   IBAN matching.
 * - Credit cards include 4-4-4-4-x (17–19 digits), Amex 4-6-5, Diners 4-6-4
 *   groupings as well as 4-4-4-x and compact; Luhn plus an issuer-prefix gate
 *   (2–6, or 15 digits) keeps ms timestamps / ISBN-13s from matching;
 *   grouped forms also accept tab, nbsp, ideographic space, unicode dashes,
 *   ``.``, and ``/``; zero-width characters are stripped before matching.
 * - BIC/SWIFT: 8 or 11 alnum with ISO 3166-1 country letters (AP: financial data).
 * - MAC: colon/dash IEEE, Cisco dotted, and Huawei/H3C ``aabb-ccdd-eeff`` (with a
 *   hex letter) forms (AP: device MAC is personal data).
 *   A label colon (``mac:aa:bb:…``) is allowed; a preceding hex group is not.
 * - IMEI: hyphen/space-grouped 15-digit forms with Luhn (AP: gegevens over
 *   elektronische communicatie / device identifiers). Compact 15-digit IMEIs
 *   that are also Luhn-valid collide with Amex and stay under ``credit_card``.
 * - IP: IPv6 with an embedded dotted quad (``::ffff:a.b.c.d``, NAT64
 *   ``64:ff9b::a.b.c.d``) is matched whole before bare IPv4, so bare IPv4 may
 *   follow a label colon (``host:10.0.0.1``); leading zeros in octets are
 *   accepted (``192.168.001.001``).
 * - Location: decimal lat/lon pairs with ≥3 fractional digits, optional
 *   ``N``/``S``/``E``/``W`` hemisphere letters, and range checks (AP lists
 *   locatiegegevens as privacy-sensitive). Pairs with both |values| <= 1 are
 *   rejected (open ocean; embedding / weight vectors). Degrees-minutes(-seconds)
 *   pairs need a degree sign, minute mark, and hemisphere letter per half.
 * - US SSN: hyphen/space/dot/slash or compact 9-digit with SSA area/group/serial
 *   rejects, plus obvious fakes (all-same digit, 123456789 / 987654321). Grouped
 *   SSN / BSN forms also accept nbsp, thin / narrow nbsp, and unicode dashes.
 * - US ITIN (``tax_id``): grouped ``9XX-XX-XXXX`` only (hyphen, space, nbsp, or
 *   unicode dash), first digit 9 and 4th–5th digits in the IRS ITIN ranges. The
 *   compact form collides with BSNs and 9-digit invoice numbers.
 * - UK NHS number (``ssn``): grouped ``943 476 5919`` / ``943-476-5919`` only
 *   (space, nbsp, hyphen or unicode dash) with the mod-11 check digit. No NHS
 *   number starts with 0, so NL trunk-``0`` phone numbers are not taken. The
 *   compact form collides with Unix timestamps. After a lone ``1`` and a
 *   separator it is a NANP number with country code (``1-943-476-5919``) and is
 *   left to the phone detector.
 * - UK National Insurance number (``ssn``): two prefix letters, six digits and
 *   a suffix ``A``–``D``, any case, compact ``AB123456C`` or with a space after
 *   the prefix, between digit pairs and before the suffix (``AB 12 34 56 C``,
 *   ``AB 123456 C``, ``AB 12 34 56C``). ``AB 123456 C`` needs an uppercase
 *   prefix, and the suffix may be left off only in ``AB 12 34 56`` with an
 *   uppercase prefix. HMRC prefix rules reject ``QQ`` (the placeholder prefix),
 *   ``GB``, ``ZZ`` and other unissued prefixes. A compact hit next to ``-`` or
 *   before ``=`` (order refs, base64 padding), or a suffixless hit followed by
 *   another digit group, is left alone; URL path segments (``/ni/AB123456C``)
 *   are masked.
 * - UK VAT number (``vat_id``): uppercase ``GB`` or ``XI`` + 9 digits, compact
 *   or printed ``GB 123 4567 82`` (single space or nbsp between groups), with
 *   an optional 3-digit branch suffix (``GB 123 4567 82 001``) that is not part
 *   of the check. HMRC mod-97 check over the 9 digits with weights
 *   ``8 7 6 5 4 3 2 10 1``: remainder 0, or 42 / 55 when the first three
 *   digits are 100 or above (python-stdnum ``stdnum/gb/vat.py``). Government
 *   and health-authority numbers (``GBGD`` / ``GBHA``) have no check and are
 *   left out.
 * - German Steuer-IdNr (tax_id): 11 digits, compact or grouped ``12 345 678 901``,
 *   with structure + mod-11/10 check.
 * - German USt-IdNr (``vat_id``): uppercase ``DE`` + 9 digits, compact or
 *   grouped ``DE 136 695 976``, with ISO 7064 MOD 11,10 check.
 * - German ID card / passport document number (``passport``): 9 chars from
 *   the alphabet ``C F G H J K L M N P R T V W X Y Z 0-9`` (vowels and digit
 *   look-alikes excluded; BSI TR-03110 / ICAO Doc 9303), first letter one of
 *   ``L M N P R T V W X Y`` (ID card, issued since Nov 2010) or
 *   ``C F G H J K`` (passport) — not distinguished further, both mask as
 *   ``passport``, same as the NL counterpart. An optional 10th MRZ check
 *   digit (ICAO 9303: weights 7-3-1 cyclic, ``A``=10 .. ``Z``=35, sum mod 10)
 *   is validated when present; without it the match is format-only. At least
 *   one digit is required in the 9-char number, which rejects all-letter
 *   license-key-shaped strings. A hit next to ``-`` or before ``=`` (order
 *   refs, base64 padding) is left alone, same guard as the NINO detector.
 * - NL BTW-id (``vat_id``): ``NL`` + 9 digits + ``B`` + 2 digits with optional
 *   spaces/dots (format only — post-2020 sole-trader ids are not elfproef-gated).
 * - NL passport / ID-card number (``passport``): 9-char RvIG document number
 *   (``[A-Za-z]{2}[0-9A-Za-z]{6}[0-9]``, letter O forbidden after uppercasing)
 *   — national identificatienummer alongside BSN; format only, no check digit.
 * - NL postcode (``address``): ``1234 AB`` / ``1234AB`` with uppercase letters
 *   only and SA/SD/SS rejects — structured fragment, not street-address NER.
 * - UK postcode (``address``): ``NW1 6XE`` / ``EC1A 1BB``, uppercase, spaced
 *   (compact ``NW16XE`` collides with ordinary tokens). The outward letters
 *   must be a Royal Mail area, which rejects ``A4 2PK`` / ``PS5 1TB``.
 * - Street address (``address``): street name + house number per pack. ``nl``:
 *   a capitalized word ending in
 *   ``straat``/``str.``/``laan``/``weg``/``gracht``/… then the number
 *   (``Kerkstraat 12``), ``Grote``/``Oude``/``Nieuwe``/… before
 *   ``Markt``/``Gracht``/… (``Grote Markt 1``), or ``Laan van`` + name (``Laan
 *   van Meerdervoort 52``); ``de``: ``-straße``/``-str.``/``-weg``/``-ring``/…
 *   or an ``-er`` adjective / hyphen before ``Straße``/``Allee``/``Platz``/…
 *   (``Berliner Straße 17``, ``Hauptstr.5``); ``en``: number, 1–3 capitalized
 *   words, then ``Street``/``Road``/``Avenue``/… or an abbreviation with an
 *   optional dot (``221B Baker Street``, ``5 Elm Ct.``). Up to three
 *   capitalized words before the street word are taken with it. A bare street
 *   name without a number is not flagged. Recall comes first: a word that ends
 *   in a street suffix is masked with its number (``Keypad 3``, ``Supermarkt
 *   24``). Up to three spaces, tabs, or no-break spaces separate street and
 *   number, or a comma plus one to three of them (``Birkhahnstraße, 676``,
 *   ``518, Hollywater Road``). A comma with no space after it is a CSV field
 *   separator, so ``id,Kerkstraat,2024-01-15`` keeps the bare street name
 *   clean. The comma form inherits that same over-masking rather than a
 *   separate rule, so ``Chapter 12, Main Street`` and ``Kerkstraat, 2024``
 *   mask exactly as their comma-less twins already do; a year reject would
 *   have to drop the comma-less form too and would leak four-digit house
 *   numbers. German function words that end in ``-er`` (``Der``, ``Hier``,
 *   ``Oder``, …) do not start a DE match. House numbers may carry up to three
 *   letters and a range (``12bis``, ``221-223``), after an optional
 *   ``Nr.``/``no`` in ``nl`` and ``de``. ``\b`` is ASCII in every backend.
 * - NL kenteken (``license_plate``): hyphenated RDW sidecodes 1–14 (case-
 *   insensitive), with SA/SD/SS letter-pair rejects.
 * - Phone packs: international (any active pack; a ``(0)`` trunk may sit
 *   between groups, and a run of groups past 15 digits is masked whole since
 *   it holds more than one number), NL national (allows ``/`` and parentheses; rejects hex-digest glue),
 *   NANP, DE national (DE excludes exact Dutch ``06…`` 10-digit mobiles; same
 *   hex-glue guard). All phone forms also accept nbsp, thin / narrow nbsp, and
 *   unicode dashes between groups. The international form also reads URL
 *   encoding: ``%2B`` for the leading ``+``, ``%20`` / ``%28`` / ``%29`` between
 *   groups, and the ``+`` that form encoding writes for a space
 *   (``%2B31+6+12345678``), except after a literal leading ``+``. It may start
 *   right after an escape (``tel%3A%2B31…``).
 * - BSN spaced/dotted/hyphenated ``111-222-333`` groups.
 * - BE rijksregisternummer (``bsn``): grouped ``YY.MM.DD-SSS.CC`` only (dot,
 *   space, nbsp, or hyphen between any of the five groups), mod-97 check
 *   digit against either the pre- or post-2000 birth-year variant, with a
 *   plausible month (0-12) and day (0-31). The compact 11-digit form is left
 *   alone: it collides with German tax ids and 11-digit phone numbers too
 *   often for the checksum alone to gate it. Four dot-separated groups
 *   with another separator in the remaining gap (``85.07.30.033 28``,
 *   ``85 07.30.033.28``) are an IPv4 shape, which the universal IP detector
 *   masks first.
 * - Date of birth (``date_of_birth``): a date right after a birth label on
 *   the same line (``en`` DOB / D.O.B. / date of birth / birth date / born
 *   (on); ``nl`` geboren (op) / geboortedatum / geb. (op) / geb.datum;
 *   ``de`` geboren (am) / Geburtsdatum / geb. (am) / Geb.-Datum / Geb.
 *   Datum; any case, English words joined by up to three spaces, ``_`` or
 *   ``-``, or nothing). Numeric ``Y-M-D`` / ``D-M-Y`` / ``M-D-Y`` (also
 *   spaced, or eight bare digits) or a month name with a day and year;
 *   markup, short tags and an ``is`` / ``ist`` may sit between label and
 *   date. Only the date is masked. A date followed by more digits is left
 *   alone. A payload key is not a label: ``scrubPayload`` scrubs each value
 *   on its own. Same rules as the Python module docstring.
 * - Secrets (``secret``, runs first): vendor-prefixed keys and JWTs bounded by
 *   non-``[A-Za-z0-9_-]``, plus the credential after ``Bearer`` (any case)
 *   when it is 16+ chars with a digit or a non-initial uppercase letter.
 *
 * ``UNIVERSAL_DETECTORS`` (secret, email, IBAN, credit card, BIC, MAC, IMEI, IP, location)
 * always run; locale detectors are selected by ``languages=`` in the scrub layer.
 */

import { isIP } from "node:net";

import { PiiScrubError } from "./types.js";

export type PiiCategory =
  | "email"
  | "iban"
  | "credit_card"
  | "bic"
  | "mac"
  | "imei"
  | "ip"
  | "location"
  | "bsn"
  | "ssn"
  | "tax_id"
  | "vat_id"
  | "passport"
  | "phone"
  | "address"
  | "license_plate"
  | "date_of_birth"
  | "secret";

export interface Detector {
  readonly type: PiiCategory;
  scrub(text: string): { text: string; count: number };
}

const SENTINEL_FIRST = 0xe000;
const SENTINEL_RANGE = 0xf8ff - SENTINEL_FIRST + 1;

interface MaskContext {
  input: string;
  types: ReadonlySet<string> | null;
  allow: ReadonlySet<string>;
  replace: ((type: PiiCategory, value: string) => string) | undefined;
  sentinel: string | null;
  kept: string[];
}

let maskContext: MaskContext | null = null;

/**
 * Run ``fn`` with a mask policy, then put protected spans back.
 *
 * A match whose type is not in ``types``, or whose lower-cased value is in
 * ``allow`` (never for ``secret``), is *protected*: it is swapped for a
 * three-code-point private-use token instead of its placeholder, so later
 * detectors cannot match into it, and restored once every detector has run.
 * The token's lead code point is the first one in U+E000..U+F8FF absent from
 * ``input``, chosen at the first protected match, so restoring never touches
 * private-use text the caller sent.
 *
 * ``replace``, when given, swaps an unprotected match for
 * ``replace(type, value)`` instead of its fixed placeholder (reversible
 * pseudonymisation) and is never consulted for a protected match. Its return
 * value goes through the same reservation as a protected span, so a later
 * detector in this pass sees only the private-use placeholder, never the
 * caller's substitution text — a token shaped like a phone number or IBAN
 * (or one that embeds the raw value, for a caller's own round trip) cannot
 * be re-matched and mangled by a detector that runs after this one.
 *
 * ``replace`` is the first caller-supplied code ``mask()`` ever runs, so a
 * ``replace`` that itself calls back into ``scrubText``/``scrubPayload``
 * nests one policy inside another on the same (module-level) context slot;
 * the outer call's own ``ctx`` is saved and restored around ``fn()`` so a
 * nested call unwinding does not null it out from under the outer one.
 */
export function withMaskPolicy(
  input: string,
  types: ReadonlySet<string> | null,
  allow: ReadonlySet<string>,
  replace: ((type: PiiCategory, value: string) => string) | undefined,
  fn: () => string,
): string {
  const outer = maskContext;
  const ctx: MaskContext = { input, types, allow, replace, sentinel: null, kept: [] };
  maskContext = ctx;
  try {
    const out = fn();
    return ctx.sentinel === null ? out : restoreKept(out, ctx.sentinel, ctx.kept);
  } finally {
    maskContext = outer;
  }
}

function restoreKept(text: string, sentinel: string, kept: readonly string[]): string {
  let out = "";
  for (let i = 0; i < text.length; i += 1) {
    if (text[i] === sentinel && i + 2 < text.length) {
      const hi = text.charCodeAt(i + 1) - SENTINEL_FIRST;
      const lo = text.charCodeAt(i + 2) - SENTINEL_FIRST;
      const index = hi * SENTINEL_RANGE + lo;
      if (hi >= 0 && hi < SENTINEL_RANGE && lo >= 0 && lo < SENTINEL_RANGE && index < kept.length) {
        out += kept[index];
        i += 2;
        continue;
      }
    }
    out += text[i];
  }
  return out;
}

function freeSentinel(input: string): string {
  for (let code = SENTINEL_FIRST; code < SENTINEL_FIRST + SENTINEL_RANGE; code += 1) {
    const ch = String.fromCharCode(code);
    if (!input.includes(ch)) {
      return ch;
    }
  }
  throw new PiiScrubError("no unused private-use character to protect a value with");
}

/**
 * Reserve ``finalText`` behind a three-code-point private-use token so no
 * later detector in this pass can match into it, and queue it for
 * ``restoreKept`` once every detector has run.
 */
function reserve(ctx: MaskContext, finalText: string): string {
  if (ctx.kept.length >= SENTINEL_RANGE * SENTINEL_RANGE) {
    throw new PiiScrubError("too many protected values in one string");
  }
  ctx.sentinel ??= freeSentinel(ctx.input);
  const index = ctx.kept.length;
  ctx.kept.push(finalText);
  return (
    ctx.sentinel +
    String.fromCharCode(SENTINEL_FIRST + Math.floor(index / SENTINEL_RANGE)) +
    String.fromCharCode(SENTINEL_FIRST + (index % SENTINEL_RANGE))
  );
}

/** Return what replaces a detected ``value``: its ``placeholder``/``replace`` result (``masked``) or a protect token. */
function mask(placeholder: string, value: string): { text: string; masked: boolean } {
  const ctx = maskContext;
  if (ctx === null) {
    return { text: placeholder, masked: true };
  }
  const type = placeholder.slice(1, -1).toLowerCase() as PiiCategory;
  const protect =
    (ctx.types !== null && !ctx.types.has(type)) ||
    (type !== "secret" && ctx.allow.has(value.toLowerCase()));
  if (protect) {
    return { text: reserve(ctx, value), masked: false };
  }
  if (ctx.replace === undefined) {
    return { text: placeholder, masked: true };
  }
  return { text: reserve(ctx, ctx.replace(type, value)), masked: true };
}

function cloneRegExp(pattern: RegExp): RegExp {
  return new RegExp(pattern.source, pattern.flags);
}

function replaceMatches(
  text: string,
  pattern: RegExp,
  placeholder: string,
  isValid?: (value: string) => boolean,
  retry = false,
  acceptEnd?: (text: string, start: number, end: number) => number,
): { text: string; count: number } {
  let count = 0;
  const re = cloneRegExp(pattern);
  if (acceptEnd !== undefined) {
    // ``acceptEnd`` returns where the replacement ends (``start`` rejects),
    // like Python ``accept_end`` / Rust ``replace_matches_end``: a grouped hit
    // that swallowed a trailing word is cut back to the part that validates,
    // or a hit is re-measured against the text (and may end past the match).
    let out = "";
    let last = 0;
    for (let m = re.exec(text); m !== null; m = re.exec(text)) {
      const end = acceptEnd(text, m.index, m.index + m[0].length);
      if (end === m.index) {
        if (retry || m[0].length === 0) {
          re.lastIndex = m.index + 1;
        }
        continue;
      }
      const r = mask(placeholder, text.slice(m.index, end));
      out += text.slice(last, m.index) + r.text;
      last = end;
      re.lastIndex = last;
      if (r.masked) count += 1;
    }
    return { text: out + text.slice(last), count };
  }
  if (retry && isValid !== undefined) {
    // Resume a rejected match at start + 1 so an overlapping bogus candidate
    // (``2024 4111 1111 1111`` failing Luhn) does not swallow the real hit.
    let out = "";
    let last = 0;
    for (let m = re.exec(text); m !== null; m = re.exec(text)) {
      if (!isValid(m[0])) {
        re.lastIndex = m.index + 1;
        continue;
      }
      const r = mask(placeholder, m[0]);
      out += text.slice(last, m.index) + r.text;
      last = re.lastIndex;
      if (r.masked) count += 1;
    }
    return { text: out + text.slice(last), count };
  }
  const out = text.replace(re, (value) => {
    if (isValid !== undefined && !isValid(value)) {
      return value;
    }
    const r = mask(placeholder, value);
    if (r.masked) count += 1;
    return r.text;
  });
  return { text: out, count };
}

// Scripts written without spaces (Thai, Lao, Tibetan, Myanmar, Khmer, kana,
// Bopomofo, CJK, Hangul, fullwidth forms) glue prose straight onto an
// address (``请发送至ada@example.com以便``), so a TLD is either all such
// script or free of it, and one such letter after the TLD ends the address.
// The local part may mix scripts (``田中123@``): glued prose before it is
// over-masked rather than a name part leaked.
const UNSPACED_SCRIPTS = String.raw`\u0e00-\u0eff\u0f00-\u0fff\u1000-\u109f\u1100-\u11ff\u1780-\u17ff\u3000-\u31ff\u3400-\u4dbf\u4e00-\u9fff\ua960-\ua97f\uac00-\ud7ff\uf900-\ufaff\uff00-\uffef\u{20000}-\u{3ffff}`;
const UNSPACED_CHAR_RE = new RegExp(`[${UNSPACED_SCRIPTS}]`, "u");
// One local-part char class, shared with ``findEmail``'s backward walk.
const EMAIL_LOCAL_CLASS = String.raw`[\p{L}\p{N}_.%+\-]`;
const EMAIL_LOCAL = `${EMAIL_LOCAL_CLASS}{1,64}`;
// TLD chars are Python's ``[^\W\d_]``: letters plus letter-like / other
// numerics (``Ⅻ``, ``²``), so every backend masks the same span.
const EMAIL_TLD = String.raw`(?:(?:(?![${UNSPACED_SCRIPTS}])[\p{L}\p{Nl}\p{No}]){2,24}|(?:(?=[${UNSPACED_SCRIPTS}])[\p{L}\p{Nl}\p{No}]){2,24})`;

// Letters and digits are Unicode (EAI / IDN: ``josé@example.com``,
// ``ada@münchen.de``), matching Python's ``\w`` / ``[^\W_]``.
const EMAIL_RE = new RegExp(
  String.raw`${EMAIL_LOCAL}@[\p{L}\p{N}\-]{1,63}(?:\.[\p{L}\p{N}\-]{1,63})*\.${EMAIL_TLD}(?!@)`,
  "gu",
);

const EMAIL_NEXT_PII_RE = new RegExp(
  String.raw`^(?:[A-Za-z]{2}\d{2}[A-Za-z0-9]|\d{13,19}|\d{3}[- ./]?\d{2}[- ./]?\d{4}|\d{3}[ .]\d{3}[ .]\d{3}|\d{8,9}(?!\d)|(?:\d{1,3}\.){3}\d{1,3}|\d{1,3}\.\d{3,8}|[0-9A-Fa-f]{2}([-:/.])[0-9A-Fa-f]{2}|(?:[0-9A-Fa-f]{3,4}:|::)|${EMAIL_LOCAL}@|[+0]\d)`,
  "u",
);

/** True when ``i`` falls between the two halves of a surrogate pair. */
function insideSurrogatePair(text: string, i: number): boolean {
  const unit = text.charCodeAt(i);
  const prev = text.charCodeAt(i - 1);
  return unit >= 0xdc00 && unit <= 0xdfff && prev >= 0xd800 && prev <= 0xdbff;
}

/** The whole character at ``i`` (both halves of an astral one). */
function charAt(text: string, i: number): string {
  return String.fromCodePoint(text.codePointAt(i)!);
}

function emailEndOk(text: string, end: number): boolean {
  if (end >= text.length) {
    return true;
  }
  const ch = charAt(text, end);
  if (ch === "@") {
    return false;
  }
  if (!/[\p{L}\p{N}]/u.test(ch) || UNSPACED_CHAR_RE.test(ch)) {
    return true;
  }
  return EMAIL_NEXT_PII_RE.test(text.slice(end));
}

const EMAIL_FULL_RE = new RegExp(`^(?:${EMAIL_RE.source})$`, "u");

/** ``cand`` is one whole address (Python ``EMAIL_RE.fullmatch``). */
function isFullEmail(cand: string): boolean {
  return EMAIL_FULL_RE.test(cand);
}

// How far back from a greedy email end to look for a clean shorter one
// (24-char TLD + 63-char label, with room); bounds the per-end full match.
const EMAIL_SHORTEN_SPAN = 128;

function emailShouldPeel(text: string, start: number, end: number): boolean {
  for (let tryEnd = end - 1; tryEnd > start; tryEnd -= 1) {
    if (insideSurrogatePair(text, tryEnd)) {
      continue;
    }
    if (!/\p{L}/u.test(charAt(text, tryEnd))) {
      break;
    }
    if (EMAIL_NEXT_PII_RE.test(text.slice(tryEnd)) && isFullEmail(text.slice(start, tryEnd))) {
      return true;
    }
  }
  return false;
}

const EMAIL_DOMAIN_RUN_RE = /[\p{L}\p{N}.\-]*/uy;

const EMAIL_LOCAL_CHAR_RE = new RegExp(EMAIL_LOCAL_CLASS, "u");
const EMAIL_STICKY_RE = new RegExp(EMAIL_RE.source, "uy");

/**
 * Leftmost ``EMAIL_RE`` match at or after ``pos``. Unicode letter classes make
 * every word of long prose a local-part candidate, so the regex is anchored
 * per ``@`` instead of searched: a match for this ``@`` starts at the leftmost
 * local-part char before it (64 code points at most, never past ``pos`` or an
 * earlier ``@``), and whether it matches depends only on the domain after the
 * ``@``. Taking the ``@``s in order keeps the whole-text search result, since
 * a match for one ``@`` starts before any match for the next.
 */
function findEmail(text: string, pos: number): [number, number] | null {
  let dot = -1;
  for (let at = text.indexOf("@", pos); at !== -1; at = text.indexOf("@", at + 1)) {
    EMAIL_DOMAIN_RUN_RE.lastIndex = at + 1;
    EMAIL_DOMAIN_RUN_RE.exec(text);
    const runEnd = EMAIL_DOMAIN_RUN_RE.lastIndex;
    // No dot in the domain run: no TLD, so no address at this ``@``. The next
    // dot is cached so dot-free text with many ``@`` stays linear.
    if (dot !== Infinity && dot <= at) {
      dot = text.indexOf(".", at + 1);
      if (dot === -1) {
        dot = Infinity;
      }
    }
    if (dot >= runEnd) {
      continue;
    }
    let start = at;
    for (let n = 0; n < 64 && start > pos; n += 1) {
      const prev = insideSurrogatePair(text, start - 1) ? start - 2 : start - 1;
      if (prev < pos || !EMAIL_LOCAL_CHAR_RE.test(charAt(text, prev))) {
        break;
      }
      start = prev;
    }
    if (start === at) {
      continue;
    }
    EMAIL_STICKY_RE.lastIndex = start;
    const m = EMAIL_STICKY_RE.exec(text);
    if (m !== null) {
      return [start, start + m[0].length];
    }
  }
  return null;
}

const PERCENT_ESCAPE_RE = /^%[0-9A-Fa-f]{2}$/;
const HIGH_BYTE_ESCAPE = "%[89A-Fa-f][0-9A-Fa-f]";
const ENCODED_LOCAL_ESCAPE_RE = new RegExp(`^(?:%2[BbDdEe]|%5[Ff]|${HIGH_BYTE_ESCAPE})$`);
const ENCODED_LABEL = String.raw`(?:[\p{L}\p{N}\-]|${HIGH_BYTE_ESCAPE}){1,63}`;
const ENCODED_DOMAIN_RE = new RegExp(
  String.raw`${ENCODED_LABEL}(?:\.${ENCODED_LABEL})*\.${EMAIL_TLD}`,
  "uy",
);

/**
 * Start of the local part that ends at ``at`` (``at`` itself when empty).
 *
 * Walks back at most 64 characters or escapes, never past ``floor``, and stops
 * at an escape that cannot be part of an address, so the hex digits of the
 * ``%3D`` in ``email%3Dada%40example.com`` are not read as its name.
 */
function encodedLocalStart(text: string, at: number, floor: number): number {
  let start = at;
  for (let n = 0; n < 64 && start > floor; n += 1) {
    const escape = start - 3 >= floor ? text.slice(start - 3, start) : "";
    if (PERCENT_ESCAPE_RE.test(escape)) {
      if (!ENCODED_LOCAL_ESCAPE_RE.test(escape)) {
        break;
      }
      start -= 3;
      continue;
    }
    const prev = insideSurrogatePair(text, start - 1) ? start - 2 : start - 1;
    if (prev < floor || text[prev] === "%" || !EMAIL_LOCAL_CHAR_RE.test(charAt(text, prev))) {
      break;
    }
    start = prev;
  }
  return start;
}

/** Mask addresses whose ``@`` is percent-encoded (``ada%40example.com``). */
function scrubEncodedEmail(text: string): { text: string; count: number } {
  let count = 0;
  let out = "";
  let last = 0;
  for (let at = text.indexOf("%40"); at !== -1; at = text.indexOf("%40", at + 3)) {
    const start = encodedLocalStart(text, at, last);
    if (start === at) {
      continue;
    }
    ENCODED_DOMAIN_RE.lastIndex = at + 3;
    if (!ENCODED_DOMAIN_RE.test(text)) {
      continue;
    }
    const end = ENCODED_DOMAIN_RE.lastIndex;
    const r = mask("[EMAIL]", text.slice(start, end));
    out += text.slice(last, start) + r.text;
    last = end;
    if (r.masked) count += 1;
  }
  return { text: out + text.slice(last), count };
}

function scrubLiteralEmail(text: string): { text: string; count: number } {
  let count = 0;
  const parts: string[] = [];
  let last = 0;
  let pos = 0;
  let found: [number, number] | null;
  while ((found = findEmail(text, pos)) !== null) {
    const start = found[0];
    let end = found[1];
    if (!emailEndOk(text, end) || emailShouldPeel(text, start, end)) {
      let shortened: number | null = null;
      // A clean shorter end sits within a TLD and a label of the greedy one;
      // past EMAIL_SHORTEN_SPAN code points the fallback masks it as found.
      let span = 1;
      for (let tryEnd = end - 1; tryEnd > start && span < EMAIL_SHORTEN_SPAN; tryEnd -= 1) {
        if (insideSurrogatePair(text, tryEnd)) {
          continue;
        }
        span += 1;
        if (isFullEmail(text.slice(start, tryEnd)) && emailEndOk(text, tryEnd)) {
          shortened = tryEnd;
          break;
        }
      }
      // No clean shorter end (letters glued after the TLD): mask the match as
      // found rather than leak the address.
      if (shortened !== null) {
        end = shortened;
      }
    }
    const r = mask("[EMAIL]", text.slice(start, end));
    parts.push(text.slice(last, start));
    parts.push(r.text);
    last = end;
    pos = end;
    if (r.masked) count += 1;
  }
  if (last === 0) {
    return { text, count: 0 };
  }
  parts.push(text.slice(last));
  return { text: parts.join(""), count };
}

function scrubEmail(text: string): { text: string; count: number } {
  const literal = scrubLiteralEmail(text);
  const encoded = scrubEncodedEmail(literal.text);
  return { text: encoded.text, count: literal.count + encoded.count };
}

export const emailDetector: Detector = { type: "email", scrub: scrubEmail };

// Unicode Zs separators commonly used in OCR / rich text (thin/figure/nbsp…).
const SEP_SPACE_CHARS = String.raw` \t\r\n\xa0\u2000-\u200a\u202f\u3000`; // class body
const SEP_SPACE = `[${SEP_SPACE_CHARS}]`;
const INVISIBLE = /[\u00ad\u200b\u200c\u200d\ufeff]/g;
// Group separators word processors / PDFs substitute for a typed space or
// hyphen in ids and phone numbers: nbsp, thin / narrow nbsp, unicode dashes
// and the minus sign. Character-class fragments, shared by both.
const GROUP_SPACES = String.raw`\xa0\u2009\u202f`;
const GROUP_DASHES = String.raw`\u2010-\u2015\u2212`;

const IBAN_RES = [
  // Allow after digits (card|IBAN glue); still reject mid-letter (xNL91…).
  /(?<![A-Za-z])[A-Za-z]{2}\d{2}[A-Za-z0-9]{11,30}(?![A-Za-z0-9])/g,
  new RegExp(
    String.raw`\b[A-Z]{2}\d{2}(?:${SEP_SPACE}?[A-Z0-9]{1,4}){3,8}\b`,
    "g",
  ),
  new RegExp(
    String.raw`\b[a-z]{2}\d{2}(?:${SEP_SPACE}?[a-z0-9]{1,4}){3,8}\b`,
    "g",
  ),
  // Mixed case / hyphen|slash|dot|whitespace groups (one or more seps).
  new RegExp(
    String.raw`(?<![A-Za-z])[A-Za-z]{2}\d{2}(?:(?:${SEP_SPACE}|[\-/.])+[A-Za-z0-9]{1,4}){3,8}(?![A-Za-z0-9])`,
    "g",
  ),
  // Single hyphen after check digits, compact BBAN.
  /(?<![A-Za-z])[A-Za-z]{2}\d{2}-[A-Za-z0-9]{11,30}(?![A-Za-z0-9])/g,
] as const;

// SWIFT IBAN registry: country code -> fixed IBAN length.
const IBAN_LENGTHS = new Map(
  `
    AD:24 AE:23 AL:28 AT:20 AZ:28 BA:20 BE:16 BG:22 BH:22 BI:27 BR:29 BY:28
    CH:21 CR:22 CY:28 CZ:24 DE:22 DJ:27 DK:18 DO:28 EE:20 EG:29 ES:24 FI:18
    FK:18 FO:18 FR:27 GB:22 GE:22 GI:23 GL:18 GR:27 GT:28 HN:28 HR:21 HU:28
    IE:22 IL:23 IQ:23 IS:26 IT:27 JO:30 KW:30 KZ:20 LB:28 LC:32 LI:21 LT:20
    LU:20 LV:21 LY:25 MC:27 MD:24 ME:22 MK:19 MN:20 MR:27 MT:31 MU:30 NI:28
    NL:18 NO:15 OM:23 PK:24 PL:28 PS:29 PT:25 QA:29 RO:24 RS:22 RU:33 SA:24
    SC:31 SD:18 SE:24 SI:19 SK:24 SM:27 SO:23 ST:25 SV:28 TL:23 TN:24 TR:26
    UA:29 VA:22 VG:24 XK:20 YE:30
  `
    .trim()
    .split(/\s+/)
    .map((item) => {
      const [cc, n] = item.split(":");
      return [cc!, Number(n)] as const;
    }),
);

/**
 * Mod-97 plus the registry length for the country, so a hex digest slice
 * (``ab531c3778d535f0a16019``) is not an IBAN one time in 97.
 */
function ibanValid(value: string): boolean {
  const compact = value
    .replace(/[\s\-\u00ad\u200b\u200c\u200d\ufeff/.]+/g, "")
    .toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(compact)) {
    return false;
  }
  if (IBAN_LENGTHS.get(compact.slice(0, 2)) !== compact.length) {
    return false;
  }
  const rearranged = compact.slice(4) + compact.slice(0, 4);
  let remainder = 0;
  for (const ch of rearranged) {
    if (ch >= "A") {
      remainder = (remainder * 100 + (ch.charCodeAt(0) - 55)) % 97;
    } else {
      remainder = (remainder * 10 + (ch.charCodeAt(0) - 48)) % 97;
    }
  }
  return remainder === 1;
}

const IBAN_GROUP_SEP_RE = new RegExp(String.raw`(?:${SEP_SPACE}|[\-/.])+`, "g");

/**
 * Length of the longest prefix, cut at a group separator, that passes mod-97
 * (``GB82-BIWD-…-25 role`` / ``…6894\nend`` swallowed a word).
 */
function ibanAcceptLen(value: string): number {
  if (ibanValid(value)) {
    return value.length;
  }
  const cuts = [...value.matchAll(IBAN_GROUP_SEP_RE)].map((m) => m.index);
  for (let i = cuts.length - 1; i >= 0; i -= 1) {
    if (ibanValid(value.slice(0, cuts[i]))) {
      return cuts[i]!;
    }
  }
  return 0;
}

function scrubIban(text: string): { text: string; count: number } {
  let out = text.replace(INVISIBLE, "");
  let count = 0;
  for (const [index, pattern] of IBAN_RES.entries()) {
    const result = replaceMatches(
      out,
      pattern,
      "[IBAN]",
      undefined,
      index === 0 || index === 3 || index === 4,
      (full, start, end) => start + ibanAcceptLen(full.slice(start, end)),
    );
    out = result.text;
    count += result.count;
  }
  return { text: out, count };
}

export const ibanDetector: Detector = { type: "iban", scrub: scrubIban };

// One or more whitespace / dash / punct separators between digit groups.
const CC_SEP = String.raw`(?:${SEP_SPACE}|[./\-\u2010-\u2015])+`;

const CREDIT_CARD_RES = [
  // 17–19 digit PANs (UnionPay, Maestro, Visa) group as 4-4-4-4-x.
  new RegExp(
    String.raw`(?<!\d)\d{4}${CC_SEP}\d{4}${CC_SEP}\d{4}${CC_SEP}\d{4}${CC_SEP}\d{1,3}(?!\d)`,
    "g",
  ),
  new RegExp(
    String.raw`(?<!\d)\d{4}${CC_SEP}\d{4}${CC_SEP}\d{4}${CC_SEP}\d{1,4}(?!\d)`,
    "g",
  ),
  new RegExp(
    String.raw`(?<!\d)\d{4}${CC_SEP}\d{6}${CC_SEP}\d{5}(?!\d)`,
    "g",
  ),
  // Diners Club 14-digit 4-6-4.
  new RegExp(
    String.raw`(?<!\d)\d{4}${CC_SEP}\d{6}${CC_SEP}\d{4}(?!\d)`,
    "g",
  ),
  // Digit/letter glue: \b does not split 1N.
  /(?<!\d)\d{13,19}(?!\d)/g,
] as const;

function luhnValid(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19) {
    return false;
  }
  let total = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) {
        d -= 9;
      }
    }
    total += d;
    double = !double;
  }
  return total % 10 === 0;
}

/**
 * Luhn plus issuer prefix: payment PANs start 2–6; RuPay 81/82 and Troy 9792
 * are 16-digit exceptions; 15 digits stay open for UATP and compact IMEIs.
 * 13-digit PANs were only ever issued by Visa (4), so other 13-digit runs are
 * EANs; 17–19 digits need an issuer of long PANs.
 */
function cardValid(value: string): boolean {
  const digits = value.replace(/\D/g, "");
  if (digits.length === 13 && !digits.startsWith("4")) {
    return false;
  }
  // Visa, Maestro, Discover/UnionPay (6), JCB 35 and Mir 2200–2204 issue
  // long PANs; 2/3-led snowflake ids are not cards.
  if (digits.length >= 17 && !/^(?:[456]|35|220[0-4])/.test(digits)) {
    return false;
  }
  const prefixOk =
    /^[2-6]/.test(digits) ||
    digits.length === 15 ||
    (digits.length === 16 && /^(?:81|82|9792)/.test(digits));
  return prefixOk && luhnValid(digits);
}

function scrubCreditCard(text: string): { text: string; count: number } {
  let out = text.replace(INVISIBLE, "");
  let count = 0;
  for (const pattern of CREDIT_CARD_RES) {
    const result = replaceMatches(
      out,
      pattern,
      "[CREDIT_CARD]",
      cardValid,
      true,
    );
    out = result.text;
    count += result.count;
  }
  return { text: out, count };
}

export const creditCardDetector: Detector = {
  type: "credit_card",
  scrub: scrubCreditCard,
};

const ISO_3166_1_ALPHA2 = new Set(
  `
    AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ
    BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR
    CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR
    GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU
    ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ
    LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ
    MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF
    PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI
    SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR
    TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW
    `.trim().split(/\s+/),
);

const BIC_RE = /\b[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b/g;

function bicValid(value: string): boolean {
  if (value.length !== 8 && value.length !== 11) {
    return false;
  }
  if (!/^[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}([A-Z0-9]{3})?$/.test(value)) {
    return false;
  }
  return ISO_3166_1_ALPHA2.has(value.slice(4, 6));
}

function scrubBic(text: string): { text: string; count: number } {
  return replaceMatches(text, BIC_RE, "[BIC]", bicValid);
}

export const bicDetector: Detector = { type: "bic", scrub: scrubBic };

// A label colon (``mac:aa:bb:…``) is allowed; a preceding empty or 1–4 digit
// hex group means the hit is a slice of a longer colon-hex run.
const MAC_RES = [
  /(?<!\w)(?<!(?<!\w)[0-9A-Fa-f]{0,4}:)(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![\w:])/g,
  /(?<![\w.])(?:[0-9A-Fa-f]{2}\.){5}[0-9A-Fa-f]{2}(?![\w.])/g,
  /(?<![\w.])(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}(?![\w.])/g,
] as const;

// Huawei / H3C ``aabb-ccdd-eeff``; ``macDashValid`` needs a hex letter.
// A ``.`` may follow (sentence end) unless it continues a dotted token.
const MAC_DASH_RE = /(?<![\w.-])(?:[0-9A-Fa-f]{4}-){2}[0-9A-Fa-f]{4}(?![\w-])(?!\.\w)/g;

/** A 4-4-4 dash run of digits only is a part / order number, not a MAC. */
function macDashValid(value: string): boolean {
  return /[A-Fa-f]/.test(value);
}

function scrubMac(text: string): { text: string; count: number } {
  let out = text;
  let count = 0;
  for (const pattern of MAC_RES) {
    const result = replaceMatches(out, pattern, "[MAC]");
    out = result.text;
    count += result.count;
  }
  const dash = replaceMatches(out, MAC_DASH_RE, "[MAC]", macDashValid);
  return { text: dash.text, count: count + dash.count };
}

export const macDetector: Detector = { type: "mac", scrub: scrubMac };

// Grouped only — compact 15-digit Luhn values collide with Amex credit cards.
const IMEI_RES = [
  /(?<![\w.-])\d{2}[- ./]\d{6}[- ./]\d{6}[- ./]\d(?![\w.-])/g,
  /(?<![\w.-])\d{8}[- ./]\d{6}[- ./]\d(?![\w.-])/g,
  /(?<![\w.-])\d{2}[- ./]\d{6}[- ./]\d{7}(?![\w.-])/g,
] as const;

function imeiValid(value: string): boolean {
  const digits = value.replace(/[ ./\-]/g, "");
  return digits.length === 15 && /^\d+$/.test(digits) && luhnValid(digits);
}

function scrubImei(text: string): { text: string; count: number } {
  let out = text;
  let count = 0;
  for (const pattern of IMEI_RES) {
    const result = replaceMatches(out, pattern, "[IMEI]", imeiValid);
    out = result.text;
    count += result.count;
  }
  return { text: out, count };
}

export const imeiDetector: Detector = { type: "imei", scrub: scrubImei };

// IPv6-embedded dotted quads are consumed by IPV6_V4_RE first, so a label
// colon (``host:10.0.0.1``) may precede a bare IPv4.
const IPV4_RE =
  /(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?![\w.])/g;

// IPv6 with a trailing dotted quad (``::ffff:a.b.c.d``, NAT64 ``64:ff9b::a.b.c.d``).
// A label colon (``user:64:ff9b::…``) is allowed; a preceding empty or 1–4
// digit hex group means the hit is a slice of a longer colon-hex run.
const IPV6_V4_RE =
  /(?<![\w.])(?<!(?<!\w)[0-9A-Fa-f]{0,4}:)(?:[0-9A-Fa-f]{0,4}:){2,7}(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?![\w.])/g;

// Same label-colon rule as MAC (``user:2001:db8::1``).
const IPV6_RE =
  /(?<!\w)(?<!(?<!\w)[0-9A-Fa-f]{0,4}:)(?:(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,7}:|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}|(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}|(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}|::)(?![\w:])/g;

function normalizeIpv4Octets(value: string): string | null {
  const parts = value.split(".");
  if (
    parts.length !== 4 ||
    !parts.every((p) => /^\d{1,3}$/.test(p))
  ) {
    return null;
  }
  const nums = parts.map((p) => Number(p));
  if (nums.some((n) => n > 255)) {
    return null;
  }
  return nums.join(".");
}

function ipValid(value: string): boolean {
  if (isIP(value) !== 0) {
    return true;
  }
  const colon = value.lastIndexOf(":");
  if (colon !== -1) {
    const v4 = normalizeIpv4Octets(value.slice(colon + 1));
    return v4 !== null && isIP(`${value.slice(0, colon)}:${v4}`) !== 0;
  }
  return normalizeIpv4Octets(value) !== null;
}

function scrubIp(text: string): { text: string; count: number } {
  const mapped = replaceMatches(text, IPV6_V4_RE, "[IP]", ipValid);
  const v4 = replaceMatches(mapped.text, IPV4_RE, "[IP]", ipValid);
  const v6 = replaceMatches(v4.text, IPV6_RE, "[IP]", ipValid);
  return {
    text: v6.text,
    count: mapped.count + v4.count + v6.count,
  };
}

export const ipDetector: Detector = { type: "ip", scrub: scrubIp };

const LOCATION_RE =
  /(?<![\d.+-])[-+]?\d{1,3}\.\d{3,8}°?(?:\s*[NnSs])?\s*,\s*[-+]?\d{1,3}\.\d{3,8}°?(?:\s*[EeWw])?(?![A-Za-z\d.])/g;

function coordComponent(part: string): number {
  return Number(part.replace(/[^\d.+-]/g, ""));
}

function locationValid(value: string): boolean {
  const parts = value.trim().split(/\s*,\s*/);
  if (parts.length !== 2) {
    return false;
  }
  const lat = coordComponent(parts[0]!);
  const lon = coordComponent(parts[1]!);
  if (!Number.isFinite(lat) || !Number.isFinite(lon)) {
    return false;
  }
  // |lat|,|lon| <= 1 is open ocean (Gulf of Guinea): embedding / weight vectors.
  if (Math.abs(lat) <= 1 && Math.abs(lon) <= 1) {
    return false;
  }
  return lat >= -90.0 && lat <= 90.0 && lon >= -180.0 && lon <= 180.0;
}

// Degrees-minutes(-seconds) as maps, EXIF, and GPS units print them
// (``52°22'3.4"N 4°54'14.8"E``, ``N 52° 22.057' E 4° 54.246'``). Each half
// needs a degree sign, a minute mark, and a hemisphere letter before or after
// (Dutch / German ``Z`` / ``O`` for south / east); prime and double-prime
// glyphs stand in for ``'`` / ``"``.
// Spacing: the shared separator spaces plus line / page breaks, spelled out
// (not ``\s``) and with ASCII digits so every backend reads a pair alike.
const DMS_SEP = String.raw`[${SEP_SPACE_CHARS}\f\v\x85\u2028\u2029]`;
const DMS_BODY = String.raw`[0-9]{1,3}${DMS_SEP}?[°º]${DMS_SEP}?[0-9]{1,2}(?:[.,][0-9]{1,4})?${DMS_SEP}?['′’](?:${DMS_SEP}?[0-9]{1,2}(?:[.,][0-9]{1,4})?${DMS_SEP}?(?:["″”]|''|′′))?`;
const LOCATION_DMS_RE = new RegExp(
  String.raw`(?<![A-Za-z0-9_.])(?:[NSZ]${DMS_SEP}?${DMS_BODY}|${DMS_BODY}${DMS_SEP}?[NSZ])${DMS_SEP}{0,3}[,;/]?${DMS_SEP}{0,3}(?:[EOW]${DMS_SEP}?${DMS_BODY}|${DMS_BODY}${DMS_SEP}?[EOW])(?![A-Za-z0-9_])`,
  "g",
);

function dmsNumbers(part: string): number[] {
  return [...part.matchAll(/\d+(?:[.,]\d+)?/g)].map((m) =>
    Number(m[0].replace(",", ".")),
  );
}

/**
 * Degrees within ±90 / ±180, minutes and seconds below 60. The two degree
 * signs split the hit: the number before the first is the latitude degrees,
 * the one before the second the longitude degrees.
 */
function locationDmsValid(value: string): boolean {
  const parts = value.split(/[°º]/);
  if (parts.length !== 3) {
    return false;
  }
  const lat = dmsNumbers(parts[0]!);
  const mid = dmsNumbers(parts[1]!);
  if (lat.length === 0 || mid.length === 0) {
    return false;
  }
  const latDeg = lat[lat.length - 1]!;
  const lonDeg = mid[mid.length - 1]!;
  const minutesSeconds = [...mid.slice(0, -1), ...dmsNumbers(parts[2]!)];
  return latDeg <= 90 && lonDeg <= 180 && minutesSeconds.every((n) => n < 60);
}

function scrubLocation(text: string): { text: string; count: number } {
  const dms = replaceMatches(
    text,
    LOCATION_DMS_RE,
    "[LOCATION]",
    locationDmsValid,
    true,
  );
  const decimal = replaceMatches(dms.text, LOCATION_RE, "[LOCATION]", locationValid);
  return { text: decimal.text, count: dms.count + decimal.count };
}

export const locationDetector: Detector = {
  type: "location",
  scrub: scrubLocation,
};

// Group separators for national ids: word processors and PDFs turn the typed
// space / hyphen into nbsp, thin / narrow nbsp, or a unicode dash.
const ID_SPACE = `[ ${GROUP_SPACES}]`;
const ID_DASH = String.raw`[\-${GROUP_DASHES}]`;
const ID_SEPS = new RegExp(String.raw`[ .\-/${GROUP_SPACES}${GROUP_DASHES}]`, "g");

// ``(?<!\d\.)``: the fractional part of a decimal (``0.12345678``) is not an id.
// Grouped 3-3-3, or 4-2-3 as the Belastingdienst prints it (``1234.56.782``).
const BSN_RES = [
  /(?<!\d\.)\b\d{8,9}\b/g,
  new RegExp(
    String.raw`\b\d{3}(?:${ID_SPACE}|${ID_DASH}|\.)\d{3}(?:${ID_SPACE}|${ID_DASH}|\.)\d{3}\b`,
    "g",
  ),
  new RegExp(
    String.raw`\b\d{4}(?:${ID_SPACE}|${ID_DASH}|\.)\d{2}(?:${ID_SPACE}|${ID_DASH}|\.)\d{3}\b`,
    "g",
  ),
] as const;

function bsnValid(value: string): boolean {
  const digits = value.replace(ID_SEPS, "");
  if (digits.length < 8 || digits.length > 9 || !/^\d+$/.test(digits)) {
    return false;
  }
  const padded = digits.padStart(9, "0");
  if (padded === "000000000") {
    return false;
  }
  const weights = [9, 8, 7, 6, 5, 4, 3, 2, -1] as const;
  let total = 0;
  for (let i = 0; i < 9; i += 1) {
    total += (padded.charCodeAt(i) - 48) * weights[i]!;
  }
  return total % 11 === 0;
}

function scrubBsn(text: string): { text: string; count: number } {
  let out = text;
  let count = 0;
  for (const pattern of BSN_RES) {
    const result = replaceMatches(out, pattern, "[BSN]", bsnValid);
    out = result.text;
    count += result.count;
  }
  return { text: out, count };
}

export const bsnDetector: Detector = { type: "bsn", scrub: scrubBsn };

const BE_NRN_RE = new RegExp(
  String.raw`\b\d{2}(?:${ID_SPACE}|${ID_DASH}|\.)\d{2}(?:${ID_SPACE}|${ID_DASH}|\.)\d{2}(?:${ID_SPACE}|${ID_DASH}|\.)\d{3}(?:${ID_SPACE}|${ID_DASH}|\.)\d{2}\b`,
  "g",
);

/**
 * Rijksregisternummer mod-97 check, either century variant.
 *
 * ``YY.MM.DD-SSS.CC``: ``CC`` must equal ``97 - (n % 97)`` where ``n`` is the
 * first 9 digits; for people born 2000 or later, ``n`` is prefixed with a
 * leading ``2`` (``2_000_000_000 + n``) before the check. ``MM`` and ``DD``
 * only need to be plausible (0 is used for an incomplete birth date):
 * https://nl.wikipedia.org/wiki/Rijksregisternummer
 */
function beNrnValid(value: string): boolean {
  const digits = value.replace(ID_SEPS, "");
  if (digits.length !== 11 || !/^\d{11}$/.test(digits)) {
    return false;
  }
  const month = Number(digits.slice(2, 4));
  const day = Number(digits.slice(4, 6));
  if (month > 12 || day > 31) {
    return false;
  }
  const n = Number(digits.slice(0, 9));
  const check = Number(digits.slice(9));
  return check === 97 - (n % 97) || check === 97 - ((2_000_000_000 + n) % 97);
}

function scrubBeNrn(text: string): { text: string; count: number } {
  return replaceMatches(text, BE_NRN_RE, "[BSN]", beNrnValid);
}

export const beNrnDetector: Detector = { type: "bsn", scrub: scrubBeNrn };

const SSN_RES = [
  new RegExp(String.raw`\b\d{3}${ID_DASH}\d{2}${ID_DASH}\d{4}\b`, "g"),
  /\b\d{3}\/\d{2}\/\d{4}\b/g,
  new RegExp(
    String.raw`\b\d{3}(?:${ID_SPACE}|\.)\d{2}(?:${ID_SPACE}|\.)\d{4}\b`,
    "g",
  ),
  /(?<!\d\.)\b\d{9}\b/g,
] as const;

function ssnObviouslyFake(digits: string): boolean {
  if (new Set(digits).size === 1) {
    return true;
  }
  return digits === "123456789" || digits === "987654321";
}

function ssnValid(value: string): boolean {
  const digits = value.replace(ID_SEPS, "");
  if (digits.length !== 9 || !/^\d{9}$/.test(digits)) {
    return false;
  }
  if (ssnObviouslyFake(digits)) {
    return false;
  }
  const area = Number(digits.slice(0, 3));
  const group = Number(digits.slice(3, 5));
  const serial = Number(digits.slice(5));
  if (area === 0 || area === 666 || area >= 900) {
    return false;
  }
  if (group === 0 || serial === 0) {
    return false;
  }
  return true;
}

function scrubSsn(text: string): { text: string; count: number } {
  let out = text;
  let count = 0;
  for (const pattern of SSN_RES) {
    const result = replaceMatches(out, pattern, "[SSN]", ssnValid);
    out = result.text;
    count += result.count;
  }
  return { text: out, count };
}

export const ssnDetector: Detector = { type: "ssn", scrub: scrubSsn };

const ITIN_RES = [
  new RegExp(String.raw`\b9\d{2}${ID_DASH}\d{2}${ID_DASH}\d{4}\b`, "g"),
  new RegExp(String.raw`\b9\d{2}${ID_SPACE}\d{2}${ID_SPACE}\d{4}\b`, "g"),
] as const;

/**
 * 4th–5th digits 50–65, 70–88, 90–92 or 94–99 (89 / 93 are other TINs).
 *
 * IRS, IRM 3.21.263: https://www.irs.gov/irm/part3/irm_03-021-263r
 */
function itinValid(value: string): boolean {
  const digits = value.replace(ID_SEPS, "");
  if (!/^9\d{8}$/.test(digits)) {
    return false;
  }
  const group = Number(digits.slice(3, 5));
  return (
    (group >= 50 && group <= 65) ||
    (group >= 70 && group <= 88) ||
    (group >= 90 && group <= 92) ||
    group >= 94
  );
}

function scrubItin(text: string): { text: string; count: number } {
  let out = text;
  let count = 0;
  for (const pattern of ITIN_RES) {
    const result = replaceMatches(out, pattern, "[TAX_ID]", itinValid);
    out = result.text;
    count += result.count;
  }
  return { text: out, count };
}

export const itinDetector: Detector = { type: "tax_id", scrub: scrubItin };

const NINO_RE = new RegExp(
  String.raw`(?<![\p{L}\p{N}_])[A-Za-z]{2}${ID_SPACE}?(?:[0-9]{6}|[0-9]{2}${ID_SPACE}[0-9]{2}${ID_SPACE}[0-9]{2})(?:${ID_SPACE}?[A-Da-d])?(?![\p{L}\p{N}_])`,
  "gu",
);
const NINO_PREFIX_REJECTS = new Set(["BG", "GB", "KN", "NK", "NT", "TN", "ZZ"]);
const NINO_SPACE = new RegExp(ID_SPACE, "u");

/**
 * HMRC prefix rules: first letter not D F I Q U V, second not D F I O Q U V.
 *
 * BG GB KN NK NT TN ZZ are never issued. NIM39110:
 * https://www.gov.uk/hmrc-internal-manuals/national-insurance-manual/nim39110
 * Without the suffix letter only ``AB 12 34 56`` with an uppercase prefix is
 * accepted: other suffixless forms match order codes and ``at 10 15 20``.
 * ``AB 123456 C`` also needs an uppercase prefix: in lowercase it matches
 * prose such as ``by 100000 a year``.
 */
function ninoValid(value: string): boolean {
  const prefix = value.slice(0, 2).toUpperCase();
  if (
    "DFIQUV".includes(prefix[0] ?? "") ||
    "DFIOQUV".includes(prefix[1] ?? "") ||
    NINO_PREFIX_REJECTS.has(prefix)
  ) {
    return false;
  }
  const chars = [...value];
  if (
    NINO_SPACE.test(chars[2] ?? "") &&
    /^[0-9]{6}$/.test(chars.slice(3, 9).join("")) &&
    !/^[A-Z]{2}/.test(value)
  ) {
    return false;
  }
  if (/[A-Za-z]$/.test(value)) {
    return true;
  }
  return [...value].length === 11 && /^[A-Z]{2}/.test(value);
}

/**
 * Reject a compact hit inside an order ref or before base64 padding
 * (``ORD-AB123456C``, ``AB123456C-2``, ``AB123456C=``), and a suffixless hit
 * that heads a longer run of digit pairs (``AB 12 34 56 78``).
 */
function ninoEnd(text: string, start: number, end: number): number {
  const compact = !NINO_SPACE.test(text.slice(start, end));
  if (compact && text[start - 1] === "-") {
    return start;
  }
  const after = text[end] ?? "";
  if (compact && (after === "-" || after === "=")) {
    return start;
  }
  if (
    /[0-9]/.test(text[end - 1] ?? "") &&
    NINO_SPACE.test(after) &&
    /[0-9]/.test(text[end + 1] ?? "")
  ) {
    return start;
  }
  return ninoValid(text.slice(start, end)) ? end : start;
}

function scrubNino(text: string): { text: string; count: number } {
  return replaceMatches(text, NINO_RE, "[SSN]", undefined, false, ninoEnd);
}

export const ninoDetector: Detector = { type: "ssn", scrub: scrubNino };

const GB_VAT_RE = new RegExp(
  String.raw`(?<![\p{L}\p{N}_])(?:GB|XI)${ID_SPACE}?[0-9]{3}${ID_SPACE}?[0-9]{4}${ID_SPACE}?[0-9]{2}(?:${ID_SPACE}?[0-9]{3})?(?![\p{L}\p{N}_])`,
  "gu",
);
const GB_VAT_WEIGHTS = [8, 7, 6, 5, 4, 3, 2, 10, 1];

/**
 * HMRC mod-97 check on the first 9 digits; a branch suffix is not checked.
 * Same rule as python-stdnum:
 * https://github.com/arthurdejong/python-stdnum/blob/master/stdnum/gb/vat.py
 */
function gbVatValid(value: string): boolean {
  const digits = value.replace(/[^0-9]/g, "").slice(0, 9);
  const sum = GB_VAT_WEIGHTS.reduce((acc, weight, i) => acc + weight * Number(digits[i]), 0);
  const remainder = sum % 97;
  const series = Number(digits.slice(0, 3));
  return remainder === 0 || ((remainder === 42 || remainder === 55) && series >= 100);
}

function scrubGbVat(text: string): { text: string; count: number } {
  return replaceMatches(text, GB_VAT_RE, "[VAT_ID]", gbVatValid);
}

export const gbVatDetector: Detector = { type: "vat_id", scrub: scrubGbVat };

const NHS_GROUP_SEP = String.raw`[ \-${GROUP_SPACES}${GROUP_DASHES}]`;
const NHS_RES = [ID_SPACE, ID_DASH].map(
  (sep) =>
    new RegExp(
      String.raw`(?<!(?<![0-9])1${NHS_GROUP_SEP})(?<![\p{L}\p{N}_])[1-9][0-9]{2}${sep}[0-9]{3}${sep}[0-9]{4}(?![\p{L}\p{N}_])`,
      "gu",
    ),
);

/**
 * Mod-11 check digit over weights 10..2; a remainder giving 10 is invalid.
 *
 * Repeated digits (``111 111 1111``) pass the checksum and are rejected.
 * NHS Data Dictionary: https://www.datadictionary.nhs.uk/attributes/nhs_number.html
 */
function nhsValid(value: string): boolean {
  const digits = value.replace(ID_SEPS, "");
  if (/^(\d)\1*$/.test(digits)) {
    return false;
  }
  let total = 0;
  for (let i = 0; i < 9; i++) {
    total += Number(digits[i]) * (10 - i);
  }
  const check = (11 - (total % 11)) % 11;
  return check === Number(digits[9]);
}

function scrubNhs(text: string): { text: string; count: number } {
  let out = text;
  let count = 0;
  for (const pattern of NHS_RES) {
    const result = replaceMatches(out, pattern, "[SSN]", nhsValid);
    out = result.text;
    count += result.count;
  }
  return { text: out, count };
}

export const nhsDetector: Detector = { type: "ssn", scrub: scrubNhs };

// Compact, or the ``12 345 678 901`` grouping printed on Steuerbescheide and
// payslips (single space / nbsp between groups).
const TAX_ID_RES = [
  /\b\d{11}\b/g,
  new RegExp(
    String.raw`\b\d{2}${ID_SPACE}\d{3}${ID_SPACE}\d{3}${ID_SPACE}\d{3}\b`,
    "g",
  ),
] as const;

function taxIdValid(value: string): boolean {
  const digits = value.replace(ID_SEPS, "");
  if (digits.length !== 11 || !/^\d{11}$/.test(digits)) {
    return false;
  }
  if (digits[0] === "0") {
    return false;
  }
  const body = digits.slice(0, 10);
  const counts = new Map<string, number>();
  for (const ch of body) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  const repeats = [...counts.values()].filter((n) => n > 1);
  if (repeats.length !== 1 || (repeats[0] !== 2 && repeats[0] !== 3)) {
    return false;
  }
  let product = 10;
  for (const ch of body) {
    let total = ((ch.charCodeAt(0) - 48 + product) % 10);
    if (total === 0) {
      total = 10;
    }
    product = (2 * total) % 11;
  }
  let check = 11 - product;
  if (check === 10) {
    check = 0;
  }
  return check === digits.charCodeAt(10) - 48;
}

function scrubTaxId(text: string): { text: string; count: number } {
  let out = text;
  let count = 0;
  for (const pattern of TAX_ID_RES) {
    const result = replaceMatches(out, pattern, "[TAX_ID]", taxIdValid);
    out = result.text;
    count += result.count;
  }
  return { text: out, count };
}

export const taxIdDetector: Detector = { type: "tax_id", scrub: scrubTaxId };

const DE_VAT_RE = /(?<![\p{L}\p{N}_])DE[.\s]*[1-9][0-9]{2}[.\s]*[0-9]{3}[.\s]*[0-9]{3}(?![\p{L}\p{N}_])/gu;

function deVatValid(value: string): boolean {
  const digits = value.replace(/[^0-9]/g, "");
  let product = 10;
  for (const digit of digits.slice(0, 8)) {
    const total = (Number(digit) + product) % 10 || 10;
    product = (2 * total) % 11;
  }
  return (11 - product) % 10 === Number(digits[8]);
}

function scrubDeVat(text: string): { text: string; count: number } {
  return replaceMatches(text, DE_VAT_RE, "[VAT_ID]", deVatValid);
}

export const deVatDetector: Detector = { type: "vat_id", scrub: scrubDeVat };

/**
 * BSI TR-03110 / ICAO Doc 9303 document number: first char is the union of
 * the ID-card (`LMNPRTVWXY`) and passport (`CFGHJK`) first-letter sets, the
 * remaining 8 chars (and the optional 10th MRZ check digit) from the full
 * alphabet.
 */
const DE_PASSPORT_RE = /\b[CFGHJKLMNPRTVWXY][CFGHJKLMNPRTVWXYZ0-9]{8}[0-9]?\b/gi;

function dePassportCheckDigit(nine: string): number {
  const weights = [7, 3, 1];
  let total = 0;
  for (let i = 0; i < nine.length; i++) {
    const ch = nine[i] as string;
    const value = ch >= "0" && ch <= "9" ? Number(ch) : 10 + (ch.charCodeAt(0) - 65);
    total += (weights[i % 3] as number) * value;
  }
  return total % 10;
}

function dePassportValid(value: string): boolean {
  const compact = value.toUpperCase();
  if (compact.length !== 9 && compact.length !== 10) {
    return false;
  }
  if (!/[0-9]/.test(compact.slice(0, 9))) {
    return false;
  }
  if (compact.length === 10) {
    return dePassportCheckDigit(compact.slice(0, 9)) === Number(compact[9]);
  }
  return true;
}

/**
 * Reject a hit glued to an order ref or base64 padding (``ORD-...``,
 * ``...=``), mirroring the NINO guard.
 */
function dePassportEnd(text: string, start: number, end: number): number {
  if (text[start - 1] === "-") {
    return start;
  }
  const after = text[end] ?? "";
  if (after === "-" || after === "=") {
    return start;
  }
  return dePassportValid(text.slice(start, end)) ? end : start;
}

function scrubDePassport(text: string): { text: string; count: number } {
  return replaceMatches(text, DE_PASSPORT_RE, "[PASSPORT]", undefined, false, dePassportEnd);
}

export const dePassportDetector: Detector = {
  type: "passport",
  scrub: scrubDePassport,
};

const NL_VAT_RE = /\b[Nn][Ll][.\s]*\d{9}[.\s]*[Bb][.\s]*\d{2}\b/g;

function scrubNlVat(text: string): { text: string; count: number } {
  return replaceMatches(text, NL_VAT_RE, "[VAT_ID]");
}

export const nlVatDetector: Detector = { type: "vat_id", scrub: scrubNlVat };

const NL_PASSPORT_RE = /\b[A-Za-z]{2}[0-9A-Za-z]{6}\d\b/g;

function nlPassportValid(value: string): boolean {
  const compact = value.toUpperCase();
  if (compact.length !== 9) {
    return false;
  }
  if (!/^[A-Z]{2}[0-9A-Z]{6}\d$/.test(compact)) {
    return false;
  }
  return !compact.includes("O");
}

function scrubNlPassport(text: string): { text: string; count: number } {
  return replaceMatches(text, NL_PASSPORT_RE, "[PASSPORT]", nlPassportValid);
}

export const nlPassportDetector: Detector = {
  type: "passport",
  scrub: scrubNlPassport,
};

function digitCount(text: string): number {
  let count = 0;
  for (const ch of text) {
    if (ch >= "0" && ch <= "9") {
      count += 1;
    }
  }
  return count;
}

// Rich text / PDFs put nbsp, thin / narrow nbsp, or a unicode dash between
// phone groups; every phone pattern accepts them alongside the ASCII seps.
const PHONE_SEP_EXTRA = GROUP_SPACES + GROUP_DASHES;

// The span allows more than 15 digits so a ``(0)`` trunk between spaced groups
// (``+44 (0) 20 7946 0958``) fits; ``phoneInternationalEnd`` re-measures the
// run.
// Separators the international pattern and its rescan both accept.
const PHONE_INTERNATIONAL_SEPS = String.raw` .()\-${PHONE_SEP_EXTRA}`;
const PHONE_INTERNATIONAL_UNIT = String.raw`[\d${PHONE_INTERNATIONAL_SEPS}]|%2[089]`;
const PHONE_INTERNATIONAL_RE = new RegExp(
  String.raw`(?:(?<![\w+])|(?<=%[0-9A-Fa-f]{2}))` +
    String.raw`(?:\+\d(?:${PHONE_INTERNATIONAL_UNIT}){6,20}\d` +
    String.raw`|(?:00|%2[Bb])\d(?:${PHONE_INTERNATIONAL_UNIT}|\+){6,20}\d)`,
  "g",
);

const PHONE_INTERNATIONAL_SEP_RE = new RegExp(`[${PHONE_INTERNATIONAL_SEPS}]`);
const PHONE_ENCODED_SEP_RE = /%280%29|%2[089]/y;

function isAsciiDigit(ch: string | undefined): boolean {
  return ch !== undefined && ch >= "0" && ch <= "9";
}

/**
 * End of the run of digit groups starting at ``start`` (``start`` rejects).
 *
 * The run is rescanned from ``start`` to its end, so neither the regex span
 * nor a scan window can stop inside it and leave a group out. It needs 8+
 * digits, not counting a ``00`` prefix or a ``(0)`` trunk. Past 15
 * digits it holds more than one number (``… 1234567 (06) 12345678``,
 * ``… 0958 - 020 7946 …``); no split point is reliable, and any tail left out
 * could be a subscriber part, so the whole run is masked. Digits are ASCII,
 * as JS ``\d`` is.
 */
function phoneInternationalEnd(text: string, start: number): number {
  const plusIsSpace = text[start] !== "+";
  const isSep = (k: number) =>
    k < text.length &&
    (PHONE_INTERNATIONAL_SEP_RE.test(text[k]!) || (plusIsSpace && text[k] === "+"));
  let end = start;
  let digits = 0;
  let i = start + (text[start] === "%" ? 3 : text[start] === "0" ? 2 : 1);
  while (i < text.length) {
    if (isSep(i)) {
      i += 1;
      continue;
    }
    PHONE_ENCODED_SEP_RE.lastIndex = i;
    if (PHONE_ENCODED_SEP_RE.test(text)) {
      i = PHONE_ENCODED_SEP_RE.lastIndex;
      continue;
    }
    if (!isAsciiDigit(text[i])) {
      break;
    }
    if (text[i - 1] === "(" && text.startsWith("0)", i)) {
      i += 1;
      continue;
    }
    const run = i;
    while (isAsciiDigit(text[i])) {
      i += 1;
    }
    digits += i - run;
    end = i;
  }
  return digits >= 8 ? end : start;
}

const PHONE_NL_NATIONAL: readonly [RegExp, (value: string) => boolean] = [
  new RegExp(
    // `06 - 12 34 56 78`: the spaced dash Dutch writing puts after the area code.
    String.raw`(?<![\w+])\(?0\d\)?(?:(?:[ .\-/()${PHONE_SEP_EXTRA}]| [\-${GROUP_DASHES}] )?\d){8}(?!\d)(?![A-Fa-f]{2})`,
    "g",
  ),
  (m) => digitCount(m) === 10,
];

const NANP_SEP = String.raw`[ .\-${PHONE_SEP_EXTRA}]`;

const PHONE_EN_NANP: readonly [RegExp, (value: string) => boolean] = [
  new RegExp(
    String.raw`(?<![\w+])(?:1${NANP_SEP}?)?\(?\d{3}\)?${NANP_SEP}?\d{3}${NANP_SEP}\d{4}(?!\d)`,
    "g",
  ),
  (m) => {
    const digits = digitCount(m);
    return (
      digits === 10 || (digits === 11 && m.replace(/\D/g, "").startsWith("1"))
    );
  },
];

const PHONE_DE_NATIONAL: readonly [RegExp, (value: string) => boolean] = [
  new RegExp(
    String.raw`(?<![\w+])\(?0\d\)?(?:[ .\-/()${PHONE_SEP_EXTRA}]?\d){8,10}(?!\d)(?![A-Fa-f]{2})`,
    "g",
  ),
  (m) => {
    const digits = digitCount(m);
    if (digits < 10 || digits > 12) {
      return false;
    }
    if (digits === 10 && m.replace(/\D/g, "").startsWith("06")) {
      return false;
    }
    // Separator-free 12-digit runs collide with UPC-A barcodes.
    if (digits === 12 && /^\d{12}$/.test(m)) {
      return false;
    }
    return true;
  },
];

function makePhoneDetector(
  patterns: readonly (readonly [RegExp, (value: string) => boolean])[],
): Detector {
  return {
    type: "phone",
    scrub(text: string): { text: string; count: number } {
      let out = text;
      let count = 0;
      for (const [pattern, valid] of patterns) {
        // An opening ``(`` belongs to the number only when it wraps the area
        // code (``(06)…``); ``(06-1234…)`` resumes at the ``0``.
        const result = replaceMatches(
          out,
          pattern,
          "[PHONE]",
          (m) => valid(m) && (!m.startsWith("(") || m.includes(")")),
          true,
        );
        out = result.text;
        count += result.count;
      }
      return { text: out, count };
    },
  };
}

export const phoneInternationalDetector: Detector = {
  type: "phone",
  scrub(text: string): { text: string; count: number } {
    return replaceMatches(
      text,
      PHONE_INTERNATIONAL_RE,
      "[PHONE]",
      undefined,
      true,
      (full, start) => phoneInternationalEnd(full, start),
    );
  },
};
export const phoneNlDetector = makePhoneDetector([PHONE_NL_NATIONAL]);
export const phoneEnDetector = makePhoneDetector([PHONE_EN_NANP]);
export const phoneDeDetector = makePhoneDetector([PHONE_DE_NATIONAL]);

const NL_POSTCODE_RE = /\b[1-9]\d{3}\s+[A-Z]{2}\b|\b[1-9]\d{3}[A-Z]{2}\b/g;
const NL_POSTCODE_LETTER_REJECTS = new Set(["SA", "SD", "SS"]);

function nlPostcodeValid(value: string): boolean {
  const compact = value.replace(/\s+/g, "").toUpperCase();
  if (!/^[1-9]\d{3}[A-Z]{2}$/.test(compact)) {
    return false;
  }
  return !NL_POSTCODE_LETTER_REJECTS.has(compact.slice(4));
}

function scrubNlPostcode(text: string): { text: string; count: number } {
  return replaceMatches(text, NL_POSTCODE_RE, "[ADDRESS]", nlPostcodeValid);
}

export const nlPostcodeDetector: Detector = {
  type: "address",
  scrub: scrubNlPostcode,
};

// Outward A9, A99, A9A, AA9, AA99, AA9A, or GIR; inward 9AA.
const UK_POSTCODE_RE =
  /(?<![A-Za-z0-9])(?:[A-Z]{1,2}[0-9][A-Z0-9]?|GIR)[ \t\u00a0\u202f]+[0-9][ABD-HJLNP-UW-Z]{2}(?![A-Za-z0-9])/g;
// Royal Mail postcode areas, plus non-geographic QC and GIR.
const UK_POSTCODE_AREAS = new Set(
  (
    "AB AL B BA BB BD BH BL BN BR BS BT CA CB CF CH CM CO CR CT CV CW DA DD DE DG DH " +
    "DL DN DT DY E EC EH EN EX FK FY G GL GU GY HA HD HG HP HR HS HU HX IG IM IP IV JE " +
    "KA KT KW KY L LA LD LE LL LN LS LU M ME MK ML N NE NG NN NP NR NW OL OX PA PE PH " +
    "PL PO PR QC RG RH RM S SA SE SG SK SL SM SN SO SP SR SS ST SW SY TA TD TF TN TQ TR " +
    "TS TW UB W WA WC WD WF WN WR WS WV YO ZE GIR"
  ).split(" "),
);

function ukPostcodeValid(value: string): boolean {
  return UK_POSTCODE_AREAS.has(/^[A-Z]+/.exec(value)![0]);
}

function scrubUkPostcode(text: string): { text: string; count: number } {
  return replaceMatches(text, UK_POSTCODE_RE, "[ADDRESS]", ukPostcodeValid);
}

export const ukPostcodeDetector: Detector = {
  type: "address",
  scrub: scrubUkPostcode,
};

const STREET_UP = String.raw`A-Z\u00c0-\u00d6\u00d8-\u00de`;
const STREET_LOW = String.raw`a-z\u00df-\u00f6\u00f8-\u017f`;
const STREET_WORD = `[${STREET_UP}][${STREET_LOW}]+`;
const STREET_SEP_CHARS = String.raw` \t\u00a0\u202f`;
const STREET_SEP = `[${STREET_SEP_CHARS}]{1,3}`;
const STREET_GAP = `(?:${STREET_SEP}|-)`;
const STREET_NR_SEP = `(?:,[${STREET_SEP_CHARS}]{1,3}|${STREET_SEP})`;
const HOUSE_NUMBER = String.raw`[1-9][0-9]{0,4}[A-Za-z]{0,3}(?:[-/][0-9]{1,4}[A-Za-z]?)?\b`;
const HOUSE_NR = String.raw`(?:(?:[Nn]r|[Nn]o)\.?` + `${STREET_SEP})?${HOUSE_NUMBER}`;
const DE_STREET_WORDS = String.raw`(?:Straße|Strasse|Str\b\.?|Weg|Allee|Platz|Gasse|Damm|Ufer|Ring)`;

const NL_STREET_WORDS =
  "(?:Straat|Laan|Weg|Plein|Gracht|Kade|Singel|Dijk|Dreef|Steeg|Hof|Markt|Wal|Haven|Park)";
const NL_PARTICLE = "(?:van|der|de|den|het|ten|ter|op|aan)";
const NL_ADJECTIVES = "(?:Grote|Kleine|Oude|Nieuwe|Korte|Lange|Hoge|Lage|Brede|Verlengde)";

const STREET_NL_RE = new RegExp(
  `(?:${STREET_WORD}${STREET_GAP}){0,3}(?:` +
    `[${STREET_UP}][${STREET_LOW}]*` +
    String.raw`(?:straat|str\b\.?|laan|weg|plein|gracht|kade|singel|dijk|dreef|steeg|pad|hof|markt|plantsoen|wal)` +
    `|${NL_ADJECTIVES}${STREET_SEP}${NL_STREET_WORDS}` +
    `|${NL_STREET_WORDS}(?:${STREET_SEP}${NL_PARTICLE}){1,2}${STREET_SEP}` +
    `${STREET_WORD}(?:${STREET_GAP}${STREET_WORD}){0,3}` +
    `)${STREET_NR_SEP}${HOUSE_NR}`,
  "g",
);
const STREET_DE_RE = new RegExp(
  `(?:${STREET_WORD}${STREET_GAP}){0,3}(?:(?:` +
    `[${STREET_UP}][${STREET_LOW}]*(?:straße|strasse|str\\b\\.?|weg|allee|platz|gasse|damm|ufer)` +
    `|[${STREET_UP}][${STREET_LOW}]{2,}ring` +
    `|[${STREET_UP}][${STREET_LOW}]*er${STREET_SEP}${DE_STREET_WORDS}` +
    `|[${STREET_UP}][${STREET_LOW}]+-${DE_STREET_WORDS}` +
    `)${STREET_NR_SEP}|[${STREET_UP}][${STREET_LOW}]*str\\.)${HOUSE_NR}`,
  "g",
);
const STREET_EN_RE = new RegExp(
  String.raw`\b[1-9][0-9]{0,4}(?:[-/][0-9]{1,4})?[A-Za-z]?` +
    `${STREET_NR_SEP}(?:${STREET_WORD}${STREET_SEP}){1,3}` +
    String.raw`(?:(?:Street|Road|Avenue|Lane|Drive|Boulevard|Court|Place|Way|Close|Crescent|Terrace|Square|Highway|Parkway|Row|Loop)\b|(?:St|Rd|Ave|Ln|Blvd|Dr|Ct|Pl|Hwy|Pkwy)\b\.?)`,
  "g",
);

const DE_FUNCTION_WORDS = new Set([
  "Der", "Hier", "Oder", "Aber", "Wieder", "Jeder", "Jener", "Einer", "Keiner",
  "Immer", "Unser", "Euer", "Weder", "Außer",
]);

function deStreetValid(value: string): boolean {
  return !DE_FUNCTION_WORDS.has(value.split(/[\s-]/, 1)[0] ?? "");
}

function streetDetector(pattern: RegExp, isValid?: (value: string) => boolean): Detector {
  return {
    type: "address",
    scrub: (text) =>
      replaceMatches(text, pattern, "[ADDRESS]", isValid, isValid !== undefined),
  };
}

export const streetNlDetector = streetDetector(STREET_NL_RE);
export const streetDeDetector = streetDetector(STREET_DE_RE, deStreetValid);
export const streetEnDetector = streetDetector(STREET_EN_RE);

const NL_LICENSE_PLATE_RE =
  /(?<![\w-])(?:[A-Z]{2}-\d{2}-\d{2}|\d{2}-\d{2}-[A-Z]{2}|\d{2}-[A-Z]{2}-\d{2}|[A-Z]{2}-\d{2}-[A-Z]{2}|[A-Z]{2}-[A-Z]{2}-\d{2}|\d{2}-[A-Z]{2}-[A-Z]{2}|\d{2}-[A-Z]{3}-\d|\d-[A-Z]{3}-\d{2}|[A-Z]{2}-\d{3}-[A-Z]|[A-Z]-\d{3}-[A-Z]{2}|[A-Z]{3}-\d{2}-[A-Z]|[A-Z]-\d{2}-[A-Z]{3}|\d-[A-Z]{2}-\d{3}|\d{3}-[A-Z]{2}-\d)(?![\w-])/gi;

const NL_PLATE_LETTER_REJECTS = new Set(["SA", "SD", "SS"]);

/**
 * Reject RDW-forbidden SA/SD/SS pairs inside one letter group; letters split
 * by a hyphen (``KS-234-S``) are not a combination.
 */
function nlLicensePlateValid(value: string): boolean {
  return !value
    .toUpperCase()
    .split("-")
    .some((group) => [...NL_PLATE_LETTER_REJECTS].some((pair) => group.includes(pair)));
}

function scrubNlLicensePlate(text: string): { text: string; count: number } {
  return replaceMatches(
    text,
    NL_LICENSE_PLATE_RE,
    "[LICENSE_PLATE]",
    nlLicensePlateValid,
  );
}

export const nlLicensePlateDetector: Detector = {
  type: "license_plate",
  scrub: scrubNlLicensePlate,
};

const DOB_MONTHS = [
  "january", "february", "march", "april", "may", "june", "july", "august",
  "september", "october", "november", "december",
  "januari", "februari", "maart", "mei", "juni", "juli", "augustus", "oktober",
  "januar", "jänner", "februar", "märz", "mai", "dezember",
  "jan", "feb", "mar", "apr", "jun", "jul", "aug", "sep", "sept", "oct", "nov",
  "dec", "mrt", "okt", "mär", "mrz", "dez",
];
/**
 * ``word`` as a pattern matching either case of each letter. Not the ``i``
 * flag: Python's ``re.IGNORECASE`` folds ``ı`` and ``İ`` onto ``i``, Rust and
 * JS do not.
 */
function ci(word: string): string {
  return [...word]
    .map((c) => {
      const upper = c.toUpperCase();
      if (upper !== c) return `[${c}${upper}]`;
      return /[.*+?^${}()|[\]\\]/.test(c) ? `\\${c}` : c;
    })
    .join("");
}

const DOB_SP = String.raw`[ \t${GROUP_SPACES}]`;
const DOB_SPACES = `${DOB_SP}{1,3}`;
const DOB_SEP = String.raw`[\-./${GROUP_DASHES}]${DOB_SP}?`;
const DOB_MONTH = String.raw`(?:${DOB_MONTHS.map(ci).join("|")})\.?`;
const DOB_ORDINAL = `(?:${["st", "nd", "rd", "th"].map(ci).join("|")})`;
const DOB_YEAR = String.raw`(?:[0-9]{4}|['’]?[0-9]{2})`;
const DOB_DATE = [
  String.raw`[0-9]{4}${DOB_SEP}[0-9]{1,2}${DOB_SEP}[0-9]{1,2}`,
  String.raw`[0-9]{4}${DOB_SEP}${DOB_MONTH}${DOB_SEP}[0-9]{1,2}`,
  String.raw`[0-9]{1,2}${DOB_SEP}[0-9]{1,2}${DOB_SEP}${DOB_YEAR}`,
  String.raw`[0-9]{4}${DOB_SP}[0-9]{1,2}${DOB_SP}[0-9]{1,2}`,
  String.raw`[0-9]{1,2}${DOB_SP}[0-9]{1,2}${DOB_SP}(?:[0-9]{4}|[0-9]{2})`,
  String.raw`[0-9]{1,2}(?:\.|${DOB_ORDINAL})?(?:${DOB_SPACES}(?:${ci("of")}${DOB_SPACES})?|${DOB_SEP})` +
    String.raw`${DOB_MONTH}(?:,?${DOB_SPACES}|${DOB_SEP})${DOB_YEAR}`,
  String.raw`${DOB_MONTH}${DOB_SPACES}[0-9]{1,2}${DOB_ORDINAL}?,?${DOB_SPACES}${DOB_YEAR}`,
  String.raw`[0-9]{8}`,
].join("|");
const DOB_GAP =
  String.raw`(?:[ \t${GROUP_SPACES}:=|"'${"`"}*_>\\\u2018\u2019\u201c\u201d\u201e\xab\xbb${GROUP_DASHES}\-]` +
  String.raw`|<\/?[A-Za-z][A-Za-z0-9]{0,9}>){0,24}`;
const DOB_WORD_SEP = String.raw`[ _\t${GROUP_SPACES}\-]{0,3}`;

function dobRe(labels: string): RegExp {
  return new RegExp(
    `(?:${labels})${DOB_GAP}(?:${ci("is")}[tT]?${DOB_SPACES})?(${DOB_DATE})`,
    "gu",
  );
}

const DOB_EN_RE = dobRe(
  String.raw`${ci("d.o.b")}\.?|${ci("dob")}` +
    `|${ci("date")}${DOB_WORD_SEP}${ci("of")}${DOB_WORD_SEP}${ci("birth")}` +
    `|${ci("birth")}${DOB_WORD_SEP}${ci("date")}|${ci("born")}(?:${DOB_SPACES}${ci("on")})?`,
);
const DOB_NL_RE = dobRe(
  `${ci("geboren")}(?:${DOB_SPACES}${ci("op")})?|${ci("geboortedatum")}` +
    `|${ci("geb.")}(?:(?:-|${DOB_SPACES})?${ci("datum")}|${DOB_SPACES}${ci("op")})?`,
);
const DOB_DE_RE = dobRe(
  `${ci("geboren")}(?:${DOB_SPACES}${ci("am")})?|${ci("geburtsdatum")}` +
    `|${ci("geb.")}(?:(?:-|${DOB_SPACES})?${ci("datum")}|${DOB_SPACES}${ci("am")})?`,
);

function dobDayMonthOk(first: number, second: number): boolean {
  return first >= 1 && first <= 31 && second >= 1 && second <= 31 && Math.min(first, second) <= 12;
}

/**
 * Day 1–31 and month 1–12, day and month accepted in either order. Eight bare
 * digits are ``YYYYMMDD`` or day and month then a ``YYYY`` year.
 */
function dobDateValid(date: string): boolean {
  const runs = date.match(/[0-9]+/g)!;
  const numbers = runs.map(Number);
  if (runs.length === 1) {
    const d = runs[0]!;
    const month = Number(d.slice(4, 6));
    const day = Number(d.slice(6));
    const yearFirst = month >= 1 && month <= 12 && day >= 1 && day <= 31;
    return yearFirst || dobDayMonthOk(Number(d.slice(0, 2)), Number(d.slice(2, 4)));
  }
  if (runs.length === 2) {
    const day = Number(runs.find((r) => r.length <= 2));
    return day >= 1 && day <= 31;
  }
  if (runs[0]!.length === 4) {
    return numbers[1]! >= 1 && numbers[1]! <= 12 && numbers[2]! >= 1 && numbers[2]! <= 31;
  }
  return dobDayMonthOk(numbers[0]!, numbers[1]!);
}

const DOB_TAIL_SEP_RE = new RegExp(`[\\-./${GROUP_DASHES}]`, "u");

/**
 * The label starts a word (``_`` before it is fine), and the date is not the
 * head of a longer number.
 */
function dobBoundsOk(text: string, start: number, end: number): boolean {
  if (start > 0 && /[A-Za-z0-9]/.test(text[start - 1]!)) {
    return false;
  }
  if (isAsciiDigit(text[end])) {
    return false;
  }
  return !(DOB_TAIL_SEP_RE.test(text[end] ?? "") && isAsciiDigit(text[end + 1]));
}

function makeDobDetector(pattern: RegExp): Detector {
  return {
    type: "date_of_birth",
    scrub(text: string): { text: string; count: number } {
      const re = cloneRegExp(pattern);
      let count = 0;
      const parts: string[] = [];
      let last = 0;
      let m: RegExpExecArray | null;
      while ((m = re.exec(text)) !== null) {
        const date = m[1]!;
        const end = m.index + m[0].length;
        const start = end - date.length;
        if (!(dobBoundsOk(text, m.index, end) && dobDateValid(date))) {
          re.lastIndex = m.index + 1;
          continue;
        }
        const r = mask("[DATE_OF_BIRTH]", date);
        parts.push(text.slice(last, start));
        parts.push(r.text);
        last = end;
        if (r.masked) count += 1;
      }
      if (parts.length === 0) {
        return { text, count: 0 };
      }
      parts.push(text.slice(last));
      return { text: parts.join(""), count };
    },
  };
}

export const dobEnDetector = makeDobDetector(DOB_EN_RE);
export const dobNlDetector = makeDobDetector(DOB_NL_RE);
export const dobDeDetector = makeDobDetector(DOB_DE_RE);

const SECRET_PREFIX_RE = new RegExp(
  [
    "sk-[A-Za-z0-9_-]{20,}",
    "gh[pousr]_[A-Za-z0-9]{36,}",
    "github_pat_[A-Za-z0-9_]{22,}",
    "(?:AKIA|ASIA)[0-9A-Z]{16}",
    "xox[abposr]-[A-Za-z0-9-]{10,}",
    "[rs]k_(?:live|test)_[A-Za-z0-9]{16,}",
    "AIza[0-9A-Za-z_-]{35}",
    "foro_(?:pat|oat|ing|ort)_[A-Za-z0-9_-]{20,}",
    "eyJ[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}",
  ].join("|"),
  "g",
);
const BEARER_RE = /[Bb][Ee][Aa][Rr][Ee][Rr][ \t]+([A-Za-z0-9._~+/-]{16,}=*)/g;
// The password in a URL's userinfo (``postgres://app:pw@db``, ``redis://:pw@cache``),
// up to the last ``@`` of the authority: an unencoded ``p@ss`` is masked whole.
const URL_CREDENTIAL_RE = /[A-Za-z][A-Za-z0-9+.-]{0,30}:\/\/[^\s/:@]{0,256}:([^\s/]{1,256})@/g;
const SECRET_EDGE_RE = /[A-Za-z0-9_-]/;

function secretBoundaryOk(text: string, start: number, end: number): boolean {
  return (
    !(start > 0 && SECRET_EDGE_RE.test(text.charAt(start - 1))) &&
    !(end < text.length && SECRET_EDGE_RE.test(text.charAt(end)))
  );
}

function bearerCredentialValid(value: string): boolean {
  return /\d/.test(value) || /[A-Z]/.test(value.slice(1));
}

/** Mask group 1 of every `pattern` match that `ok` accepts, keeping the rest. Group 1 is the last occurrence of its text in the match. */
function maskCredentials(
  src: string,
  pattern: RegExp,
  ok: (src: string, m: RegExpExecArray) => boolean,
): { text: string; count: number } {
  let out = "";
  let last = 0;
  let count = 0;
  const re = cloneRegExp(pattern);
  for (let m = re.exec(src); m !== null; m = re.exec(src)) {
    if (!ok(src, m)) continue;
    const cred = m[1] ?? "";
    const credEnd = m.index + m[0].lastIndexOf(cred) + cred.length;
    const credStart = credEnd - cred.length;
    const r = mask("[SECRET]", cred);
    out += src.slice(last, credStart) + r.text;
    last = credEnd;
    if (r.masked) count += 1;
  }
  if (last === 0) return { text: src, count: 0 };
  return { text: out + src.slice(last), count };
}

function scrubSecret(text: string): { text: string; count: number } {
  // URL passwords first, so one that is itself a vendor key is masked once.
  const url = maskCredentials(text, URL_CREDENTIAL_RE, () => true);
  const prefixed = replaceMatches(
    url.text,
    SECRET_PREFIX_RE,
    "[SECRET]",
    undefined,
    false,
    (t, s, e) => (secretBoundaryOk(t, s, e) ? e : s),
  );
  const bearer = maskCredentials(
    prefixed.text,
    BEARER_RE,
    (src, m) => !(m.index > 0 && SECRET_EDGE_RE.test(src.charAt(m.index - 1))) && bearerCredentialValid(m[1] ?? ""),
  );
  return { text: bearer.text, count: url.count + prefixed.count + bearer.count };
}

export const secretDetector: Detector = { type: "secret", scrub: scrubSecret };

export const UNIVERSAL_DETECTORS: readonly Detector[] = [
  secretDetector,
  emailDetector,
  ibanDetector,
  creditCardDetector,
  bicDetector,
  macDetector,
  imeiDetector,
  ipDetector,
  locationDetector,
];
