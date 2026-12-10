"""Pattern detectors: regex + checksum where one exists.

Ported from foro-sh/platform ``infra/templates/foro-pii.mts``. Detector order
matters — earlier matches become digit-free placeholders before looser
numeric detectors run.

Patterns:
- Email uses bounded quantifiers (unbounded local-part ``+`` is ReDoS-prone)
  and ``(?!@)`` so glued addresses (``a@b.comc@d.com``) backtrack to two hits.
  Local part, domain labels, and TLD accept Unicode letters (EAI / IDN); a
  TLD in a script written without spaces (CJK, Thai, …) may not mix with
  other scripts, so glued prose after the address is not taken into it.
  When a TLD absorbs a following IBAN/card/IP/MAC/location
  (``ada@example.comNL91…`` / ``…com192.0.2.1`` / ``…comaa:bb:…``), the match
  is shortened so both hits still redact.
- Percent-encoded email (``ada%2Bnews%40example.com``, as query strings and
  URL userinfo carry it): ``%40`` between a local part and a dotted domain is
  masked whole. Only escapes an address can hold (``+ - . _`` and non-ASCII
  bytes) belong to it, so ``%3D`` / ``%2F`` / ``%2C`` / ``%22`` end it like the
  characters they stand for, and ``%40babel%2Fcore`` is left alone.
- Spaced IBANs use separate upper- and lower-case optional-space patterns so a
  trailing word is not swallowed by a mixed-case class. A fourth pattern allows
  mixed case and hyphen/tab/nbsp/slash separators when groups are explicitly separated
  (trailing word boundary blocks trailing-word swallow). A fifth matches a single
  hyphen after the check digits (``NL91-ABNA0417164300``).   Soft hyphens and zero-width characters are stripped before IBAN matching.
- Credit cards include 4-4-4-4-x (17–19 digits), Amex 4-6-5, Diners 4-6-4
  groupings as well as 4-4-4-x and compact; Luhn plus an issuer-prefix gate
  (2–6, or 15 digits) keeps ms timestamps / ISBN-13s from matching;
  grouped forms also accept tab, nbsp, ideographic space, unicode dashes,
  ``.``, and ``/``; zero-width characters are stripped before matching.
- IP: IPv6 with an embedded dotted quad (``::ffff:a.b.c.d``, NAT64
  ``64:ff9b::a.b.c.d``) is matched whole before bare IPv4, so bare IPv4 may
  follow a label colon (``host:10.0.0.1``); leading zeros in octets are
  accepted (``192.168.001.001``).
- MAC: colon/dash IEEE, dotted IEEE (``aa.bb.cc.dd.ee.ff``), Cisco dotted,
  and Huawei/H3C ``aabb-ccdd-eeff`` (with a hex letter) forms (AP: device MAC
  is personal data). A label colon (``mac:aa:bb:…``) is allowed; a preceding
  hex group is not.
- IMEI: hyphen/space/slash/dot-grouped 15-digit forms with Luhn (AP: gegevens
  over elektronische communicatie / device identifiers). Compact 15-digit
  IMEIs that are also Luhn-valid collide with Amex and stay under ``credit_card``.
- IP: IPv4 octet-bounded regex; IPv6 candidate shapes validated via
  ``ipaddress`` (AP notes IP addresses can be personal data).
- Location: decimal lat/lon pairs with ≥3 fractional digits, optional
  ``N``/``S``/``E``/``W`` hemisphere letters, and range checks (AP lists
  locatiegegevens as privacy-sensitive). Pairs with both |values| <= 1 are
  rejected (open ocean; embedding / weight vectors). Degrees-minutes(-seconds)
  pairs need a degree sign, minute mark, and hemisphere letter per half.
- US SSN: hyphen/space/dot/slash or compact 9-digit with SSA area/group/serial
  rejects, plus obvious fakes (all-same digit, 123456789 / 987654321). Grouped
  SSN / BSN forms also accept nbsp, thin / narrow nbsp, and unicode dashes.
- US ITIN (``tax_id``): grouped ``9XX-XX-XXXX`` only (hyphen, space, nbsp, or
  unicode dash), first digit 9 and 4th–5th digits in the IRS ITIN ranges. The
  compact form collides with BSNs and 9-digit invoice numbers.
- UK NHS number (``ssn``): grouped ``943 476 5919`` / ``943-476-5919`` only
  (space, nbsp, hyphen or unicode dash) with the mod-11 check digit. No NHS
  number starts with 0, so NL trunk-``0`` phone numbers are not taken. The
  compact form collides with Unix timestamps. After a lone ``1`` and a
  separator it is a NANP number with country code (``1-943-476-5919``) and is
  left to the phone detector.
- UK National Insurance number (``ssn``): two prefix letters, six digits and
  a suffix ``A``–``D``, any case, compact ``AB123456C`` or with a space after
  the prefix, between digit pairs and before the suffix (``AB 12 34 56 C``,
  ``AB 123456 C``, ``AB 12 34 56C``). ``AB 123456 C`` needs an uppercase
  prefix, and the suffix may be left off only in ``AB 12 34 56`` with an
  uppercase prefix. HMRC prefix rules reject ``QQ`` (the placeholder prefix),
  ``GB``, ``ZZ`` and other unissued prefixes. A compact hit next to ``-`` or
  before ``=`` (order refs, base64 padding), or a suffixless hit followed by
  another digit group, is left alone; URL path segments (``/ni/AB123456C``)
  are masked.
- UK VAT number (``vat_id``): uppercase ``GB`` or ``XI`` + 9 digits, compact
  or printed ``GB 123 4567 82`` (single space or nbsp between groups), with an
  optional 3-digit branch suffix (``GB 123 4567 82 001``) that is not part of
  the check. HMRC mod-97 check over the 9 digits with weights
  ``8 7 6 5 4 3 2 10 1``: remainder 0, or 42 / 55 when the first three digits
  are 100 or above (python-stdnum ``stdnum/gb/vat.py``). Government and
  health-authority numbers (``GBGD`` / ``GBHA``) have no check and are left
  out.
- German Steuer-IdNr (tax_id): 11 digits, compact or grouped ``12 345 678 901``,
  with structure + mod-11/10 check.
- German USt-IdNr (``vat_id``): uppercase ``DE`` + 9 digits, compact or
  grouped ``DE 136 695 976``, with ISO 7064 MOD 11,10 check.
- German ID card / passport document number (``passport``): 9 chars from the
  alphabet ``C F G H J K L M N P R T V W X Y Z 0-9`` (vowels and digit
  look-alikes excluded; BSI TR-03110 / ICAO Doc 9303), first letter one of
  ``L M N P R T V W X Y`` (ID card, issued since Nov 2010) or ``C F G H J K``
  (passport) — not distinguished further, both mask as ``passport``, same as
  the NL counterpart. An optional 10th MRZ check digit (ICAO 9303: weights
  7-3-1 cyclic, ``A``=10 .. ``Z``=35, sum mod 10) is validated when present;
  without it the match is format-only. At least one digit is required in the
  9-char number, which rejects all-letter license-key-shaped strings. A hit
  next to ``-`` or before ``=`` (order refs, base64 padding) is left alone,
  same guard as the NINO detector.
- NL BTW-id (``vat_id``): ``NL`` + 9 digits + ``B`` + 2 digits with optional
  spaces/dots (format only — post-2020 sole-trader ids are not elfproef-gated).
- NL passport / ID-card number (``passport``): 9-char RvIG document number
  (``[A-Za-z]{2}[0-9A-Za-z]{6}[0-9]``, letter O forbidden after uppercasing)
  — national identificatienummer alongside BSN; format only, no check digit.
- NL postcode (``address``): ``1234 AB`` / ``1234AB`` (one or more spaces)
  with uppercase letters only and SA/SD/SS rejects — structured fragment, not
  street-address NER.
- UK postcode (``address``): ``NW1 6XE`` / ``EC1A 1BB``, uppercase, spaced
  (compact ``NW16XE`` collides with ordinary tokens). The outward letters must
  be a Royal Mail area, which rejects ``A4 2PK`` / ``PS5 1TB``.
- Street address (``address``): street name + house number per pack. ``nl``: a
  capitalized word ending in ``straat``/``str.``/``laan``/``weg``/``gracht``/…
  then the number (``Kerkstraat 12``), ``Grote``/``Oude``/``Nieuwe``/… before
  ``Markt``/``Gracht``/… (``Grote Markt 1``), or ``Laan van`` + name (``Laan
  van Meerdervoort 52``); ``de``: ``-straße``/``-str.``/``-weg``/``-ring``/… or
  an ``-er`` adjective / hyphen before ``Straße``/``Allee``/``Platz``/…
  (``Berliner Straße 17``, ``Hauptstr.5``); ``en``: number, 1–3 capitalized
  words, then ``Street``/``Road``/``Avenue``/… or an abbreviation with an
  optional dot (``221B Baker Street``, ``5 Elm Ct.``). Up to three capitalized
  words before the street word are taken with it. A bare street name without a
  number is not flagged. Recall comes first: a word that ends in a street
  suffix is masked with its number (``Keypad 3``, ``Supermarkt 24``). Up to
  three spaces, tabs, or no-break spaces separate street and number, or a
  comma plus one to three of them (``Birkhahnstraße, 676``, ``518, Hollywater
  Road``). A comma with no space after it is a CSV field separator, so
  ``id,Kerkstraat,2024-01-15`` keeps the bare street name clean. The comma
  form inherits the same over-masking as the comma-less one rather than a
  separate rule, so ``Chapter 12, Main Street`` and ``Kerkstraat, 2024`` mask
  exactly as their comma-less twins already do; a year reject would have to
  drop the comma-less form too and would leak four-digit house numbers.
  German function words that end in ``-er`` (``Der``, ``Hier``, ``Oder``, …)
  do not start a DE match. House numbers may carry up to three letters and a
  range (``12bis``, ``221-223``), after an optional ``Nr.``/``no`` in ``nl`` and
  ``de``. ``\b`` is ASCII in every backend.
- NL kenteken (``license_plate``): hyphenated RDW sidecodes 1–14 (case-
  insensitive), with SA/SD/SS letter-pair rejects.
- Phone packs: international first (any active pack, before national IDs; a
  ``(0)`` trunk may sit between groups, and a run of groups past 15 digits is
  masked whole since it holds more than one number), NL
  national (allows ``/`` and parentheses; rejects hex-digest glue), NANP, DE
  national (DE excludes exact Dutch ``06…`` 10-digit mobiles and separator-free
  12-digit UPC collisions; same hex-glue guard). All phone forms also accept
  nbsp, thin / narrow nbsp, and unicode dashes between groups. The
  international form also reads URL encoding: ``%2B`` for the leading ``+``,
  ``%20`` / ``%28`` / ``%29`` between groups, and the ``+`` that form
  encoding writes for a space (``%2B31+6+12345678``), except after a literal
  leading ``+``. It may start right after an escape (``tel%3A%2B31…``).
- BSN spaced/dotted/hyphenated ``111-222-333`` groups.
- BE rijksregisternummer (``bsn``): grouped ``YY.MM.DD-SSS.CC`` only (dot,
  space, nbsp, or hyphen between any of the five groups), mod-97 check
  digit against either the pre- or post-2000 birth-year variant, with a
  plausible month (0-12) and day (0-31). The compact 11-digit form is left
  alone: it collides with German tax ids and 11-digit phone numbers too
  often for the checksum alone to gate it. Four dot-separated groups
  with another separator in the remaining gap (``85.07.30.033 28``,
  ``85 07.30.033.28``) are an IPv4 shape, which the universal IP detector
  masks first.
- Date of birth (``date_of_birth``): a date is masked only when a birth
  label comes right before it on the same line, since a bare date cannot be
  told from an invoice or order date. Labels per pack, any case: ``en``
  ``DOB`` / ``D.O.B.`` / ``date of birth`` / ``birth date`` / ``born
  (on)``; ``nl`` ``geboren (op)`` / ``geboortedatum`` / ``geb. (op)`` /
  ``geb.datum``; ``de`` ``geboren (am)`` / ``Geburtsdatum`` / ``geb. (am)``
  / ``Geb.-Datum`` / ``Geb. Datum``. The English words may be joined by up
  to three spaces, ``_`` or ``-``, or nothing (``Date Of  Birth``,
  ``date_of_birth``, ``birthDate``), and an ``_`` may precede the label
  (``patient_dob``). Up to 24 spaces, tabs, ``:``, ``=``, ``|``, quotes,
  backticks, ``*``, ``_``, ``>``, backslashes, dashes or short HTML/XML tags
  (``</b>``, ``<td>``) sit between label and date (Markdown, HTML, escaped
  JSON), then an optional ``is`` / ``ist`` (``date of birth is 12 March
  1985``). Dates: ``1990-04-23``, ``14-07-1988`` / ``07/14/88`` /
  ``14-7-'88`` / ``23. 04. 1990`` / ``23 04 1990`` / ``14 07 88`` / ``1990
  04 23`` (day and month in either order), ``19900423`` / ``14071988``, and
  a month name (en/nl/de, full or abbreviated) with a day and year (``23.
  April 1990``, ``April 23, 1990``, ``23-Apr-90``, ``1990-Apr-23``, ``May 5
  '88``). Separators include nbsp, thin spaces and unicode dashes. Only the
  date is masked; the label stays readable. A date followed by more digits
  is left to the other detectors, and the BE rijksregisternummer
  (``85.07.30-033.28``) runs first. In JSON text the key is a label like
  any other, but ``scrub_payload`` scrubs each value on its own, so
  ``{"dob": "1990-04-23"}`` as a payload keeps its date.
- Secrets (``secret``): not PII, but the same leak path into logs and model
  context. Vendor-prefixed keys (``sk-``, ``ghp_``/``gho_``/…, ``github_pat_``,
  AWS ``AKIA``/``ASIA``, Slack ``xox?-``, Stripe ``sk_``/``rk_``, Google
  ``AIza``, foro ``foro_pat_``/``foro_oat_``/``foro_ing_``/``foro_ort_``) and
  JWTs, bounded by non-``[A-Za-z0-9_-]`` on both sides. After ``Bearer`` (any
  case) only the credential is masked, and only when it is 16+ chars with a
  digit or a non-initial uppercase letter, so ``bearer responsibilities``
  stays prose. The password in a URL's userinfo (``scheme://user:pw@host``)
  is masked too, leaving scheme, user and host. Runs first so a key's digit
  runs are not taken by phone/ID detectors.

``UNIVERSAL_DETECTORS`` (secret, email, IBAN, credit card, BIC, MAC, IMEI, IP, location)
always run; locale detectors are selected by ``languages=`` in the scrub layer.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Literal

PiiCategory = Literal[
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
    "address",
    "license_plate",
    "date_of_birth",
    "secret",
]


@dataclass(frozen=True)
class Detector:
    type: PiiCategory
    scrub: Callable[[str], tuple[str, int]]


_PUA_START = 0xE000
_PUA_END = 0xF8FF
_PUA_SIZE = _PUA_END - _PUA_START + 1


@dataclass
class ScrubOptions:
    """Per-``scrub_text`` ``types`` / ``allow`` state behind ``emit``.

    A protected match is swapped for a three-char token ``S c1 c2`` that no
    later detector matches, so it stays shielded, and ``restore`` puts the
    original back once every detector has run. ``S`` is the first private-use
    code point absent from ``source``, picked at the first protected match;
    ``c1 c2`` encode the stash index in base 6400 from U+E000.
    """

    source: str
    types: frozenset[str] | None
    allow: frozenset[str]
    sentinel: str | None = None
    stash: list[str] = field(default_factory=list)

    def protects(self, kind: str, value: str) -> bool:
        if self.types is not None and kind not in self.types:
            return True
        return kind != "secret" and value.lower() in self.allow

    def protect(self, value: str) -> str:
        from pii_mcp.scrub import PiiScrubError

        if self.sentinel is None:
            used = set(self.source)
            self.sentinel = next(
                (chr(c) for c in range(_PUA_START, _PUA_END + 1) if chr(c) not in used),
                None,
            )
            if self.sentinel is None:
                raise PiiScrubError("no unused private-use character to protect a value with")
        index = len(self.stash)
        if index >= _PUA_SIZE * _PUA_SIZE:
            raise PiiScrubError("too many protected values in one string")
        self.stash.append(value)
        return (
            self.sentinel
            + chr(_PUA_START + index // _PUA_SIZE)
            + chr(_PUA_START + index % _PUA_SIZE)
        )

    def restore(self, text: str) -> str:
        if self.sentinel is None:
            return text
        parts: list[str] = []
        last = 0
        while (at := text.find(self.sentinel, last)) != -1:
            parts.append(text[last:at])
            pair = text[at + 1 : at + 3]
            if len(pair) == 2 and all(_PUA_START <= ord(c) <= _PUA_END for c in pair):
                index = (ord(pair[0]) - _PUA_START) * _PUA_SIZE + ord(pair[1]) - _PUA_START
                if index < len(self.stash):
                    parts.append(self.stash[index])
                    last = at + 3
                    continue
            parts.append(self.sentinel)
            last = at + 1
        parts.append(text[last:])
        return "".join(parts)


SCRUB_OPTIONS: ContextVar[ScrubOptions | None] = ContextVar("pii_mcp_scrub_options", default=None)


def emit(placeholder: str, value: str) -> tuple[str, bool]:
    """Replacement for an accepted match of ``value`` and whether it counts as masked.

    The type is the placeholder lower-cased without brackets (``[CREDIT_CARD]``
    -> ``credit_card``). Every placeholder write goes through here.
    """
    options = SCRUB_OPTIONS.get()
    if options is None or not options.protects(placeholder[1:-1].lower(), value):
        return placeholder, True
    return options.protect(value), False


def _replace_matches(
    text: str,
    pattern: re.Pattern[str],
    placeholder: str,
    is_valid: Callable[[str], bool] | None = None,
    context_ok: Callable[[str, int, int], bool] | None = None,
    retry: bool = False,
    accept_end: Callable[[str, int, int], int] | None = None,
) -> tuple[str, int]:
    """Replace accepted matches.

    ``retry`` resumes a rejected match at ``start + 1`` instead of its end, so
    an overlapping bogus candidate (``2024 4111 1111 1111`` failing Luhn) does
    not swallow the real hit that starts inside it.

    ``accept_end`` gets ``(text, start, end)`` and returns where the
    replacement ends (``start`` rejects), so a grouped hit that swallowed a
    trailing word can be cut back to the prefix that validates, or a hit can
    be re-measured against the surrounding text.
    """
    count = 0
    parts: list[str] = []
    last = pos = 0
    while (match := pattern.search(text, pos)) is not None:
        start, end = match.span()
        if accept_end is not None:
            end = accept_end(text, start, end)
        if end == start or (is_valid is not None and not is_valid(match.group(0))) or (
            context_ok is not None and not context_ok(text, start, end)
        ):
            pos = start + 1 if retry else max(match.end(), start + 1)
            continue
        replacement, masked = emit(placeholder, text[start:end])
        parts.append(text[last:start])
        parts.append(replacement)
        last = pos = end
        count += masked
    if not parts:
        return text, 0
    parts.append(text[last:])
    return "".join(parts), count


# Letters and digits are Unicode (``[^\W_]``): EAI / IDN addresses such as
# ``josé@example.com``, ``ada@münchen.de`` or ``田中@example.jp`` are as
# personal as ASCII ones. Scripts written without spaces (Thai, Lao, Tibetan,
# Myanmar, Khmer, kana, Bopomofo, CJK, Hangul, fullwidth forms) glue prose
# straight onto an address (``请发送至ada@example.com以便``), so a TLD is
# either all such script or free of it, and one such letter after the TLD ends
# the address. The local part may mix scripts (``田中123@``): glued prose
# before it is over-masked rather than a name part leaked.
_UNSPACED_SCRIPTS = (
    "\u0e00-\u0eff\u0f00-\u0fff\u1000-\u109f\u1100-\u11ff"
    "\u1780-\u17ff\u3000-\u31ff\u3400-\u4dbf\u4e00-\u9fff"
    "\ua960-\ua97f\uac00-\ud7ff\uf900-\ufaff\uff00-\uffef"
    "\U00020000-\U0003ffff"
)
_UNSPACED_CHAR_RE = re.compile(f"[{_UNSPACED_SCRIPTS}]")
_EMAIL_ALNUM = r"[^\W_]"
_EMAIL_LOCAL_CHARS = r"\w.%+-"  # class body, shared with the local-part walk
_EMAIL_LOCAL = rf"[{_EMAIL_LOCAL_CHARS}]{{1,64}}"
_EMAIL_TLD = (
    rf"(?:(?:(?![{_UNSPACED_SCRIPTS}])[^\W\d_]){{2,24}}"
    rf"|(?:(?=[{_UNSPACED_SCRIPTS}])[^\W\d_]){{2,24}})"
)
EMAIL_RE = re.compile(
    rf"{_EMAIL_LOCAL}@(?:{_EMAIL_ALNUM}|-){{1,63}}"
    rf"(?:\.(?:{_EMAIL_ALNUM}|-){{1,63}})*\.{_EMAIL_TLD}(?!@)"
)

# After a shortened email, remainder may start a new structured hit.
_EMAIL_NEXT_PII_RE = re.compile(
    r"(?:"
    r"[A-Za-z]{2}\d{2}[A-Za-z0-9]"  # IBAN
    r"|\d{13,19}"  # compact card
    r"|\d{3}[- ./]?\d{2}[- ./]?\d{4}"  # SSN
    r"|\d{3}[ .]\d{3}[ .]\d{3}"  # spaced BSN
    r"|\d{8,9}(?!\d)"  # BSN / short national id
    r"|(?:\d{1,3}\.){3}\d{1,3}"  # IPv4
    r"|\d{1,3}\.\d{3,8}"  # location lat
    r"|[0-9A-Fa-f]{2}([-:/.])[0-9A-Fa-f]{2}"  # MAC
    r"|(?:[0-9A-Fa-f]{3,4}:|::)"  # IPv6 (3–4 digit hextet or compressed)
    rf"|{_EMAIL_LOCAL}@"  # another email
    r"|[+0]\d"  # phone-ish
    r")"
)


def _email_end_ok(text: str, end: int) -> bool:
    if end >= len(text):
        return True
    ch = text[end]
    if ch == "@":
        return False
    if not ch.isalnum() or _UNSPACED_CHAR_RE.match(ch):
        return True
    return _EMAIL_NEXT_PII_RE.match(text, end) is not None


# How far back from a greedy email end to look for a clean shorter one
# (24-char TLD + 63-char label, with room); bounds the per-end full match.
_EMAIL_SHORTEN_SPAN = 128


def _email_should_peel(text: str, start: int, end: int) -> bool:
    """True when trailing TLD letters belong to following letter-led PII (MAC)."""
    for try_end in range(end - 1, start, -1):
        if not text[try_end].isalpha():
            break
        # Cheap next-PII test first; the full email match rarely runs.
        if _EMAIL_NEXT_PII_RE.match(text, try_end) is None:
            continue
        if EMAIL_RE.fullmatch(text, start, try_end) is not None:
            return True
    return False


_EMAIL_DOMAIN_RUN_RE = re.compile(r"[\w.-]*")
_EMAIL_NON_LOCAL_RE = re.compile(rf"[^{_EMAIL_LOCAL_CHARS}]")


def _find_email(text: str, pos: int) -> re.Match[str] | None:
    """Leftmost ``EMAIL_RE`` match at or after ``pos``.

    Unicode letter classes make every word of long prose a local-part
    candidate, so the regex is anchored per ``@`` instead of searched: a match
    for this ``@`` starts at the leftmost local-part char before it (64 at
    most, never past ``pos`` or an earlier ``@``), and whether it matches
    depends only on the domain after the ``@``. Taking the ``@``s in order
    keeps the whole-text search result, since a match for one ``@`` starts
    before any match for the next."""
    at = text.find("@", pos)
    while at != -1:
        run_end = _EMAIL_DOMAIN_RUN_RE.match(text, at + 1).end()
        # No dot in the domain run: no TLD, so no address at this ``@``.
        if text.find(".", at + 1, run_end) != -1:
            # Leftmost local-part start: the chars before the ``@`` up to the
            # last non-local one, searched in the reversed 64-char window.
            before = text[max(pos, at - 64) : at][::-1]
            stop = _EMAIL_NON_LOCAL_RE.search(before)
            start = at - (stop.start() if stop else len(before))
            if start < at and (match := EMAIL_RE.match(text, start)) is not None:
                return match
        at = text.find("@", at + 1)
    return None


_PERCENT_ESCAPE_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_HIGH_BYTE_ESCAPE = r"%[89A-Fa-f][0-9A-Fa-f]"
_ENCODED_LOCAL_ESCAPE_RE = re.compile(rf"%2[BbDdEe]|%5[Ff]|{_HIGH_BYTE_ESCAPE}")
_ENCODED_LABEL = rf"(?:{_EMAIL_ALNUM}|-|{_HIGH_BYTE_ESCAPE}){{1,63}}"
_ENCODED_DOMAIN_RE = re.compile(rf"{_ENCODED_LABEL}(?:\.{_ENCODED_LABEL})*\.{_EMAIL_TLD}")


def _encoded_local_start(text: str, at: int, floor: int) -> int:
    """Start of the local part that ends at ``at`` (``at`` itself when empty).

    Walks back at most 64 characters or escapes, never past ``floor``, and
    stops at an escape that cannot be part of an address, so the hex digits of
    the ``%3D`` in ``email%3Dada%40example.com`` are not read as its name.
    """
    start = at
    for _ in range(64):
        if start - 3 >= floor and _PERCENT_ESCAPE_RE.match(text, start - 3):
            if _ENCODED_LOCAL_ESCAPE_RE.match(text, start - 3) is None:
                break
            start -= 3
        elif start > floor and (text[start - 1].isalnum() or text[start - 1] in "_.+-"):
            start -= 1
        else:
            break
    return start


def _scrub_encoded_email(text: str) -> tuple[str, int]:
    """Mask addresses whose ``@`` is percent-encoded (``ada%40example.com``)."""
    count = 0
    parts: list[str] = []
    last = 0
    at = text.find("%40")
    while at != -1:
        start = _encoded_local_start(text, at, last)
        domain = _ENCODED_DOMAIN_RE.match(text, at + 3) if start < at else None
        if domain is not None:
            replacement, masked = emit("[EMAIL]", text[start : domain.end()])
            parts.append(text[last:start])
            parts.append(replacement)
            last = domain.end()
            count += masked
        at = text.find("%40", at + 3)
    if not parts:
        return text, 0
    parts.append(text[last:])
    return "".join(parts), count


def _scrub_literal_email(text: str) -> tuple[str, int]:
    """Mask emails; shorten when the TLD absorbed a following structured hit."""
    count = 0
    parts: list[str] = []
    last = 0
    pos = 0
    while True:
        match = _find_email(text, pos)
        if match is None:
            break
        start, end = match.start(), match.end()
        if not _email_end_ok(text, end) or _email_should_peel(text, start, end):
            shortened = None
            # A clean shorter end sits within a TLD and a label of the greedy
            # one; past that, the fallback below masks the match as found.
            for try_end in range(end - 1, max(start, end - _EMAIL_SHORTEN_SPAN), -1):
                if EMAIL_RE.fullmatch(text, start, try_end) is None:
                    continue
                if _email_end_ok(text, try_end):
                    shortened = try_end
                    break
            # No clean shorter end (letters glued after the TLD): mask the
            # match as found rather than leak the address.
            if shortened is not None:
                end = shortened
        replacement, masked = emit("[EMAIL]", text[start:end])
        parts.append(text[last:start])
        parts.append(replacement)
        last = end
        pos = end
        count += masked
    if not parts:
        return text, 0
    parts.append(text[last:])
    return "".join(parts), count


def _scrub_email(text: str) -> tuple[str, int]:
    out, count = _scrub_literal_email(text)
    out, n = _scrub_encoded_email(out)
    return out, count + n


email_detector = Detector(type="email", scrub=_scrub_email)

# Unicode Zs separators commonly used in OCR / rich text (thin/figure/nbsp…).
_SEP_SPACE_CHARS = r" \t\r\n\xa0\u2000-\u200a\u202f\u3000"  # class body
_SEP_SPACE = f"[{_SEP_SPACE_CHARS}]"
# Soft hyphen + zero-width chars that OCR/copy-paste insert between groups.
_INVISIBLE = "\u00ad\u200b\u200c\u200d\ufeff"
# Group separators word processors / PDFs substitute for a typed space or
# hyphen in ids and phone numbers: nbsp, thin / narrow nbsp, unicode dashes
# and the minus sign. Plain chars, used as sets and as regex class fragments
# (none is special inside a class).
_GROUP_SPACES = "\xa0\u2009\u202f"
_GROUP_DASHES = "".join(map(chr, range(0x2010, 0x2016))) + "\u2212"

IBAN_RES: tuple[re.Pattern[str], ...] = (
    # Allow after digits (card|IBAN glue); still reject mid-letter (xNL91…).
    re.compile(r"(?<![A-Za-z])[A-Za-z]{2}\d{2}[A-Za-z0-9]{11,30}(?![A-Za-z0-9])"),
    re.compile(rf"\b[A-Z]{{2}}\d{{2}}(?:{_SEP_SPACE}?[A-Z0-9]{{1,4}}){{3,8}}\b"),
    re.compile(rf"\b[a-z]{{2}}\d{{2}}(?:{_SEP_SPACE}?[a-z0-9]{{1,4}}){{3,8}}\b"),
    # Mixed case / hyphen|slash|dot|whitespace groups (one or more seps).
    re.compile(
        rf"(?<![A-Za-z])[A-Za-z]{{2}}\d{{2}}"
        rf"(?:(?:{_SEP_SPACE}|[\-/.])+[A-Za-z0-9]{{1,4}}){{3,8}}(?![A-Za-z0-9])"
    ),
    # Single hyphen after check digits, compact BBAN.
    re.compile(r"(?<![A-Za-z])[A-Za-z]{2}\d{2}-[A-Za-z0-9]{11,30}(?![A-Za-z0-9])"),
)


# SWIFT IBAN registry: country code -> fixed IBAN length.
_IBAN_LENGTHS: dict[str, int] = {
    cc: int(n)
    for cc, n in (
        item.split(":")
        for item in """
        AD:24 AE:23 AL:28 AT:20 AZ:28 BA:20 BE:16 BG:22 BH:22 BI:27 BR:29 BY:28
        CH:21 CR:22 CY:28 CZ:24 DE:22 DJ:27 DK:18 DO:28 EE:20 EG:29 ES:24 FI:18
        FK:18 FO:18 FR:27 GB:22 GE:22 GI:23 GL:18 GR:27 GT:28 HN:28 HR:21 HU:28
        IE:22 IL:23 IQ:23 IS:26 IT:27 JO:30 KW:30 KZ:20 LB:28 LC:32 LI:21 LT:20
        LU:20 LV:21 LY:25 MC:27 MD:24 ME:22 MK:19 MN:20 MR:27 MT:31 MU:30 NI:28
        NL:18 NO:15 OM:23 PK:24 PL:28 PS:29 PT:25 QA:29 RO:24 RS:22 RU:33 SA:24
        SC:31 SD:18 SE:24 SI:19 SK:24 SM:27 SO:23 ST:25 SV:28 TL:23 TN:24 TR:26
        UA:29 VA:22 VG:24 XK:20 YE:30
        """.split()
    )
}


def _iban_valid(value: str) -> bool:
    """Mod-97 plus the registry length for the country, so a hex digest slice
    (``ab531c3778d535f0a16019``) is not an IBAN one time in 97."""
    compact = re.sub(r"[\s\-\u00ad\u200b\u200c\u200d\ufeff/.]+", "", value).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", compact):
        return False
    if _IBAN_LENGTHS.get(compact[:2]) != len(compact):
        return False
    rearranged = compact[4:] + compact[:4]
    remainder = 0
    for ch in rearranged:
        if ch >= "A":
            remainder = (remainder * 100 + (ord(ch) - 55)) % 97
        else:
            remainder = (remainder * 10 + (ord(ch) - 48)) % 97
    return remainder == 1


_IBAN_GROUP_SEP_RE = re.compile(rf"(?:{_SEP_SPACE}|[\-/.])+")


def _iban_accept_len(value: str) -> int:
    """Length of the longest prefix, cut at a group separator, that passes
    mod-97 (``GB82-BIWD-…-25 role`` / ``…6894\nend`` swallowed a word)."""
    if _iban_valid(value):
        return len(value)
    for sep in reversed(list(_IBAN_GROUP_SEP_RE.finditer(value))):
        if _iban_valid(value[: sep.start()]):
            return sep.start()
    return 0


def _scrub_iban(text: str) -> tuple[str, int]:
    """Mask IBANs across ``IBAN_RES``.

    The lookaround patterns (0, 3, 4) retry a rejected match at ``start + 1``
    so a greedy span that fails validation cannot swallow a real IBAN starting
    inside it; the ``\\b``-bounded patterns resume at the match end. Mirrors
    ``need_glue`` in the Rust ``scrub_iban``.
    """
    out = text
    for ch in _INVISIBLE:
        out = out.replace(ch, "")
    count = 0
    for index, pattern in enumerate(IBAN_RES):
        out, n = _replace_matches(
            out,
            pattern,
            "[IBAN]",
            retry=index in (0, 3, 4),
            accept_end=lambda t, s, e: s + _iban_accept_len(t[s:e]),
        )
        count += n
    return out, count


iban_detector = Detector(type="iban", scrub=_scrub_iban)

# One or more whitespace / dash / punct separators between digit groups.
_CC_SEP = rf"(?:{_SEP_SPACE}|[./\-\u2010-\u2015])+"

CREDIT_CARD_RES: tuple[re.Pattern[str], ...] = (
    # 17–19 digit PANs (UnionPay, Maestro, Visa) group as 4-4-4-4-x.
    re.compile(
        rf"(?<!\d)\d{{4}}{_CC_SEP}\d{{4}}{_CC_SEP}\d{{4}}{_CC_SEP}\d{{4}}{_CC_SEP}\d{{1,3}}(?!\d)"
    ),
    re.compile(rf"(?<!\d)\d{{4}}{_CC_SEP}\d{{4}}{_CC_SEP}\d{{4}}{_CC_SEP}\d{{1,4}}(?!\d)"),
    re.compile(rf"(?<!\d)\d{{4}}{_CC_SEP}\d{{6}}{_CC_SEP}\d{{5}}(?!\d)"),
    # Diners Club 14-digit 4-6-4.
    re.compile(rf"(?<!\d)\d{{4}}{_CC_SEP}\d{{6}}{_CC_SEP}\d{{4}}(?!\d)"),
    # Digit/letter glue: \b does not split 1N.
    re.compile(r"(?<!\d)\d{13,19}(?!\d)"),
)


def _luhn_valid(digits: str) -> bool:
    if len(digits) < 13 or len(digits) > 19:
        return False
    total = 0
    double = False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if double:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        double = not double
    return total % 10 == 0


def _card_valid(value: str) -> bool:
    """Luhn plus issuer prefix: payment PANs start 2–6 (Mir, Amex, Visa, MC,
    Discover, UnionPay…); RuPay 81/82 and Troy 9792 are 16-digit exceptions.
    15 digits stay open for UATP (1…) and compact IMEIs. Cuts ~10% Luhn
    collisions on ms timestamps, ISBN/EAN-13, and snowflake ids. 13-digit
    PANs were only ever issued by Visa (4), so other 13-digit runs are EANs."""
    digits = re.sub(r"\D", "", value)
    if not digits:
        return False
    if len(digits) == 13 and digits[0] != "4":
        return False
    # 17–19 digits: only Visa, Maestro, Discover/UnionPay (6), JCB 35 and
    # Mir 2200–2204 issue long PANs; 2/3-led snowflake ids are not cards.
    if len(digits) >= 17 and not digits.startswith(
        ("4", "5", "6", "35", "2200", "2201", "2202", "2203", "2204")
    ):
        return False
    prefix_ok = (
        digits[0] in "23456"
        or len(digits) == 15
        or (len(digits) == 16 and digits.startswith(("81", "82", "9792")))
    )
    return prefix_ok and _luhn_valid(digits)


def _scrub_credit_card(text: str) -> tuple[str, int]:
    out = text
    for ch in _INVISIBLE:
        out = out.replace(ch, "")
    count = 0
    for pattern in CREDIT_CARD_RES:
        out, n = _replace_matches(
            out,
            pattern,
            "[CREDIT_CARD]",
            _card_valid,
            retry=True,
        )
        count += n
    return out, count


credit_card_detector = Detector(type="credit_card", scrub=_scrub_credit_card)

# ISO 3166-1 alpha-2 — BIC country field must be a real country code.
_ISO_3166_1_ALPHA2 = frozenset(
    """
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
    """.split()
)

BIC_RE = re.compile(r"\b[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b")


def _bic_valid(value: str) -> bool:
    """Uppercase SWIFT/BIC only; country letters must be ISO 3166-1 alpha-2."""
    if len(value) not in (8, 11):
        return False
    if not re.fullmatch(r"[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}([A-Z0-9]{3})?", value):
        return False
    return value[4:6] in _ISO_3166_1_ALPHA2


def _scrub_bic(text: str) -> tuple[str, int]:
    return _replace_matches(text, BIC_RE, "[BIC]", _bic_valid)


bic_detector = Detector(type="bic", scrub=_scrub_bic)

# A preceding ``:`` is checked by ``_colon_label_ok`` (``mac:aa:bb:…``).
MAC_RES: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?<!\w)(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![\w:])"
    ),
    # Dot-separated IEEE (distinct from Cisco xxxx.xxxx.xxxx).
    re.compile(
        r"(?<![\w.])(?:[0-9A-Fa-f]{2}\.){5}[0-9A-Fa-f]{2}(?![\w.])"
    ),
    re.compile(
        r"(?<![\w.])(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}(?![\w.])"
    ),
    # Huawei / H3C ``aabb-ccdd-eeff``; ``_mac_dash_valid`` needs a hex letter.
    # ASCII word boundaries, as in the Rust / JS backends; a ``.`` may follow
    # (sentence end) unless it continues a dotted token.
    re.compile(
        r"(?<![A-Za-z0-9_.-])(?:[0-9A-Fa-f]{4}-){2}[0-9A-Fa-f]{4}"
        r"(?![A-Za-z0-9_-])(?!\.[A-Za-z0-9_])"
    ),
)


def _is_ascii_word(ch: str) -> bool:
    return ch.isascii() and (ch.isalnum() or ch == "_")


def _colon_label_ok(text: str, start: int, _end: int) -> bool:
    """Allow ``label:<hit>``; reject when the ``:`` continues a colon-hex run.

    The token before the colon must not be empty or a 1–4 digit hex group
    (``ab:aa:bb:…`` / ``::aa:bb:…`` are slices of a longer address).
    """
    if start == 0 or text[start - 1] != ":":
        return True
    j = start - 1
    while j > 0 and _is_ascii_word(text[j - 1]):
        j -= 1
    return re.fullmatch(r"[0-9A-Fa-f]{0,4}", text[j : start - 1]) is None


def _mac_dash_valid(value: str) -> bool:
    """A 4-4-4 dash run of digits only is a part / order number, not a MAC."""
    return any(ch in "abcdefABCDEF" for ch in value)


def _scrub_mac(text: str) -> tuple[str, int]:
    out, count = _replace_matches(text, MAC_RES[0], "[MAC]", context_ok=_colon_label_ok)
    for pattern in MAC_RES[1:3]:
        out, n = _replace_matches(out, pattern, "[MAC]")
        count += n
    out, n = _replace_matches(out, MAC_RES[3], "[MAC]", _mac_dash_valid)
    return out, count + n


mac_detector = Detector(type="mac", scrub=_scrub_mac)

# Grouped only — compact 15-digit Luhn values collide with Amex credit cards.
IMEI_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?<![\w.-])\d{2}[- ./]\d{6}[- ./]\d{6}[- ./]\d(?![\w.-])"),
    re.compile(r"(?<![\w.-])\d{8}[- ./]\d{6}[- ./]\d(?![\w.-])"),
    re.compile(r"(?<![\w.-])\d{2}[- ./]\d{6}[- ./]\d{7}(?![\w.-])"),
)


def _imei_valid(value: str) -> bool:
    digits = re.sub(r"[ ./\-]", "", value)
    return len(digits) == 15 and digits.isdigit() and _luhn_valid(digits)


def _scrub_imei(text: str) -> tuple[str, int]:
    out = text
    count = 0
    for pattern in IMEI_RES:
        out, n = _replace_matches(out, pattern, "[IMEI]", _imei_valid)
        count += n
    return out, count


imei_detector = Detector(type="imei", scrub=_scrub_imei)

# A preceding ``:`` is allowed (``host:10.0.0.1``): IPv6-embedded forms are
# consumed by ``IPV6_V4_RE`` first.
IPV4_RE = re.compile(
    r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?![\w.])"
)

# IPv6 with a trailing dotted quad (``::ffff:a.b.c.d``, NAT64
# ``64:ff9b::a.b.c.d``) must win before bare IPv4 / truncated IPv6 candidates.
IPV6_V4_RE = re.compile(
    r"(?<![\w.])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?![\w.])"
)

# Loose colon/hex shapes; ``_ip_valid`` drops non-addresses. Like MAC, a
# preceding ``:`` is left to ``_colon_label_ok`` (``user:2001:db8::1``).
IPV6_RE = re.compile(
    r"(?<!\w)(?:"
    r"(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}"
    r"|::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,7}:"
    r"|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}"
    r"|(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}"
    r"|[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}"
    r"|::"
    r")(?![\w:])"
)


def _normalize_ipv4_octets(value: str) -> str | None:
    """Strip leading zeros from a dotted quad; None if not four 0–255 octets."""
    parts = value.split(".")
    if len(parts) != 4 or not all(p.isdigit() and 1 <= len(p) <= 3 for p in parts):
        return None
    nums = [int(p) for p in parts]
    if any(n > 255 for n in nums):
        return None
    return ".".join(str(n) for n in nums)


def _ip_valid(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        return True
    if ":" in value:
        head, _, tail = value.rpartition(":")
        v4 = _normalize_ipv4_octets(tail)
        if v4 is None:
            return False
        try:
            ipaddress.ip_address(f"{head}:{v4}")
        except ValueError:
            return False
        return True
    return _normalize_ipv4_octets(value) is not None


def _scrub_ip(text: str) -> tuple[str, int]:
    out, count = _replace_matches(
        text, IPV6_V4_RE, "[IP]", _ip_valid, context_ok=_colon_label_ok
    )
    out, n = _replace_matches(out, IPV4_RE, "[IP]", _ip_valid)
    count += n
    out, n = _replace_matches(out, IPV6_RE, "[IP]", _ip_valid, context_ok=_colon_label_ok)
    return out, count + n


ip_detector = Detector(type="ip", scrub=_scrub_ip)

# Decimal degree pairs; ≥3 fractional digits cuts version-like ``1.0, 2.0``.
LOCATION_RE = re.compile(
    r"(?<![\d.+-])[-+]?\d{1,3}\.\d{3,8}°?(?:\s*[NnSs])?\s*,\s*"
    r"[-+]?\d{1,3}\.\d{3,8}°?(?:\s*[EeWw])?(?![A-Za-z\d.])"
)


def _coord_component(part: str) -> float:
    cleaned = re.sub(r"[^\d.+-]", "", part)
    return float(cleaned)


def _location_valid(value: str) -> bool:
    """Accept lat,lon (WGS84) when both components fall in geographic ranges."""
    parts = re.split(r"\s*,\s*", value.strip())
    if len(parts) != 2:
        return False
    try:
        lat = _coord_component(parts[0])
        lon = _coord_component(parts[1])
    except ValueError:
        return False
    # |lat|,|lon| <= 1 is open ocean (Gulf of Guinea): such pairs are
    # embedding / weight vectors, not places.
    if abs(lat) <= 1.0 and abs(lon) <= 1.0:
        return False
    return -90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0


# Degrees-minutes(-seconds) as maps, EXIF, and GPS units print them
# (``52°22'3.4"N 4°54'14.8"E``, ``N 52° 22.057' E 4° 54.246'``). Each half
# needs a degree sign, a minute mark, and a hemisphere letter before or after
# (Dutch / German ``Z`` / ``O`` for south / east); prime and double-prime
# glyphs stand in for ``'`` / ``"``.
# Spacing inside a DMS pair: the shared separator spaces plus line / page
# breaks, spelled out (not ``\s``) and with ASCII digits so every backend
# reads a pair alike.
_DMS_SEP = rf"[{_SEP_SPACE_CHARS}\f\v\x85\u2028\u2029]"
_DMS_BODY = (
    rf"[0-9]{{1,3}}{_DMS_SEP}?[°º]{_DMS_SEP}?[0-9]{{1,2}}(?:[.,][0-9]{{1,4}})?{_DMS_SEP}?['′’]"
    rf"(?:{_DMS_SEP}?[0-9]{{1,2}}(?:[.,][0-9]{{1,4}})?{_DMS_SEP}?(?:[\"″”]|''|′′))?"
)
LOCATION_DMS_RE = re.compile(
    rf"(?<![A-Za-z0-9_.])(?:[NSZ]{_DMS_SEP}?{_DMS_BODY}|{_DMS_BODY}{_DMS_SEP}?[NSZ])"
    rf"{_DMS_SEP}{{0,3}}[,;/]?{_DMS_SEP}{{0,3}}"
    rf"(?:[EOW]{_DMS_SEP}?{_DMS_BODY}|{_DMS_BODY}{_DMS_SEP}?[EOW])(?![A-Za-z0-9_])"
)
_DMS_NUMBER_RE = re.compile(r"[0-9]+(?:[.,][0-9]+)?")


def _location_dms_valid(value: str) -> bool:
    """Degrees within ±90 / ±180, minutes and seconds below 60. The two degree
    signs split the hit: the number before the first is the latitude degrees,
    the one before the second the longitude degrees."""
    parts = re.split(r"[°º]", value)
    if len(parts) != 3:
        return False
    nums = [
        [float(n.replace(",", ".")) for n in _DMS_NUMBER_RE.findall(part)]
        for part in parts
    ]
    if not nums[0] or not nums[1]:
        return False
    lat_deg, lon_deg = nums[0][-1], nums[1][-1]
    minutes_seconds = nums[1][:-1] + nums[2]
    return lat_deg <= 90 and lon_deg <= 180 and all(n < 60 for n in minutes_seconds)


def _scrub_location(text: str) -> tuple[str, int]:
    out, count = _replace_matches(
        text, LOCATION_DMS_RE, "[LOCATION]", _location_dms_valid, retry=True
    )
    out, n = _replace_matches(out, LOCATION_RE, "[LOCATION]", _location_valid)
    return out, count + n


location_detector = Detector(type="location", scrub=_scrub_location)

# Group separators for national ids: word processors and PDFs turn the
# typed space / hyphen into nbsp, thin / narrow nbsp, or a unicode dash.
_ID_SPACE = f"[ {_GROUP_SPACES}]"
_ID_DASH = f"[\\-{_GROUP_DASHES}]"
# Everything the id patterns accept between groups.
_ID_SEP_TABLE = str.maketrans(
    "", "", " ./-" + _GROUP_SPACES + _GROUP_DASHES
)


def _strip_id_seps(value: str) -> str:
    """Drop the group separators national-id patterns accept, keeping digits."""
    return value.translate(_ID_SEP_TABLE)


# ``(?<!\d\.)``: the fractional part of a decimal (``0.12345678``) is not an id.
# Grouped 3-3-3, or 4-2-3 as the Belastingdienst prints it (``1234.56.782``).
BSN_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?<!\d\.)\b\d{8,9}\b"),
    re.compile(
        rf"\b\d{{3}}(?:{_ID_SPACE}|{_ID_DASH}|\.)\d{{3}}(?:{_ID_SPACE}|{_ID_DASH}|\.)\d{{3}}\b"
    ),
    re.compile(
        rf"\b\d{{4}}(?:{_ID_SPACE}|{_ID_DASH}|\.)\d{{2}}(?:{_ID_SPACE}|{_ID_DASH}|\.)\d{{3}}\b"
    ),
)


def _bsn_valid(value: str) -> bool:
    digits = _strip_id_seps(value)
    if len(digits) < 8 or len(digits) > 9 or not digits.isdigit():
        return False
    padded = digits.zfill(9)
    if padded == "000000000":
        return False
    weights = (9, 8, 7, 6, 5, 4, 3, 2, -1)
    total = sum((ord(padded[i]) - 48) * weights[i] for i in range(9))
    return total % 11 == 0


def _scrub_bsn(text: str) -> tuple[str, int]:
    out = text
    count = 0
    for pattern in BSN_RES:
        out, n = _replace_matches(out, pattern, "[BSN]", _bsn_valid)
        count += n
    return out, count


bsn_detector = Detector(type="bsn", scrub=_scrub_bsn)

BE_NRN_RE = re.compile(
    rf"\b\d{{2}}(?:{_ID_SPACE}|{_ID_DASH}|\.)\d{{2}}(?:{_ID_SPACE}|{_ID_DASH}|\.)"
    rf"\d{{2}}(?:{_ID_SPACE}|{_ID_DASH}|\.)\d{{3}}(?:{_ID_SPACE}|{_ID_DASH}|\.)\d{{2}}\b"
)


def _be_nrn_valid(value: str) -> bool:
    """Rijksregisternummer mod-97 check, either century variant.

    ``YY.MM.DD-SSS.CC``: ``CC`` must equal ``97 - (n % 97)`` where ``n`` is
    the first 9 digits; for people born 2000 or later, ``n`` is prefixed
    with a leading ``2`` (``2_000_000_000 + n``) before the check. ``MM`` and
    ``DD`` only need to be plausible (0 is used for an incomplete birth
    date): https://nl.wikipedia.org/wiki/Rijksregisternummer
    """
    digits = _strip_id_seps(value)
    if len(digits) != 11 or not (digits.isascii() and digits.isdigit()):
        return False
    month, day = int(digits[2:4]), int(digits[4:6])
    if month > 12 or day > 31:
        return False
    n = int(digits[:9])
    check = int(digits[9:])
    return check == 97 - (n % 97) or check == 97 - ((2_000_000_000 + n) % 97)


def _scrub_be_nrn(text: str) -> tuple[str, int]:
    return _replace_matches(text, BE_NRN_RE, "[BSN]", _be_nrn_valid)


be_nrn_detector = Detector(type="bsn", scrub=_scrub_be_nrn)

SSN_RES: tuple[re.Pattern[str], ...] = (
    re.compile(rf"\b\d{{3}}{_ID_DASH}\d{{2}}{_ID_DASH}\d{{4}}\b"),
    re.compile(r"\b\d{3}/\d{2}/\d{4}\b"),
    re.compile(rf"\b\d{{3}}(?:{_ID_SPACE}|\.)\d{{2}}(?:{_ID_SPACE}|\.)\d{{4}}\b"),
    re.compile(r"(?<!\d\.)\b\d{9}\b"),
)


def _ssn_obviously_fake(digits: str) -> bool:
    """Reject sequential / repeated 9-digit strings that pass SSA structure checks."""
    if len(set(digits)) == 1:
        return True
    if digits in {"123456789", "987654321"}:
        return True
    return False


def _ssn_valid(value: str) -> bool:
    """SSA rejects: area 000/666/9xx, group 00, serial 0000; drop obvious fakes."""
    digits = _strip_id_seps(value)
    if len(digits) != 9 or not digits.isdigit():
        return False
    if _ssn_obviously_fake(digits):
        return False
    area = int(digits[:3])
    group = int(digits[3:5])
    serial = int(digits[5:])
    if area == 0 or area == 666 or area >= 900:
        return False
    if group == 0 or serial == 0:
        return False
    return True


def _scrub_ssn(text: str) -> tuple[str, int]:
    out = text
    count = 0
    for pattern in SSN_RES:
        out, n = _replace_matches(out, pattern, "[SSN]", _ssn_valid)
        count += n
    return out, count


ssn_detector = Detector(type="ssn", scrub=_scrub_ssn)

ITIN_RES: tuple[re.Pattern[str], ...] = (
    re.compile(rf"\b9\d{{2}}{_ID_DASH}\d{{2}}{_ID_DASH}\d{{4}}\b"),
    re.compile(rf"\b9\d{{2}}{_ID_SPACE}\d{{2}}{_ID_SPACE}\d{{4}}\b"),
)


def _itin_valid(value: str) -> bool:
    """4th–5th digits 50–65, 70–88, 90–92 or 94–99 (89 / 93 are other TINs).

    IRS, IRM 3.21.263: https://www.irs.gov/irm/part3/irm_03-021-263r
    """
    digits = _strip_id_seps(value)
    if len(digits) != 9 or not digits.isdigit() or digits[0] != "9":
        return False
    group = int(digits[3:5])
    return 50 <= group <= 65 or 70 <= group <= 88 or 90 <= group <= 92 or group >= 94


def _scrub_itin(text: str) -> tuple[str, int]:
    out = text
    count = 0
    for pattern in ITIN_RES:
        out, n = _replace_matches(out, pattern, "[TAX_ID]", _itin_valid)
        count += n
    return out, count


itin_detector = Detector(type="tax_id", scrub=_scrub_itin)

_NHS_GROUP_SEP = f"[ \\-{_GROUP_SPACES}{_GROUP_DASHES}]"
NHS_RES: tuple[re.Pattern[str], ...] = tuple(
    re.compile(
        rf"(?<!^1{_NHS_GROUP_SEP})(?<![^0-9]1{_NHS_GROUP_SEP})"
        rf"\b[1-9][0-9]{{2}}{sep}[0-9]{{3}}{sep}[0-9]{{4}}\b"
    )
    for sep in (_ID_SPACE, _ID_DASH)
)


def _nhs_valid(value: str) -> bool:
    """Mod-11 check digit over weights 10..2; a remainder giving 10 is invalid.

    Repeated digits (``111 111 1111``) pass the checksum and are rejected.
    NHS Data Dictionary: https://www.datadictionary.nhs.uk/attributes/nhs_number.html
    """
    digits = _strip_id_seps(value)
    if len(set(digits)) == 1:
        return False
    total = sum(int(d) * (10 - i) for i, d in enumerate(digits[:9]))
    check = (11 - total % 11) % 11
    return check == int(digits[9])


def _scrub_nhs(text: str) -> tuple[str, int]:
    out = text
    count = 0
    for pattern in NHS_RES:
        out, n = _replace_matches(out, pattern, "[SSN]", _nhs_valid)
        count += n
    return out, count


nhs_detector = Detector(type="ssn", scrub=_scrub_nhs)

NINO_RE = re.compile(
    rf"\b[A-Za-z]{{2}}{_ID_SPACE}?"
    rf"(?:[0-9]{{6}}|[0-9]{{2}}{_ID_SPACE}[0-9]{{2}}{_ID_SPACE}[0-9]{{2}})"
    rf"(?:{_ID_SPACE}?[A-Da-d])?\b"
)
_NINO_PREFIX_REJECTS = frozenset({"BG", "GB", "KN", "NK", "NT", "TN", "ZZ"})
_NINO_SPACES = frozenset(" " + _GROUP_SPACES)


def _nino_valid(value: str) -> bool:
    """HMRC prefix rules: first letter not D F I Q U V, second not D F I O Q U V.

    BG GB KN NK NT TN ZZ are never issued. NIM39110:
    https://www.gov.uk/hmrc-internal-manuals/national-insurance-manual/nim39110
    Without the suffix letter only ``AB 12 34 56`` with an uppercase prefix is
    accepted: other suffixless forms match order codes and ``at 10 15 20``.
    ``AB 123456 C`` also needs an uppercase prefix: in lowercase it matches
    prose such as ``by 100000 a year``.
    """
    first, second = value[0].upper(), value[1].upper()
    if first in "DFIQUV" or second in "DFIOQUV" or first + second in _NINO_PREFIX_REJECTS:
        return False
    if value[2] in _NINO_SPACES and value[3:9].isdigit() and not value[:2].isupper():
        return False
    if value[-1].isalpha():
        return True
    return len(value) == 11 and value[:2].isupper()


def _nino_context_ok(text: str, start: int, end: int) -> bool:
    """Reject a compact hit inside an order ref or before base64 padding
    (``ORD-AB123456C``, ``AB123456C-2``, ``AB123456C=``), and a suffixless hit
    that heads a longer run of digit pairs (``AB 12 34 56 78``)."""
    compact = not any(c in _NINO_SPACES for c in text[start:end])
    if compact and start > 0 and text[start - 1] == "-":
        return False
    if end < len(text):
        after = text[end]
        if compact and after in "-=":
            return False
        if (
            text[end - 1].isdigit()
            and after in _NINO_SPACES
            and end + 1 < len(text)
            and text[end + 1] in "0123456789"
        ):
            return False
    return True


def _scrub_nino(text: str) -> tuple[str, int]:
    return _replace_matches(text, NINO_RE, "[SSN]", _nino_valid, _nino_context_ok)


nino_detector = Detector(type="ssn", scrub=_scrub_nino)

GB_VAT_RE = re.compile(
    rf"\b(?:GB|XI){_ID_SPACE}?[0-9]{{3}}{_ID_SPACE}?[0-9]{{4}}{_ID_SPACE}?[0-9]{{2}}"
    rf"(?:{_ID_SPACE}?[0-9]{{3}})?\b"
)
_GB_VAT_WEIGHTS = (8, 7, 6, 5, 4, 3, 2, 10, 1)


def _gb_vat_valid(value: str) -> bool:
    """HMRC mod-97 check on the first 9 digits; a branch suffix is not checked.

    Same rule as python-stdnum:
    https://github.com/arthurdejong/python-stdnum/blob/master/stdnum/gb/vat.py
    """
    digits = re.sub(r"[^0-9]", "", value)[:9]
    remainder = sum(w * int(d) for w, d in zip(_GB_VAT_WEIGHTS, digits)) % 97
    return remainder == 0 or (remainder in (42, 55) and int(digits[:3]) >= 100)


def _scrub_gb_vat(text: str) -> tuple[str, int]:
    return _replace_matches(text, GB_VAT_RE, "[VAT_ID]", _gb_vat_valid)


gb_vat_detector = Detector(type="vat_id", scrub=_scrub_gb_vat)

# Compact, or the ``12 345 678 901`` grouping printed on Steuerbescheide and
# payslips (single space / nbsp between groups).
TAX_ID_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b\d{11}\b"),
    re.compile(rf"\b\d{{2}}{_ID_SPACE}\d{{3}}{_ID_SPACE}\d{{3}}{_ID_SPACE}\d{{3}}\b"),
)


def _tax_id_valid(value: str) -> bool:
    """German IdNr: no leading zero; one digit repeats 2–3× in body; check digit."""
    digits = _strip_id_seps(value)
    if len(digits) != 11 or not digits.isdigit():
        return False
    if digits[0] == "0":
        return False
    body = digits[:10]
    counts: dict[str, int] = {}
    for ch in body:
        counts[ch] = counts.get(ch, 0) + 1
    repeats = [n for n in counts.values() if n > 1]
    if len(repeats) != 1 or repeats[0] not in (2, 3):
        return False
    product = 10
    for ch in body:
        total = (ord(ch) - 48 + product) % 10
        if total == 0:
            total = 10
        product = (2 * total) % 11
    check = 11 - product
    if check == 10:
        check = 0
    return check == (ord(digits[10]) - 48)


def _scrub_tax_id(text: str) -> tuple[str, int]:
    out = text
    count = 0
    for pattern in TAX_ID_RES:
        out, n = _replace_matches(out, pattern, "[TAX_ID]", _tax_id_valid)
        count += n
    return out, count


tax_id_detector = Detector(type="tax_id", scrub=_scrub_tax_id)

DE_VAT_RE = re.compile(r"\bDE[.\s]*[1-9][0-9]{2}[.\s]*[0-9]{3}[.\s]*[0-9]{3}\b")


def _de_vat_valid(value: str) -> bool:
    digits = re.sub(r"[^0-9]", "", value)
    product = 10
    for digit in digits[:8]:
        total = (int(digit) + product) % 10 or 10
        product = (2 * total) % 11
    return (11 - product) % 10 == int(digits[8])


def _scrub_de_vat(text: str) -> tuple[str, int]:
    return _replace_matches(text, DE_VAT_RE, "[VAT_ID]", _de_vat_valid)


de_vat_detector = Detector(type="vat_id", scrub=_scrub_de_vat)

# BSI TR-03110 / ICAO Doc 9303 document number: first char is the union of
# the ID-card (LMNPRTVWXY) and passport (CFGHJK) first-letter sets, the
# remaining 8 chars (and the optional 10th MRZ check digit) from the full
# alphabet; see the module docstring.
_DE_PASSPORT_FIRST = "CFGHJKLMNPRTVWXYcfghjklmnprtvwxy"
_DE_PASSPORT_REST = "CFGHJKLMNPRTVWXYZcfghjklmnprtvwxyz0-9"
DE_PASSPORT_RE = re.compile(
    rf"\b[{_DE_PASSPORT_FIRST}][{_DE_PASSPORT_REST}]{{8}}[0-9]?\b"
)


def _de_passport_check_digit(nine: str) -> int:
    """ICAO 9303 MRZ check digit: weights 7-3-1 cyclic, ``A``=10 .. ``Z``=35."""
    weights = (7, 3, 1)
    total = 0
    for i, ch in enumerate(nine):
        value = int(ch) if ch.isdigit() else 10 + (ord(ch) - ord("A"))
        total += weights[i % 3] * value
    return total % 10


def _de_passport_valid(value: str) -> bool:
    compact = value.upper()
    if len(compact) not in (9, 10):
        return False
    if not any(ch.isdigit() for ch in compact[:9]):
        return False
    if len(compact) == 10:
        return _de_passport_check_digit(compact[:9]) == int(compact[9])
    return True


def _de_passport_context_ok(text: str, start: int, end: int) -> bool:
    """Reject a hit glued to an order ref or base64 padding (``ORD-...``,
    ``...=``), mirroring the NINO guard: ``JG038956C==`` collides with the
    narrow document alphabet by chance far more often than real prose does."""
    if start > 0 and text[start - 1] == "-":
        return False
    return not (end < len(text) and text[end] in "-=")


def _scrub_de_passport(text: str) -> tuple[str, int]:
    return _replace_matches(
        text, DE_PASSPORT_RE, "[PASSPORT]", _de_passport_valid, _de_passport_context_ok
    )


de_passport_detector = Detector(type="passport", scrub=_scrub_de_passport)

NL_VAT_RE = re.compile(r"\b[Nn][Ll][.\s]*\d{9}[.\s]*[Bb][.\s]*\d{2}\b")


def _scrub_nl_vat(text: str) -> tuple[str, int]:
    """Format-only: post-2020 sole-trader BTW-ids are not elfproef-gated."""
    return _replace_matches(text, NL_VAT_RE, "[VAT_ID]")


nl_vat_detector = Detector(type="vat_id", scrub=_scrub_nl_vat)

# RvIG document number (passport / NIK): positions 1–2 letters, 3–8 alnum,
# 9 digit; letter O never used (RvIG kenmerkenbrochure). Case-insensitive —
# candidates are uppercased before validate (same idea as NL VAT).
NL_PASSPORT_RE = re.compile(r"\b[A-Za-z]{2}[0-9A-Za-z]{6}\d\b")


def _nl_passport_valid(value: str) -> bool:
    compact = value.upper()
    if len(compact) != 9:
        return False
    if not re.fullmatch(r"[A-Z]{2}[0-9A-Z]{6}\d", compact):
        return False
    return "O" not in compact


def _scrub_nl_passport(text: str) -> tuple[str, int]:
    return _replace_matches(text, NL_PASSPORT_RE, "[PASSPORT]", _nl_passport_valid)


nl_passport_detector = Detector(type="passport", scrub=_scrub_nl_passport)


def _digit_count(text: str) -> int:
    return sum(1 for ch in text if ch.isdigit())


# Rich text / PDFs put nbsp, thin / narrow nbsp, or a unicode dash between
# phone groups; every phone pattern accepts them alongside the ASCII seps.
_PHONE_SEP_EXTRA = _GROUP_SPACES + _GROUP_DASHES

# The span allows more than 15 digits so a ``(0)`` trunk between spaced groups
# (``+44 (0) 20 7946 0958``) fits; ``_phone_international_end`` re-measures
# the run.
# Separators the international pattern and its rescan both accept.
_PHONE_INTERNATIONAL_SEP_CHARS = " .()-" + _PHONE_SEP_EXTRA
_PHONE_INTERNATIONAL_UNIT = rf"[\d{re.escape(_PHONE_INTERNATIONAL_SEP_CHARS)}]|%2[089]"
PHONE_INTERNATIONAL_RE = re.compile(
    rf"(?:(?<![\w+])|(?<=%[0-9A-Fa-f]{{2}}))"
    rf"(?:\+\d(?:{_PHONE_INTERNATIONAL_UNIT}){{6,20}}\d"
    rf"|(?:00|%2[Bb])\d(?:{_PHONE_INTERNATIONAL_UNIT}|\+){{6,20}}\d)"
)
_PHONE_INTERNATIONAL_SEPS = frozenset(_PHONE_INTERNATIONAL_SEP_CHARS)
_PHONE_ENCODED_SEP_RE = re.compile(r"%280%29|%2[089]")


def _phone_international_end(text: str, start: int, _end: int) -> int:
    """End of the run of digit groups starting at ``start`` (``start``
    rejects).

    The run is rescanned from ``start`` to its end, so neither the regex span
    nor a scan window can stop inside it and leave a group out. It needs 8+
    digits, not counting a ``00`` prefix or a ``(0)`` trunk. Past 15
    digits it holds more than one number (``… 1234567 (06) 12345678``,
    ``… 0958 - 020 7946 …``); no split point is reliable, and any tail left
    out could be a subscriber part, so the whole run is masked.
    """
    end = start
    digits = 0
    plus_is_space = text[start] != "+"
    i = start + {"+": 1, "0": 2, "%": 3}[text[start]]
    while i < len(text):
        ch = text[i]
        if ch in _PHONE_INTERNATIONAL_SEPS or (plus_is_space and ch == "+"):
            i += 1
            continue
        if (sep := _PHONE_ENCODED_SEP_RE.match(text, i)) is not None:
            i = sep.end()
            continue
        if not ch.isdecimal():
            break
        if text[i - 1] == "(" and text.startswith("0)", i):
            i += 1
            continue
        run = i
        while i < len(text) and text[i].isdecimal():
            i += 1
        digits += i - run
        end = i
    return end if digits >= 8 else start


# Trailing (?!\d)(?![A-Fa-f]{2}) blocks longer digit runs and hex digest glue
# (e.g. sha256:0123456789abcdef) without rejecting ``0612345678 ASAP``.
# Optional wrapping parens cover ``(06)12345678``; seps stay single-char so
# ``0132 / 415-…`` is not glued into one national hit, except the spaced
# dash Dutch writing puts after the area code (``06 - 12 34 56 78``).
PHONE_NL_NATIONAL = (
    re.compile(
        rf"(?<![\w+])\(?0\d\)?(?:(?:[ .\-/(){_PHONE_SEP_EXTRA}]| [\-{_GROUP_DASHES}] )?\d){{8}}(?!\d)(?![A-Fa-f]{{2}})"
    ),
    lambda m: _digit_count(m) == 10,
)

_NANP_SEP = rf"[ .\-{_PHONE_SEP_EXTRA}]"

PHONE_EN_NANP = (
    re.compile(
        rf"(?<![\w+])(?:1{_NANP_SEP}?)?\(?\d{{3}}\)?{_NANP_SEP}?\d{{3}}{_NANP_SEP}\d{{4}}(?!\d)"
    ),
    lambda m: _digit_count(m) in (10, 11) and (
        _digit_count(m) == 10 or re.sub(r"\D", "", m).startswith("1")
    ),
)

PHONE_DE_NATIONAL = (
    re.compile(
        rf"(?<![\w+])\(?0\d\)?(?:[ .\-/(){_PHONE_SEP_EXTRA}]?\d){{8,10}}(?!\d)(?![A-Fa-f]{{2}})"
    ),
    lambda m: (
        10 <= _digit_count(m) <= 12
        and not (
            _digit_count(m) == 10
            and re.sub(r"\D", "", m).startswith("06")
        )
        # Separator-free 12-digit runs collide with UPC-A barcodes.
        and not (
            _digit_count(m) == 12 and re.fullmatch(r"\d{12}", m) is not None
        )
    ),
)


def _make_phone_detector(
    patterns: tuple[tuple[re.Pattern[str], Callable[[str], bool]], ...],
) -> Detector:
    def scrub(text: str) -> tuple[str, int]:
        out = text
        count = 0
        for pattern, valid in patterns:
            # An opening ``(`` belongs to the number only when it wraps the
            # area code (``(06)…``); ``(06-1234…)`` resumes at the ``0``.
            out, n = _replace_matches(
                out,
                pattern,
                "[PHONE]",
                lambda m, valid=valid: valid(m) and (m[0] != "(" or ")" in m),
                retry=True,
            )
            count += n
        return out, count

    return Detector(type="phone", scrub=scrub)


def _scrub_phone_international(text: str) -> tuple[str, int]:
    return _replace_matches(
        text,
        PHONE_INTERNATIONAL_RE,
        "[PHONE]",
        retry=True,
        accept_end=_phone_international_end,
    )


phone_international_detector = Detector(type="phone", scrub=_scrub_phone_international)
phone_nl_detector = _make_phone_detector((PHONE_NL_NATIONAL,))
phone_en_detector = _make_phone_detector((PHONE_EN_NANP,))
phone_de_detector = _make_phone_detector((PHONE_DE_NATIONAL,))

NL_POSTCODE_RE = re.compile(r"\b[1-9]\d{3}\s+[A-Z]{2}\b|\b[1-9]\d{3}[A-Z]{2}\b")
_NL_POSTCODE_LETTER_REJECTS = frozenset({"SA", "SD", "SS"})


def _nl_postcode_valid(value: str) -> bool:
    compact = re.sub(r"\s+", "", value).upper()
    if not re.fullmatch(r"[1-9]\d{3}[A-Z]{2}", compact):
        return False
    return compact[4:] not in _NL_POSTCODE_LETTER_REJECTS


def _scrub_nl_postcode(text: str) -> tuple[str, int]:
    return _replace_matches(text, NL_POSTCODE_RE, "[ADDRESS]", _nl_postcode_valid)


nl_postcode_detector = Detector(type="address", scrub=_scrub_nl_postcode)

# Outward A9, A99, A9A, AA9, AA99, AA9A, or GIR; inward 9AA. ``[0-9]`` not
# ``\d``: JS ``\d`` is ASCII-only, Python's is not.
UK_POSTCODE_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:[A-Z]{1,2}[0-9][A-Z0-9]?|GIR)[ \t\u00a0\u202f]+"
    r"[0-9][ABD-HJLNP-UW-Z]{2}(?![A-Za-z0-9])"
)
# Royal Mail postcode areas, plus non-geographic QC and GIR. ``M2 1TB`` (an SSD)
# still passes; see ``AMBIGUOUS`` in eval/generators.py.
_UK_POSTCODE_AREAS = frozenset(
    """
    AB AL B BA BB BD BH BL BN BR BS BT CA CB CF CH CM CO CR CT CV CW DA DD DE DG DH
    DL DN DT DY E EC EH EN EX FK FY G GL GU GY HA HD HG HP HR HS HU HX IG IM IP IV JE
    KA KT KW KY L LA LD LE LL LN LS LU M ME MK ML N NE NG NN NP NR NW OL OX PA PE PH
    PL PO PR QC RG RH RM S SA SE SG SK SL SM SN SO SP SR SS ST SW SY TA TD TF TN TQ TR
    TS TW UB W WA WC WD WF WN WR WS WV YO ZE GIR
    """.split()
)


def _uk_postcode_valid(value: str) -> bool:
    return re.match(r"[A-Z]+", value)[0] in _UK_POSTCODE_AREAS


def _scrub_uk_postcode(text: str) -> tuple[str, int]:
    return _replace_matches(text, UK_POSTCODE_RE, "[ADDRESS]", _uk_postcode_valid)


uk_postcode_detector = Detector(type="address", scrub=_scrub_uk_postcode)

_STREET_UP = r"A-Z\u00c0-\u00d6\u00d8-\u00de"
_STREET_LOW = r"a-z\u00df-\u00f6\u00f8-\u017f"
_STREET_WORD = f"[{_STREET_UP}][{_STREET_LOW}]+"
_STREET_SEP_CHARS = r" \t\u00a0\u202f"
_STREET_SEP = rf"[{_STREET_SEP_CHARS}]{{1,3}}"
_STREET_GAP = rf"(?:{_STREET_SEP}|-)"
_STREET_NR_SEP = rf"(?:,[{_STREET_SEP_CHARS}]{{1,3}}|{_STREET_SEP})"
_HOUSE_NUMBER = r"[1-9][0-9]{0,4}[A-Za-z]{0,3}(?:[-/][0-9]{1,4}[A-Za-z]?)?\b"
_HOUSE_NR = rf"(?:(?:[Nn]r|[Nn]o)\.?{_STREET_SEP})?{_HOUSE_NUMBER}"
_DE_STREET_WORDS = r"(?:Straße|Strasse|Str\b\.?|Weg|Allee|Platz|Gasse|Damm|Ufer|Ring)"

_NL_STREET_WORDS = (
    r"(?:Straat|Laan|Weg|Plein|Gracht|Kade|Singel|Dijk|Dreef|Steeg|Hof|Markt|Wal|Haven|Park)"
)
_NL_PARTICLE = r"(?:van|der|de|den|het|ten|ter|op|aan)"
_NL_ADJECTIVES = r"(?:Grote|Kleine|Oude|Nieuwe|Korte|Lange|Hoge|Lage|Brede|Verlengde)"

STREET_NL_RE = re.compile(
    rf"(?:{_STREET_WORD}{_STREET_GAP}){{0,3}}(?:"
    rf"[{_STREET_UP}][{_STREET_LOW}]*"
    r"(?:straat|str\b\.?|laan|weg|plein|gracht|kade|singel|dijk|dreef|steeg|pad|hof|markt"
    r"|plantsoen|wal)"
    rf"|{_NL_ADJECTIVES}{_STREET_SEP}{_NL_STREET_WORDS}"
    rf"|{_NL_STREET_WORDS}(?:{_STREET_SEP}{_NL_PARTICLE}){{1,2}}{_STREET_SEP}"
    rf"{_STREET_WORD}(?:{_STREET_GAP}{_STREET_WORD}){{0,3}}"
    rf"){_STREET_NR_SEP}{_HOUSE_NR}",
    re.ASCII,
)
STREET_DE_RE = re.compile(
    rf"(?:{_STREET_WORD}{_STREET_GAP}){{0,3}}(?:(?:"
    rf"[{_STREET_UP}][{_STREET_LOW}]*(?:straße|strasse|str\b\.?|weg|allee|platz|gasse|damm|ufer)"
    rf"|[{_STREET_UP}][{_STREET_LOW}]{{2,}}ring"
    rf"|[{_STREET_UP}][{_STREET_LOW}]*er{_STREET_SEP}{_DE_STREET_WORDS}"
    rf"|[{_STREET_UP}][{_STREET_LOW}]+-{_DE_STREET_WORDS}"
    rf"){_STREET_NR_SEP}|[{_STREET_UP}][{_STREET_LOW}]*str\.){_HOUSE_NR}",
    re.ASCII,
)
STREET_EN_RE = re.compile(
    rf"\b[1-9][0-9]{{0,4}}(?:[-/][0-9]{{1,4}})?[A-Za-z]?{_STREET_NR_SEP}"
    rf"(?:{_STREET_WORD}{_STREET_SEP}){{1,3}}"
    r"(?:(?:Street|Road|Avenue|Lane|Drive|Boulevard|Court|Place|Way|Close|Crescent"
    r"|Terrace|Square|Highway|Parkway|Row|Loop)\b"
    r"|(?:St|Rd|Ave|Ln|Blvd|Dr|Ct|Pl|Hwy|Pkwy)\b\.?)",
    re.ASCII,
)


_DE_FUNCTION_WORDS = frozenset(
    {"Der", "Hier", "Oder", "Aber", "Wieder", "Jeder", "Jener", "Einer", "Keiner",
     "Immer", "Unser", "Euer", "Weder", "Außer"}
)


def _de_street_valid(value: str) -> bool:
    return re.split(r"[\s-]", value, maxsplit=1)[0] not in _DE_FUNCTION_WORDS


def _scrub_street(
    pattern: re.Pattern[str], is_valid: Callable[[str], bool] | None = None
) -> Callable[[str], tuple[str, int]]:
    return lambda text: _replace_matches(
        text, pattern, "[ADDRESS]", is_valid, retry=is_valid is not None
    )


street_nl_detector = Detector(type="address", scrub=_scrub_street(STREET_NL_RE))
street_de_detector = Detector(
    type="address", scrub=_scrub_street(STREET_DE_RE, _de_street_valid)
)
street_en_detector = Detector(type="address", scrub=_scrub_street(STREET_EN_RE))

# Hyphenated RDW sidecodes 1–14 only (compact forms are too collision-prone).
NL_LICENSE_PLATE_RE = re.compile(
    r"(?<![\w-])(?:"
    r"[A-Z]{2}-\d{2}-\d{2}"
    r"|\d{2}-\d{2}-[A-Z]{2}"
    r"|\d{2}-[A-Z]{2}-\d{2}"
    r"|[A-Z]{2}-\d{2}-[A-Z]{2}"
    r"|[A-Z]{2}-[A-Z]{2}-\d{2}"
    r"|\d{2}-[A-Z]{2}-[A-Z]{2}"
    r"|\d{2}-[A-Z]{3}-\d"
    r"|\d-[A-Z]{3}-\d{2}"
    r"|[A-Z]{2}-\d{3}-[A-Z]"
    r"|[A-Z]-\d{3}-[A-Z]{2}"
    r"|[A-Z]{3}-\d{2}-[A-Z]"
    r"|[A-Z]-\d{2}-[A-Z]{3}"
    r"|\d-[A-Z]{2}-\d{3}"
    r"|\d{3}-[A-Z]{2}-\d"
    r")(?![\w-])",
    re.IGNORECASE,
)
_NL_PLATE_LETTER_REJECTS = frozenset({"SA", "SD", "SS"})


def _nl_license_plate_valid(value: str) -> bool:
    """Reject RDW-forbidden SA/SD/SS letter pairs inside one letter group;
    letters split by a hyphen (``KS-234-S``) are not a combination."""
    return not any(
        group[i : i + 2] in _NL_PLATE_LETTER_REJECTS
        for group in value.upper().split("-")
        for i in range(len(group) - 1)
    )


def _scrub_nl_license_plate(text: str) -> tuple[str, int]:
    return _replace_matches(
        text, NL_LICENSE_PLATE_RE, "[LICENSE_PLATE]", _nl_license_plate_valid
    )


nl_license_plate_detector = Detector(
    type="license_plate", scrub=_scrub_nl_license_plate
)

_DOB_MONTHS = (
    "january", "february", "march", "april", "may", "june", "july", "august",
    "september", "october", "november", "december",
    "januari", "februari", "maart", "mei", "juni", "juli", "augustus", "oktober",
    "januar", "jänner", "februar", "märz", "mai", "dezember",
    "jan", "feb", "mar", "apr", "jun", "jul", "aug", "sep", "sept", "oct", "nov",
    "dec", "mrt", "okt", "mär", "mrz", "dez",
)


def _ci(word: str) -> str:
    """``word`` as a pattern matching either case of each letter. Not
    ``re.IGNORECASE``: Python folds ``ı`` and ``İ`` onto ``i``, Rust and JS
    do not."""
    return "".join(
        f"[{c}{c.upper()}]" if c != c.upper() else re.escape(c) for c in word
    )


_DOB_SP = rf"[ \t{_GROUP_SPACES}]"
_DOB_SPACES = rf"{_DOB_SP}{{1,3}}"
_DOB_SEP = rf"[-./{_GROUP_DASHES}]{_DOB_SP}?"
_DOB_MONTH = "(?:" + "|".join(_ci(m) for m in _DOB_MONTHS) + r")\.?"
_DOB_ORDINAL = "(?:" + "|".join(_ci(o) for o in ("st", "nd", "rd", "th")) + ")"
_DOB_YEAR = "(?:[0-9]{4}|['’]?[0-9]{2})"
_DOB_DATE = (
    rf"[0-9]{{4}}{_DOB_SEP}[0-9]{{1,2}}{_DOB_SEP}[0-9]{{1,2}}"
    rf"|[0-9]{{4}}{_DOB_SEP}{_DOB_MONTH}{_DOB_SEP}[0-9]{{1,2}}"
    rf"|[0-9]{{1,2}}{_DOB_SEP}[0-9]{{1,2}}{_DOB_SEP}{_DOB_YEAR}"
    rf"|[0-9]{{4}}{_DOB_SP}[0-9]{{1,2}}{_DOB_SP}[0-9]{{1,2}}"
    rf"|[0-9]{{1,2}}{_DOB_SP}[0-9]{{1,2}}{_DOB_SP}(?:[0-9]{{4}}|[0-9]{{2}})"
    rf"|[0-9]{{1,2}}(?:\.|{_DOB_ORDINAL})?(?:{_DOB_SPACES}(?:{_ci('of')}{_DOB_SPACES})?|{_DOB_SEP})"
    rf"{_DOB_MONTH}(?:,?{_DOB_SPACES}|{_DOB_SEP}){_DOB_YEAR}"
    rf"|{_DOB_MONTH}{_DOB_SPACES}[0-9]{{1,2}}{_DOB_ORDINAL}?,?{_DOB_SPACES}{_DOB_YEAR}"
    r"|[0-9]{8}"
)
_DOB_GAP = (
    rf"(?:[ \t{_GROUP_SPACES}:=|\"'`*_>\\\u2018\u2019\u201c\u201d\u201e\xab\xbb{_GROUP_DASHES}-]"
    r"|</?[A-Za-z][A-Za-z0-9]{0,9}>){0,24}"
)
_DOB_WORD_SEP = rf"[ _\t{_GROUP_SPACES}-]{{0,3}}"


def _dob_re(labels: str) -> re.Pattern[str]:
    return re.compile(
        rf"(?:{labels}){_DOB_GAP}(?:{_ci('is')}[tT]?{_DOB_SPACES})?({_DOB_DATE})"
    )


DOB_EN_RE = _dob_re(
    rf"{_ci('d.o.b')}\.?|{_ci('dob')}"
    rf"|{_ci('date')}{_DOB_WORD_SEP}{_ci('of')}{_DOB_WORD_SEP}{_ci('birth')}"
    rf"|{_ci('birth')}{_DOB_WORD_SEP}{_ci('date')}|{_ci('born')}(?:{_DOB_SPACES}{_ci('on')})?"
)
DOB_NL_RE = _dob_re(
    rf"{_ci('geboren')}(?:{_DOB_SPACES}{_ci('op')})?|{_ci('geboortedatum')}"
    rf"|{_ci('geb.')}(?:(?:-|{_DOB_SPACES})?{_ci('datum')}|{_DOB_SPACES}{_ci('op')})?"
)
DOB_DE_RE = _dob_re(
    rf"{_ci('geboren')}(?:{_DOB_SPACES}{_ci('am')})?|{_ci('geburtsdatum')}"
    rf"|{_ci('geb.')}(?:(?:-|{_DOB_SPACES})?{_ci('datum')}|{_DOB_SPACES}{_ci('am')})?"
)


def _is_ascii_alnum(ch: str) -> bool:
    return ch.isascii() and ch.isalnum()


def _dob_date_valid(date: str) -> bool:
    """Day 1–31 and month 1–12. ``14-07-1988`` and ``07/14/1988`` both
    pass: day and month are each accepted in either order. Eight bare digits
    are ``YYYYMMDD`` or day and month then a ``YYYY`` year."""
    runs = re.findall(r"[0-9]+", date)
    numbers = [int(n) for n in runs]
    if len(runs) == 1:
        digits = runs[0]
        year_first = 1 <= int(digits[4:6]) <= 12 and 1 <= int(digits[6:]) <= 31
        return year_first or _dob_day_month_ok(int(digits[:2]), int(digits[2:4]))
    if len(runs) == 2:
        return 1 <= next(n for r, n in zip(runs, numbers) if len(r) <= 2) <= 31
    if len(runs[0]) == 4:
        return 1 <= numbers[1] <= 12 and 1 <= numbers[2] <= 31
    return _dob_day_month_ok(numbers[0], numbers[1])


def _dob_day_month_ok(first: int, second: int) -> bool:
    return 1 <= first <= 31 and 1 <= second <= 31 and min(first, second) <= 12


_DOB_TAIL_SEPS = frozenset("-./" + _GROUP_DASHES)


def _dob_bounds_ok(text: str, start: int, end: int) -> bool:
    """The label starts a word (an ``_`` before it is fine: ``patient_dob``),
    and the date is not the head of a longer number."""
    if start > 0 and _is_ascii_alnum(text[start - 1]):
        return False
    if end < len(text) and text[end].isascii() and text[end].isdigit():
        return False
    return not (
        end + 1 < len(text)
        and text[end] in _DOB_TAIL_SEPS
        and text[end + 1].isascii()
        and text[end + 1].isdigit()
    )


def _make_dob_detector(pattern: re.Pattern[str]) -> Detector:
    def scrub(text: str) -> tuple[str, int]:
        count = 0
        parts: list[str] = []
        last = pos = 0
        while (match := pattern.search(text, pos)) is not None:
            start, end = match.start(1), match.end(1)
            if not (
                _dob_bounds_ok(text, match.start(), end)
                and _dob_date_valid(match.group(1))
            ):
                pos = match.start() + 1
                continue
            replacement, masked = emit("[DATE_OF_BIRTH]", match.group(1))
            parts.append(text[last:start])
            parts.append(replacement)
            last = pos = end
            count += masked
        if not parts:
            return text, 0
        parts.append(text[last:])
        return "".join(parts), count

    return Detector(type="date_of_birth", scrub=scrub)


dob_en_detector = _make_dob_detector(DOB_EN_RE)
dob_nl_detector = _make_dob_detector(DOB_NL_RE)
dob_de_detector = _make_dob_detector(DOB_DE_RE)

SECRET_PREFIX_RE = re.compile(
    r"sk-[A-Za-z0-9_-]{20,}"
    r"|gh[pousr]_[A-Za-z0-9]{36,}"
    r"|github_pat_[A-Za-z0-9_]{22,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|xox[abposr]-[A-Za-z0-9-]{10,}"
    r"|[rs]k_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|foro_(?:pat|oat|ing|ort)_[A-Za-z0-9_-]{20,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
)
BEARER_RE = re.compile(r"[Bb][Ee][Aa][Rr][Ee][Rr][ \t]+([A-Za-z0-9._~+/-]{16,}=*)")
# The password in a URL's userinfo (``postgres://app:pw@db``, ``redis://:pw@cache``),
# up to the last ``@`` of the authority: an unencoded ``p@ss`` is masked whole.
URL_CREDENTIAL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,30}://[^\s/:@]{0,256}:([^\s/]{1,256})@")


def _is_secret_edge_char(ch: str) -> bool:
    return ch.isascii() and (ch.isalnum() or ch in "_-")


def _secret_boundary_ok(text: str, start: int, end: int) -> bool:
    return not (start > 0 and _is_secret_edge_char(text[start - 1])) and not (
        end < len(text) and _is_secret_edge_char(text[end])
    )


def _bearer_credential_valid(value: str) -> bool:
    return any(c.isdigit() for c in value) or any(c.isupper() for c in value[1:])


def _mask_credentials(
    text: str, pattern: re.Pattern[str], ok: Callable[[str, re.Match[str]], bool]
) -> tuple[str, int]:
    """Mask group 1 of every ``pattern`` match that ``ok`` accepts, keeping the rest."""
    parts: list[str] = []
    last = 0
    count = 0
    for match in pattern.finditer(text):
        if not ok(text, match):
            continue
        replacement, masked = emit("[SECRET]", match.group(1))
        parts.append(text[last : match.start(1)])
        parts.append(replacement)
        last = match.end(1)
        count += masked
    if not parts:
        return text, 0
    parts.append(text[last:])
    return "".join(parts), count


def _bearer_ok(text: str, match: re.Match[str]) -> bool:
    return not (
        match.start() > 0 and _is_secret_edge_char(text[match.start() - 1])
    ) and _bearer_credential_valid(match.group(1))


def _scrub_secret(text: str) -> tuple[str, int]:
    # URL passwords first, so one that is itself a vendor key is masked once.
    out, count = _mask_credentials(text, URL_CREDENTIAL_RE, lambda _t, _m: True)
    out, n = _replace_matches(
        out, SECRET_PREFIX_RE, "[SECRET]", context_ok=_secret_boundary_ok
    )
    count += n
    out, n = _mask_credentials(out, BEARER_RE, _bearer_ok)
    return out, count + n


secret_detector = Detector(type="secret", scrub=_scrub_secret)

UNIVERSAL_DETECTORS: tuple[Detector, ...] = (
    secret_detector,
    email_detector,
    iban_detector,
    credit_card_detector,
    bic_detector,
    mac_detector,
    imei_detector,
    ip_detector,
    location_detector,
)
