"""Synthetic PII and clean-text generators for the detector eval.

Every PII generator returns a value that is valid for its format (checksums
included) in a randomly chosen surface form. Clean generators return text a
tool result plausibly contains and that is *not* personal data. Nothing here
imports ``pii_mcp``: the eval must not share logic with the code it scores.
"""

from __future__ import annotations

import ipaddress
import random
import string
import uuid
from collections.abc import Callable

R = random.Random  # every generator takes the caller's seeded RNG


def _digits(r: R, n: int) -> str:
    return "".join(r.choice(string.digits) for _ in range(n))


def _luhn_complete(body: str) -> str:
    """Append the Luhn check digit to ``body``."""
    total = 0
    for i, ch in enumerate(reversed(body)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return body + str((10 - total % 10) % 10)


def _group(value: str, sizes: tuple[int, ...], sep: str) -> str:
    out, i = [], 0
    for size in sizes:
        out.append(value[i : i + size])
        i += size
    return sep.join(out)


# --- PII -------------------------------------------------------------------


def email(r: R) -> str:
    first = r.choice(["ada", "jan", "maria", "li", "o.brien", "anne-marie", "j", "sam"])
    last = r.choice(["lovelace", "devries", "garcia", "wang", "smith", "", "99", "k"])
    local = first + r.choice([".", "_", "", "+tag."]) + last if last else first
    domain = r.choice(["example.com", "mail.example.org", "corp.example.co.uk", "ex.io", "uni.example.nl"])
    value = f"{local}@{domain}"
    return value.upper() if r.random() < 0.05 else value


_IBAN_BBAN: dict[str, Callable[[R], str]] = {
    "NL": lambda r: "".join(r.choice(string.ascii_uppercase) for _ in range(4)) + _digits(r, 10),
    "DE": lambda r: _digits(r, 18),
    "GB": lambda r: "".join(r.choice(string.ascii_uppercase) for _ in range(4)) + _digits(r, 14),
    "BE": lambda r: _digits(r, 12),
    "FR": lambda r: _digits(r, 23),
}


def iban(r: R) -> str:
    country = r.choice(list(_IBAN_BBAN))
    bban = _IBAN_BBAN[country](r)
    numeric = "".join(str(int(c, 36)) for c in bban + country + "00")
    compact = f"{country}{98 - int(numeric) % 97:02d}{bban}"
    style = r.random()
    if style < 0.4:
        return compact
    grouped = " ".join(compact[i : i + 4] for i in range(0, len(compact), 4))
    if style < 0.8:
        return grouped
    if style < 0.9:
        return grouped.lower()
    return grouped.replace(" ", "-")


# (prefix, total length, groupings)
_CARDS = [
    ("4", 16, [(4, 4, 4, 4)]),
    ("51", 16, [(4, 4, 4, 4)]),
    ("2221", 16, [(4, 4, 4, 4)]),
    ("6011", 16, [(4, 4, 4, 4)]),
    ("35", 16, [(4, 4, 4, 4)]),
    ("34", 15, [(4, 6, 5)]),
    ("37", 15, [(4, 6, 5)]),
    ("36", 14, [(4, 6, 4)]),
    ("4", 13, [(4, 4, 5)]),
    ("50", 17, [(4, 4, 4, 4, 1)]),
    ("62", 18, [(4, 4, 4, 4, 2)]),
    ("62", 19, [(4, 4, 4, 4, 3)]),
    ("4", 19, [(4, 4, 4, 4, 3)]),
]


def credit_card(r: R) -> str:
    prefix, length, groupings = r.choice(_CARDS)
    number = _luhn_complete(prefix + _digits(r, length - len(prefix) - 1))
    if r.random() < 0.35:
        return number
    return _group(number, r.choice(groupings), r.choice([" ", " ", "-", "."]))


def mac(r: R) -> str:
    octets = [f"{r.randrange(256):02x}" for _ in range(6)]
    style = r.random()
    if style < 0.45:
        value = ":".join(octets)
    elif style < 0.7:
        value = "-".join(octets)
    elif style < 0.85:
        joined = "".join(octets)
        value = ".".join(joined[i : i + 4] for i in (0, 4, 8))
    else:
        value = ".".join(octets)
    return value.upper() if r.random() < 0.3 else value


def imei(r: R) -> str:
    number = _luhn_complete(r.choice(["35", "01", "86", "49"]) + _digits(r, 12))
    sep = r.choice(["-", " ", "/"])
    if r.random() < 0.5:
        return _group(number, (2, 6, 6, 1), sep)
    return _group(number, (8, 6, 1), sep)


def ip(r: R) -> str:
    style = r.random()
    v4 = ipaddress.IPv4Address(r.randrange(0x01000000, 0xDF000000))
    if style < 0.45:
        return str(v4)
    v6 = ipaddress.IPv6Address(r.getrandbits(128))
    if style < 0.65:
        return v6.compressed
    if style < 0.75:
        return v6.exploded
    if style < 0.85:  # compressed with a zero run
        hextets = v6.exploded.split(":")[:3] + ["0"] * 4 + [f"{r.randrange(1, 0xFFFF):x}"]
        return str(ipaddress.IPv6Address(":".join(hextets)))
    return r.choice(["::ffff:", "64:ff9b::"]) + str(v4)


def location(r: R) -> str:
    while True:
        lat = r.uniform(-85, 85)
        lon = r.uniform(-179, 179)
        if abs(lat) > 1.5 or abs(lon) > 1.5:
            break
    places = r.randint(4, 6)
    style = r.random()
    if style < 0.6:
        return f"{lat:.{places}f}{r.choice([', ', ','])}{lon:.{places}f}"
    ns, ew = ("N" if lat >= 0 else "S"), ("E" if lon >= 0 else "W")
    return f"{abs(lat):.{places}f}° {ns}, {abs(lon):.{places}f}° {ew}"


def bsn(r: R) -> str:
    while True:
        body = _digits(r, 8)
        total = sum(int(d) * w for d, w in zip(body, range(9, 1, -1)))
        check = total % 11
        if check < 10 and body != "00000000":
            number = body + str(check)
            break
    style = r.random()
    if style < 0.6:
        return number
    groups = (3, 3, 3) if style < 0.8 else (4, 2, 3)
    return _group(number, groups, r.choice([".", " ", "-"]))


def ssn(r: R) -> str:
    area = r.choice([a for a in range(1, 900) if a != 666])
    number = f"{area:03d}{r.randint(1, 99):02d}{r.randint(1, 9999):04d}"
    style = r.random()
    if style < 0.6:
        return _group(number, (3, 2, 4), "-")
    if style < 0.8:
        return _group(number, (3, 2, 4), " ")
    return number


def be_nrn(r: R) -> str:
    """A grouped BE rijksregisternummer: ``YY.MM.DD-SSS.CC`` with a mod-97 check.

    Half the values use a post-2000 birth year, which prefixes the 9-digit
    body with ``2`` before the check (nl.wikipedia.org/wiki/Rijksregisternummer).
    One in ten has a ``00`` month or day (incomplete birth date). Only grouped
    forms are emitted, since the detector leaves the compact form alone: the
    date groups share one separator, the other two gaps each pick their own.
    Four dot-separated leading groups with a different last separator
    (``85.07.30.033 28``) are skipped; the universal IP detector takes those
    first.
    """
    year = r.randint(0, 99)
    month = r.randint(1, 12)
    day = r.randint(1, 28)
    if r.random() < 0.1:
        if r.random() < 0.5:
            month = 0
        else:
            day = 0
    seq = r.randint(1, 999)
    body = f"{year:02d}{month:02d}{day:02d}{seq:03d}"
    n = int(body)
    post_2000 = r.random() < 0.5
    checked = 2_000_000_000 + n if post_2000 else n
    check = 97 - (checked % 97)
    seps = [".", " ", "-", "\xa0"]
    date_sep = r.choice(seps)
    mid_sep = r.choice(["-", "-", *seps])
    end_sep = r.choice([".", ".", *seps])
    if date_sep == mid_sep == "." != end_sep:
        end_sep = "."
    return (
        f"{body[0:2]}{date_sep}{body[2:4]}{date_sep}{body[4:6]}{mid_sep}"
        f"{body[6:9]}{end_sep}{check:02d}"
    )


def itin(r: R) -> str:
    """A grouped US ITIN: ``9XX-XX-XXXX`` with a group the IRS issues.

    Groups 50–65, 70–88, 90–92 and 94–99 (IRM 3.21.263). Only the hyphen and
    space groupings are emitted: the detector leaves the compact form alone.
    """
    group = r.choice([*range(50, 66), *range(70, 89), 90, 91, 92, *range(94, 100)])
    number = f"9{r.randint(0, 99):02d}{group:02d}{r.randint(0, 9999):04d}"
    return _group(number, (3, 2, 4), r.choice(["-", " "]))


def _nhs_check(body: str) -> int:
    total = sum(int(d) * (10 - i) for i, d in enumerate(body))
    return (11 - total % 11) % 11


def nhs(r: R) -> str:
    """A grouped UK NHS number: ``3-3-4``, no leading 0, valid mod-11 check digit."""
    while True:
        body = str(r.randint(1, 9)) + _digits(r, 8)
        check = _nhs_check(body)
        if check != 10 and len(set(body + str(check))) > 1:
            break
    sep = r.choice([" ", " ", "-", "\xa0"])
    return _group(body + str(check), (3, 3, 4), sep)


def _nhs_compact(r: R) -> str:
    """A valid NHS number without separators, which the detector leaves alone."""
    return "".join(ch for ch in nhs(r) if ch.isdigit())


def nino(r: R) -> str:
    """A UK National Insurance number with an issued prefix (HMRC NIM39110).

    Compact or spaced in the layouts the detector supports, with a space or
    no-break space, upper, lower or mixed case; ``AB 123456 C`` and the
    suffixless ``AB 12 34 56`` stay uppercase.
    """
    rejects = {"BG", "GB", "KN", "NK", "NT", "TN", "ZZ"}
    while True:
        prefix = r.choice("ABCEGHJKLMNOPRSTWXYZ") + r.choice("ABCEGHJKLMNPRSTWXYZ")
        if prefix not in rejects:
            break
    digits = _digits(r, 6)
    suffix = r.choice("ABCD")
    sp = " " if r.random() < 0.85 else "\xa0"
    pairs = _group(digits, (2, 2, 2), sp)
    style = r.random()
    if style < 0.15:
        return f"{prefix}{sp}{pairs}"
    if style < 0.25:
        return f"{prefix}{sp}{digits}{sp}{suffix}"
    if style < 0.45:
        value = f"{prefix}{digits}{suffix}"
    elif style < 0.7:
        value = f"{prefix}{sp}{pairs}{sp}{suffix}"
    elif style < 0.85:
        value = f"{prefix}{digits}{sp}{suffix}"
    else:
        value = f"{prefix}{sp}{pairs}{suffix}"
    case = r.random()
    if case < 0.15:
        return value.lower()
    if case < 0.25:
        return value[0] + value[1].lower() + value[2:]
    return value


def tax_id_de(r: R) -> str:
    while True:
        pool = list(string.digits)
        r.shuffle(pool)
        body = pool[:9]
        body.insert(r.randrange(1, 10), body[r.randrange(9)])  # one digit twice
        if body[0] == "0":
            continue
        product = 10
        for ch in body:
            total = (int(ch) + product) % 10 or 10
            product = (2 * total) % 11
        check = 11 - product
        return "".join(body) + str(0 if check == 10 else check)


def vat_nl(r: R) -> str:
    value = f"NL{_digits(r, 9)}B{_digits(r, 2)}"
    return value if r.random() < 0.7 else f"NL {value[2:11]} B{value[12:]}"


def vat_de(r: R) -> str:
    body = str(r.randint(1, 9)) + _digits(r, 7)
    product = 10
    for digit in body:
        total = (int(digit) + product) % 10 or 10
        product = (2 * total) % 11
    value = body + str((11 - product) % 10)
    style = r.random()
    if style < 0.5:
        return f"DE{value}"
    sep = " " if style < 0.85 else "."
    return "DE" + sep + _group(value, (3, 3, 3), sep)


def vat_gb(r: R) -> str:
    """A UK VAT number with a ``GB`` or ``XI`` prefix and a valid HMRC mod-97 check.

    The weights of the last two digits are 10 and 1, so they are the remainder
    to reach. The 42 / 55 alternate series is used only when the first three
    digits are 100 or above. Compact or printed ``GB 123 4567 82``, sometimes
    with a 3-digit branch suffix.
    """
    body = _digits(r, 7)
    target = r.choice((0, 0, 42, 55)) if int(body[:3]) >= 100 else 0
    total = sum(w * int(d) for w, d in zip((8, 7, 6, 5, 4, 3, 2), body))
    value = body + f"{(target - total) % 97:02d}"
    if r.random() < 0.25:
        value += _digits(r, 3)
    prefix = r.choice(["GB", "GB", "XI"])
    if r.random() < 0.5:
        return prefix + value
    sep = " " if r.random() < 0.85 else "\xa0"
    sizes = (3, 4, 2, 3) if len(value) == 12 else (3, 4, 2)
    return prefix + sep + _group(value, sizes, sep)


def passport_nl(r: R) -> str:
    letters = string.ascii_uppercase.replace("O", "")
    alnum = letters + string.digits
    return (
        "".join(r.choice(letters) for _ in range(2))
        + "".join(r.choice(alnum) for _ in range(6))
        + r.choice(string.digits)
    )


# Copied, not imported: the eval must not share logic with the code it scores.
_DE_DOC_FIRST = "LMNPRTVWXY" + "CFGHJK"  # id-card first letters ∪ passport first letters
_DE_DOC_REST = "CFGHJKLMNPRTVWXYZ" + string.digits


def _de_doc_check_digit(nine: str) -> int:
    weights = (7, 3, 1)
    total = 0
    for i, ch in enumerate(nine):
        value = int(ch) if ch.isdigit() else 10 + (ord(ch) - ord("A"))
        total += weights[i % 3] * value
    return total % 10


def passport_de(r: R) -> str:
    nine = (
        r.choice(_DE_DOC_FIRST)
        + "".join(r.choice(_DE_DOC_REST) for _ in range(7))
        + r.choice(string.digits)
    )
    value = nine if r.random() < 0.5 else nine + str(_de_doc_check_digit(nine))
    return value.lower() if r.random() < 0.2 else value


def _passport_de_no_digit(r: R) -> str:
    return r.choice(_DE_DOC_FIRST) + "".join(r.choice("CFGHJKLMNPRTVWXYZ") for _ in range(8))


def _passport_de_bad_check_digit(r: R) -> str:
    nine = r.choice(_DE_DOC_FIRST) + "".join(r.choice(_DE_DOC_REST) for _ in range(7)) + r.choice(string.digits)
    return nine + str((_de_doc_check_digit(nine) + 1) % 10)


def driving_licence_gb(r: R) -> str:
    """A GB driving licence number (DVLA driver number), compact or in its
    printed ``MORGA 753116 SM9IJ`` groups.

    Surname padded to five with ``9``, decade digit, birth month (+50 for
    women), day, year digit, two initials (``9`` without a second), a digit
    (usually ``9``) and two check characters, which have no public algorithm.
    """
    letters = string.ascii_uppercase
    surname = "".join(r.choice(letters) for _ in range(r.choice((5, 5, 5, 4, 3, 2, 1)))).ljust(5, "9")
    month = r.randint(1, 12) + r.choice((0, 50))
    birth = f"{r.choice(string.digits)}{month:02d}{r.randint(1, 31):02d}{r.choice(string.digits)}"
    tail = (
        r.choice(letters)
        + r.choice(letters + "9")
        + r.choice("9999" + string.digits)
        + "".join(r.choice(letters + string.digits) for _ in range(2))
    )
    if r.random() < 0.6:
        return surname + birth + tail
    sep = " " if r.random() < 0.85 else "\xa0"
    return sep.join((surname, birth, tail))


def phone_nl(r: R) -> str:
    mobile = "6" + _digits(r, 8)
    return r.choice(
        [
            f"06-{mobile[1:]}",
            f"06 {mobile[1:5]} {mobile[5:]}",
            f"0{mobile}",
            f"+31 6 {mobile[1:]}",
            f"+31{mobile}",
            f"+31 (0)6 {mobile[1:]}",
            f"020 {_digits(r, 3)} {_digits(r, 4)}",
            f"010-{_digits(r, 7)}",
            f"06 - {mobile[1:3]} {mobile[3:5]} {mobile[5:7]} {mobile[7:]}",
            f"020 - {_digits(r, 3)} {_digits(r, 2)} {_digits(r, 2)}",
        ]
    )


def phone_en(r: R) -> str:
    area = f"{r.randint(2, 9)}{_digits(r, 2)}"
    exch = f"{r.randint(2, 9)}{_digits(r, 2)}"
    line = _digits(r, 4)
    return r.choice(
        [
            f"({area}) {exch}-{line}",
            f"{area}-{exch}-{line}",
            f"{area}.{exch}.{line}",
            f"+1 {area} {exch} {line}",
            f"1-{area}-{exch}-{line}",
        ]
    )


def phone_de(r: R) -> str:
    area = r.choice(["30", "40", "89", "221", "69"])
    sub = _digits(r, 10 - len(area) - 1 + r.randint(0, 1))
    return r.choice([f"0{area} {sub}", f"0{area}/{sub}", f"+49 {area} {sub}"])


def phone_intl(r: R) -> str:
    return r.choice(
        [
            f"+44 20 {_digits(r, 4)} {_digits(r, 4)}",
            f"+33 1 {_digits(r, 2)} {_digits(r, 2)} {_digits(r, 2)} {_digits(r, 2)}",
            f"+32 2 {_digits(r, 3)} {_digits(r, 2)} {_digits(r, 2)}",
            f"0044 20 {_digits(r, 4)} {_digits(r, 4)}",
        ]
    )


_MONTHS = {
    "en": ["January", "March", "April", "May", "July", "Sept.", "Oct", "December"],
    "nl": ["januari", "maart", "mei", "juni", "juli", "okt.", "mrt", "december"],
    "de": ["Januar", "März", "Mai", "Juni", "Juli", "Okt.", "Dez.", "Dezember"],
}
_MONTH_ABBRS = {"en": ["Jan", "Apr", "Jul", "Oct"], "nl": ["jan", "mrt", "okt"], "de": ["Jan", "Mär", "Okt"]}


def _dob(r: R, lang: str, compact: bool = True) -> str:
    year, month, day = r.randint(1930, 2010), r.randint(1, 12), r.randint(1, 28)
    name, abbr = r.choice(_MONTHS[lang]), r.choice(_MONTH_ABBRS[lang])
    forms = [
        f"{year}-{month:02d}-{day:02d}",
        f"{day:02d}-{month:02d}-{year}",
        f"{day}.{month}.{year}",
        f"{day:02d}/{month:02d}/{year}",
        f"{day:02d}-{month:02d}-{year % 100:02d}",
        f"{day}{'.' if lang == 'de' else ''} {name} {year}",
        f"{day:02d}-{abbr}-{year}",
        f"{year}-{abbr}-{day:02d}",
        f"{day:02d} {month:02d} {year}",
        f"{day:02d}. {month:02d}. {year}",
    ]
    if compact:
        forms.append(f"{year}{month:02d}{day:02d}")
    if lang == "en":
        forms += [f"{month:02d}/{day:02d}/{year}", f"{name} {day}, {year}", f"{abbr} {day} '{year % 100:02d}"]
    return r.choice(forms)


def dob_en(r: R) -> str:
    return _dob(r, "en")


def dob_nl(r: R) -> str:
    return _dob(r, "nl")


def dob_de(r: R) -> str:
    return _dob(r, "de")


GENERATOR_PREFIXES: dict[str, list[str]] = {
    "dob_en": ["DOB: ", "D.O.B. ", "Date Of  Birth: ", "date_of_birth=", "birthDate: ", "born on ", "Born ", "date of birth is "],
    "dob_nl": ["Geboortedatum: ", "geboren op ", "geb. ", "geb.datum ", "Geboren ", "geboortedatum is "],
    "dob_de": ["Geburtsdatum: ", "geboren am ", "geb. ", "Geb.-Datum: ", "Geboren ", "Geburtsdatum ist "],
}


_FORBIDDEN_PAIRS = ("SA", "SD", "SS")


def _letters(r: R, n: int) -> str:
    while True:
        value = "".join(r.choice("BDFGHJKLNPRSTVXZ") for _ in range(n))
        if not any(p in value for p in _FORBIDDEN_PAIRS):
            return value


def postcode_nl(r: R) -> str:
    return f"{r.randint(1000, 9999)}{r.choice([' ', ''])}{_letters(r, 2)}"


# Copied, not imported: the eval must not share logic with the code it scores.
_UK_POSTCODE_AREAS = (
    "AB AL B BA BB BD BH BL BN BR BS BT CA CB CF CH CM CO CR CT CV CW DA DD DE DG DH "
    "DL DN DT DY E EC EH EN EX FK FY G GL GU GY HA HD HG HP HR HS HU HX IG IM IP IV JE "
    "KA KT KW KY L LA LD LE LL LN LS LU M ME MK ML N NE NG NN NP NR NW OL OX PA PE PH "
    "PL PO PR QC RG RH RM S SA SE SG SK SL SM SN SO SP SR SS ST SW SY TA TD TF TN TQ TR "
    "TS TW UB W WA WC WD WF WN WR WS WV YO ZE"
).split()


def postcode_uk(r: R) -> str:
    if r.random() < 0.02:
        return "GIR 0AA"
    district = r.randint(1, 99)
    outward = f"{r.choice(_UK_POSTCODE_AREAS)}{district}"
    if district < 10 and r.random() < 0.25:  # EC1A; never AB12C
        outward += r.choice(string.ascii_uppercase)
    inward = r.choice(string.digits) + "".join(
        r.choice("ABDEFGHJLNPQRSTUWXYZ") for _ in range(2)
    )
    return f"{outward} {inward}"


def license_plate_nl(r: R) -> str:
    d = lambda n: _digits(r, n)  # noqa: E731
    value = r.choice(
        [
            f"{_letters(r, 2)}-{d(2)}-{_letters(r, 2)}",
            f"{d(2)}-{_letters(r, 3)}-{d(1)}",
            f"{d(1)}-{_letters(r, 3)}-{d(2)}",
            f"{_letters(r, 2)}-{d(3)}-{_letters(r, 1)}",
            f"{_letters(r, 3)}-{d(2)}-{_letters(r, 1)}",
        ]
    )
    return value.lower() if r.random() < 0.1 else value


def _house_number(r: R) -> str:
    number = str(r.randint(1, 999))
    return number + r.choice(["", "", "", "a", "B", "-2", "/1"])


def _number_gap(r: R) -> str:
    """Separator between a street and its house number.

    A comma carries at least one space: a comma with none behind it is a CSV
    field separator, not address punctuation.
    """
    return r.choice([" ", " ", " ", ", ", ",  ", ",\u00a0"])


def street_nl(r: R) -> str:
    name = r.choice(["Kerk", "Molen", "Dorps", "Stations", "Van Baerle", "Prinsen", "Keizers", "Hoofd", "Sint-Jans", "Oranje"])
    kind = r.choice(["straat", "laan", "weg", "gracht", "plein", "kade", "singel", "dijk", "steeg", "markt", "hof", "pad"])
    glued = f"{name}{kind}"
    spaced = f"{r.choice(['Grote', 'Oude', 'Nieuwe', 'Korte'])} {r.choice(['Markt', 'Gracht', 'Kade', 'Haven'])}"
    prefixed = f"{r.choice(['Laan', 'Weg', 'Plein'])} {r.choice(['van', 'van de', 'op'])} {r.choice(['Meerdervoort', 'Nieuw Oost-Indië', 'Zuid'])}"
    return f"{r.choice([glued, glued, glued, spaced, prefixed])}{_number_gap(r)}{_house_number(r)}"


def street_de(r: R) -> str:
    glued = f"{r.choice(['Haupt', 'Bahnhof', 'Schiller', 'Goethe', 'Garten', 'Linden', 'Kirch'])}{r.choice(['straße', 'strasse', 'str.', 'weg', 'allee', 'platz', 'gasse', 'ufer', 'ring'])}"
    spaced = f"{r.choice(['Berliner', 'Frankfurter', 'Kölner', 'Neuer', 'Alter'])} {r.choice(['Straße', 'Str.', 'Allee', 'Weg', 'Ring'])}"
    return f"{r.choice([glued, glued, spaced])}{_number_gap(r)}{_house_number(r)}"


def street_en(r: R) -> str:
    name = r.choice(["Baker", "High", "Church", "Station", "Oxford", "Victoria", "Old Kent", "Mill", "Pennsylvania", "Park"])
    kind = r.choice(["Street", "Road", "Lane", "Avenue", "Drive", "Close", "Way", "St", "Rd.", "Ave"])
    number = f"{r.randint(1, 9999)}{r.choice(['', '', 'B'])}"
    return f"{number}{_number_gap(r)}{name} {kind}"


_B64URL = string.ascii_letters + string.digits + "_-"


def _chars(r: R, alphabet: str, n: int) -> str:
    return "".join(r.choice(alphabet) for _ in range(n))


def secret(r: R) -> str:
    alnum = string.ascii_letters + string.digits
    return r.choice(
        [
            lambda: "sk-" + r.choice(["", "ant-api03-", "proj-"]) + _chars(r, _B64URL, r.randint(20, 60)),
            lambda: "gh" + r.choice("pousr") + "_" + _chars(r, alnum, 36),
            lambda: "github_pat_" + _chars(r, alnum + "_", r.randint(22, 82)),
            lambda: r.choice(["AKIA", "ASIA"]) + _chars(r, string.ascii_uppercase + string.digits, 16),
            lambda: "xox" + r.choice("abposr") + "-" + _chars(r, alnum + "-", r.randint(10, 50)),
            lambda: r.choice("rs") + "k_" + r.choice(["live", "test"]) + "_" + _chars(r, alnum, r.randint(16, 40)),
            lambda: "AIza" + _chars(r, _B64URL, 35),
            lambda: "foro_" + r.choice(["pat", "oat", "ing", "ort"]) + "_" + _chars(r, _B64URL, 43),
            lambda: "eyJ" + _chars(r, _B64URL, r.randint(10, 40)) + ".eyJ" + _chars(r, _B64URL, r.randint(10, 80)) + "." + _chars(r, _B64URL, 43),
        ]
    )()


# (category, generator, languages the detector needs).
PII: list[tuple[str, Callable[[R], str], tuple[str, ...]]] = [
    ("email", email, ()),
    ("iban", iban, ()),
    ("credit_card", credit_card, ()),
    ("mac", mac, ()),
    ("imei", imei, ()),
    ("ip", ip, ()),
    ("location", location, ()),
    ("bsn", bsn, ("nl",)),
    ("bsn", be_nrn, ("nl",)),
    ("ssn", ssn, ("en",)),
    ("tax_id", tax_id_de, ("de",)),
    ("tax_id", itin, ("en",)),
    ("ssn", nhs, ("en",)),
    ("ssn", nino, ("en",)),
    ("vat_id", vat_nl, ("nl",)),
    ("vat_id", vat_de, ("de",)),
    ("vat_id", vat_gb, ("en",)),
    ("passport", passport_nl, ("nl",)),
    ("passport", passport_de, ("de",)),
    ("passport", driving_licence_gb, ("en",)),
    ("phone", phone_nl, ("nl",)),
    ("phone", phone_en, ("en",)),
    ("phone", phone_de, ("de",)),
    ("phone", phone_intl, ("en",)),
    ("address", postcode_nl, ("nl",)),
    ("address", postcode_uk, ("en",)),
    ("address", street_nl, ("nl",)),
    ("address", street_en, ("en",)),
    ("address", street_de, ("de",)),
    ("license_plate", license_plate_nl, ("nl",)),
    ("date_of_birth", dob_en, ("en",)),
    ("date_of_birth", dob_nl, ("nl",)),
    ("date_of_birth", dob_de, ("de",)),
    ("secret", secret, ()),
]


# --- Clean -----------------------------------------------------------------


def _isbn13(r: R) -> str:
    body = r.choice(["978", "979"]) + _digits(r, 9)
    total = sum(int(d) * (1 if i % 2 == 0 else 3) for i, d in enumerate(body))
    return body + str((10 - total % 10) % 10)


def _ean13(r: R) -> str:
    body = r.choice(["87", "40", "50", "30", "80"]) + _digits(r, 10)
    total = sum(int(d) * (1 if i % 2 == 0 else 3) for i, d in enumerate(body))
    return body + str((10 - total % 10) % 10)


CLEAN: list[tuple[str, Callable[[R], str]]] = [
    ("bearer_prose", lambda r: f"the bearer {r.choice(['responsibilities', 'instrument', 'of bad news'])}"),
    ("hyphen_slug", lambda r: f"risk-{_chars(r, string.ascii_lowercase, 24)}"),
    ("foro_client_id", lambda r: f"foro_cl_{_chars(r, _B64URL, 24)}"),
    ("nhs_compact", _nhs_compact),
    ("nino_placeholder", lambda r: f"QQ{_digits(r, 6)}{r.choice('ABCD')}"),
    ("nino_bad_suffix", lambda r: f"AB{_digits(r, 6)}{r.choice('EFGXYZ')}"),
    ("nino_no_suffix", lambda r: f"sku AB{_digits(r, 6)}"),
    ("nino_order_ref", lambda r: f"ORD-AB{_digits(r, 6)}{r.choice('ABCD')}"),
    ("nino_prose", lambda r: f"claims fell by {r.randint(100000, 999999)} a month"),
    ("nino_base64", lambda r: f"aGVsbG8JG{_digits(r, 6)}{r.choice('ABCD')}d29ybGQ="),
    ("nino_padding", lambda r: f"JG{_digits(r, 6)}{r.choice('ABCD')}=="),
    ("vat_de_bad_checksum", lambda r: "DE136695977"),
    ("vat_de_leading_zero", lambda r: "DE036695976"),
    ("vat_gb_bad_checksum", lambda r: "GB802311781"),
    ("vat_gb_alt_series_low", lambda r: "GB099999990"),
    ("de_passport_no_digit", _passport_de_no_digit),
    ("de_passport_bad_check_digit", _passport_de_bad_check_digit),
    ("de_passport_base64", lambda r: f"aGVsbG8{passport_de(r)}d29ybGQ="),
    ("de_passport_order_ref", lambda r: f"ORD-2024-{r.randint(1, 999999):06d}"),
    ("gb_licence_bad_month", lambda r: f"MORGA7{r.choice(['00', '13', '50', '63'])}116SM9IJ"),
    ("gb_licence_lowercase", lambda r: "morga753116sm9ij"),
    ("licence_key", lambda r: _chars(r, string.ascii_uppercase + string.digits, 16)),
    ("uuid", lambda r: str(uuid.UUID(int=r.getrandbits(128), version=4))),
    ("sha256", lambda r: f"{r.getrandbits(256):064x}"),
    ("git_sha", lambda r: f"commit {r.getrandbits(160):040x}"),
    ("iso_time", lambda r: f"2024-{r.randint(1, 12):02d}-{r.randint(1, 28):02d}T{r.randint(0, 23):02d}:{r.randint(0, 59):02d}:{r.randint(0, 59):02d}.{_digits(r, 3)}Z"),
    ("unix_s", lambda r: str(r.randint(1_500_000_000, 1_800_000_000))),
    ("unix_ms", lambda r: str(r.randint(1_500_000_000_000, 1_800_000_000_000))),
    ("snowflake", lambda r: str(r.randint(10**17, 2 * 10**18))),
    ("semver", lambda r: f"v{r.randint(0, 20)}.{r.randint(0, 40)}.{r.randint(0, 99)}"),
    ("embedding", lambda r: "[" + ", ".join(f"{r.uniform(-1, 1):.{r.randint(4, 8)}f}" for _ in range(r.randint(4, 12))) + "]"),
    ("isbn13", _isbn13),
    ("ean13", _ean13),
    ("price", lambda r: r.choice([f"€ {r.randint(1, 9999)},{_digits(r, 2)}", f"${r.randint(1, 999)}.{_digits(r, 2)}", f"{r.randint(1, 99)}.{_digits(r, 2)} EUR"])),
    ("duration", lambda r: f"took {r.randint(1, 9999)}ms ({r.uniform(0, 100):.1f}%)"),
    ("hex_color", lambda r: f"color: #{r.getrandbits(24):06x};"),
    ("file_pos", lambda r: f"src/app/handlers.py:{r.randint(1, 2000)}:{r.randint(1, 120)}"),
    ("clock", lambda r: f"{r.randint(0, 23):02d}:{r.randint(0, 59):02d}:{r.randint(0, 59):02d}"),
    ("k8s", lambda r: f"cpu: {r.randint(50, 4000)}m, memory: {r.choice([128, 256, 512, 1024])}Mi, replicas: {r.randint(1, 20)}"),
    ("http_log", lambda r: f'"GET /api/v{r.randint(1, 3)}/items/{r.randint(1, 99999)} HTTP/1.1" {r.choice([200, 201, 404, 500])} {r.randint(100, 99999)}'),
    ("base64", lambda r: "".join(r.choice(string.ascii_letters + string.digits + "+/") for _ in range(r.randint(20, 44)))),
    ("order_ref", lambda r: f"ORD-{r.randint(2019, 2026)}-{r.randint(1, 999999):06d}"),
    ("stats", lambda r: f"p50={r.uniform(0, 500):.3f}ms p99={r.uniform(0, 5000):.3f}ms n={r.randint(10, 100000)}"),
    ("coord_like", lambda r: f"scale {r.uniform(-1, 1):.4f}, {r.uniform(-1, 1):.4f}"),
    ("street_word_en", lambda r: r.choice(["The Park 12 tickets", "Theme Park 2 opens", "Safe Haven 3 is out"])),
    ("street_name", lambda r: r.choice(["Kerkstraat", "Baker Street", "Hauptstraße", "Frankfurter Allee", "de Prinsengracht", "Oxford Road"])),
    ("company", lambda r: f"{r.choice(['Philips', 'Albert Heijn', 'Siemens', 'Baker & Co', 'Van Dijk Bouw BV'])} {r.choice(['Q3', 'report', '2024', 'team'])}"),
    ("city_year", lambda r: f"{r.choice(['Amsterdam', 'Rotterdam', 'Berlin', 'London'])} {r.randint(1990, 2030)}"),
    ("date", lambda r: r.choice([f"{r.randint(1, 28):02d}-{r.randint(1, 12):02d}-{r.randint(1990, 2030)}", f"{r.randint(1990, 2030)}/{r.randint(1, 12):02d}/{r.randint(1, 28):02d}"])),
    # Postcode-shaped, but not a real area.
    ("uk_postcode_product", lambda r: r.choice(["A4 2PK", "PS5 1TB", "A1 2PK"])),
    # ITIN-shaped, but group 89 / 93 (other TINs) or outside the ITIN ranges.
    ("itin_shaped", lambda r: f"9{_digits(r, 2)}-{r.choice(['89', '93', '40', '69'])}-{_digits(r, 4)}"),
    # BE rijksregisternummer-shaped, but a wrong mod-97 check digit (``00``
    # never validates). A leading-zero birth year is avoided here: that shape
    # also matches ``PHONE_DE_NATIONAL`` regardless of checksum, which would
    # score a pre-existing, unrelated DE-phone false positive instead.
    ("be_nrn_shaped", lambda r: f"{r.randint(10, 99):02d}.{r.randint(1, 12):02d}.{r.randint(1, 28):02d}-{r.randint(1, 999):03d}.00"),
    ("dob_label_no_date", lambda r: r.choice(["DOB unknown", "born in 1990", "geboren in Utrecht", "Geburtsdatum: unbekannt", "date of birth: n/a"])),
    ("date_other_label", lambda r: f"{r.choice(['invoice date', 'shipped on', 'factuurdatum', 'Lieferdatum', 'reborn'])} {_dob(r, 'en', compact=False)}"),
    ("date_unlabelled", lambda r: _dob(r, r.choice(["en", "nl", "de"]), compact=False)),
]

# Clean text that looks like PII to any pattern matcher (bare 9-digit ids vs
# BSN/SSN, a number before a real street word). Reported, not scored: flipping
# these trades recall for precision.
AMBIGUOUS: list[tuple[str, Callable[[R], str]]] = [
    ("nine_digit_id", lambda r: f"invoice {r.randint(100_000_000, 999_999_999)}"),
    ("semver4", lambda r: f"{r.randint(1, 9)}.{r.randint(0, 9)}.{r.randint(0, 9)}.{r.randint(0, 9)}"),
    ("suffix_word", lambda r: r.choice(["Use the Keypad 3 times", "Open Notepad 2 now", "Supermarkt 24 uur open", "Gerechtshof 2 oordeelde", "Der Käufer 2 zahlt"])),
    ("street_word_phrase", lambda r: r.choice(["Chapter 12 Main Street", "In 2024 Times Square was busy", "I bought 2 Hard Drive units", "Parkplatz 12 ist frei"])),
    ("decimal_pair", lambda r: f"{r.uniform(2, 80):.4f}, {r.uniform(2, 80):.4f}"),
    # SSD sizes that are also valid postcodes; masked.
    ("uk_postcode_ambiguous", lambda r: r.choice(["M2 1TB", "M2 2TB", "M1 1TB"])),
    # A comma before the house number masks like the comma-less form already
    # does: a chapter, a section, a year, or a version next to a street word.
    ("street_word_comma", lambda r: r.choice(["Chapter 12, Main Street", "Sections 3, Park Lane and 4", "Kerkstraat, 2024", "v1.2, Park Lane"])),
]


# --- Contexts --------------------------------------------------------------

# The single ``{}`` is replaced by the value (plain substitution, so other
# braces are literal). None of these may contain PII themselves.
TEMPLATES: list[str] = [
    "{}",
    "Contact: {}",
    "value={} status=ok",
    '{"field": "{}", "active": true}',
    "id,{},2024-01-15,active",
    "| user | {} |",
    "See ({}) for details.",
    "<td>{}</td>",
    "[INFO] 2024-01-15T10:30:00Z request from {} accepted",
    "- {}\n- next item",
    "key: '{}'",
    "Please update {}, thanks!",
    "log line\n{}\nend",
    "user:{} role=admin",
    "prefix\t{}\tsuffix",
]
