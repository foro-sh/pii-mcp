"""Unit tests for scrub_text pattern detectors (ported from platform pii.test.ts)."""

from __future__ import annotations

import time

import pytest

from pii_mcp import PiiScrubError, scrub_payload, scrub_text


class TestEmail:
    def test_leaves_clean_text(self) -> None:
        result = scrub_text("The server exposes a search tool and a fetch tool.")
        assert result["text"] == "The server exposes a search tool and a fetch tool."
        assert result["found"] is False
        assert result["counts"]["email"] == 0

    def test_masks_plain_email(self) -> None:
        result = scrub_text("Contact ada@example.com for help")
        assert result["text"] == "Contact [EMAIL] for help"
        assert result["found"] is True
        assert result["counts"]["email"] == 1

    def test_masks_plus_tags_and_subdomains(self) -> None:
        result = scrub_text("to a.b+tag@mail.sub.example.co.uk now")
        assert result["text"] == "to [EMAIL] now"
        assert result["counts"]["email"] == 1

    def test_masks_every_occurrence(self) -> None:
        result = scrub_text("one@a.com, two@b.org, three@c.net")
        assert result["text"] == "[EMAIL], [EMAIL], [EMAIL]"
        assert result["counts"]["email"] == 3

    def test_ignores_bare_handle(self) -> None:
        result = scrub_text("ping @octocat about this")
        assert result["found"] is False

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("/account?email=klant%40example.nl&ref=abc123", "/account?email=[EMAIL]&ref=abc123"),
            ("?email=jos%C3%A9.o%2Bnews%40mail.example.co.uk#top", "?email=[EMAIL]#top"),
            ("?email=ada%40m%C3%BCnchen.de", "?email=[EMAIL]"),
            ("?next=%2Fa%3Femail%3Dada%40example.com%26x%3D1", "?next=%2Fa%3Femail%3D[EMAIL]%26x%3D1"),
            ("?to=ada%40example.com%2Cbob%40example.org", "?to=[EMAIL]%2C[EMAIL]"),
            ("?q=%7B%22email%22%3A%22ada%40example.com%22%7D", "?q=%7B%22email%22%3A%22[EMAIL]%22%7D"),
            ("smtp://ada%40example.com@localhost:25", "smtp://[EMAIL]@localhost:25"),
            ("smtp://ada%40example.com:s3cret@mail.test", "smtp://[EMAIL]:[SECRET]@mail.test"),
        ],
    )
    def test_masks_percent_encoded(self, text: str, expected: str) -> None:
        result = scrub_text(text, languages=[])
        assert result["text"] == expected
        assert result["counts"]["email"] == expected.count("[EMAIL]")

    @pytest.mark.parametrize(
        "text",
        [
            "https://registry.npmjs.org/%40babel%2Fcore",
            "https://unpkg.com/lodash%404.17.21/lodash.js",
            "?handle=%40example.nl",
            "?ratio=a%40b",
            "?sig=Zm9v%2BYmFy%2F%3D%40",
        ],
    )
    def test_leaves_encoded_at_without_an_address(self, text: str) -> None:
        assert scrub_text(text, languages=[])["text"] == text

    def test_redos_percent_encoded(self) -> None:
        for text in ("a" * 50_000 + "%40", "a%40" * 20_000, "%40a" + ".1" * 50_000, "%C3%A9" * 20_000 + "%40x"):
            start = time.perf_counter()
            scrub_text(text, languages=[])
            assert time.perf_counter() - start < 2.0

    def test_redos_bounded_local_part(self) -> None:
        text = "x" * 999_970 + " contact ada@example.com now"
        start = time.perf_counter()
        result = scrub_text(text)
        elapsed_ms = (time.perf_counter() - start) * 1000
        assert elapsed_ms < 5000
        assert "[EMAIL]" in result["text"]
        assert result["counts"]["email"] == 1


class TestIban:
    def test_masks_compact_valid(self) -> None:
        result = scrub_text("Pay to NL91ABNA0417164300 please")
        assert result["text"] == "Pay to [IBAN] please"
        assert result["counts"]["iban"] == 1

    def test_masks_other_country(self) -> None:
        result = scrub_text("IBAN: DE89370400440532013000")
        assert result["text"] == "IBAN: [IBAN]"
        assert result["counts"]["iban"] == 1

    def test_masks_lowercased(self) -> None:
        result = scrub_text("acct gb82west12345698765432 here")
        assert result["text"] == "acct [IBAN] here"

    def test_rejects_bad_checksum(self) -> None:
        result = scrub_text("ref NL91ABNA0417164301 noted")
        assert result["counts"]["iban"] == 0

    def test_keeps_following_word(self) -> None:
        result = scrub_text("NL91ABNA0417164300 please confirm")
        assert result["text"] == "[IBAN] please confirm"

    def test_masks_two_ibans(self) -> None:
        result = scrub_text(
            "from NL91ABNA0417164300 to DE89370400440532013000 today"
        )
        assert result["text"] == "from [IBAN] to [IBAN] today"
        assert result["counts"]["iban"] == 2

    def test_masks_space_grouped_before_phone(self) -> None:
        result = scrub_text("wire the deposit to NL91 ABNA 0417 1643 00")
        assert result["text"] == "wire the deposit to [IBAN]"
        assert result["counts"]["iban"] == 1
        assert result["counts"]["phone"] == 0

    def test_masks_space_grouped_be(self) -> None:
        result = scrub_text("Please pay to BE68 5390 0754 7034 today")
        assert result["text"] == "Please pay to [IBAN] today"
        assert result["counts"]["iban"] == 1

    def test_masks_lowercase_spaced_before_phone(self) -> None:
        result = scrub_text("wire nl91 abna 0417 1643 00")
        assert result["text"] == "wire [IBAN]"
        assert result["counts"]["iban"] == 1
        assert result["counts"]["phone"] == 0

    def test_masks_iban_inside_a_rejected_candidate(self) -> None:
        """A greedy prefix that fails the checksum must not swallow the IBAN.

        The compact pattern starts at the hex digit before ``NL`` and yields
        ``bc4545667033NL09BSLW5753882578``, whose country code ``bc`` is not in
        the registry. Resuming at that match's end steps over the real IBAN
        starting eight characters inside it.
        """
        result = scrub_text("18:c0:50:92:da:be4+4bc4545667033NL09BSLW5753882578")
        assert result["text"] == "18:c0:50:92:da:be4+4bc4545667033[IBAN]"
        assert result["counts"]["iban"] == 1

    def test_masks_iban_after_a_pseudo_country_code(self) -> None:
        """Same shape with a passport-looking run in front of the real IBAN."""
        result = scrub_text("ac@LG180UU07GB89IWQY91132044634700")
        assert result["text"] == "ac@[PASSPORT][IBAN]"
        assert result["counts"]["iban"] == 1


class TestBic:
    def test_masks_8_char(self) -> None:
        result = scrub_text("swift ABNANL2A today")
        assert result["text"] == "swift [BIC] today"
        assert result["counts"]["bic"] == 1

    def test_masks_11_char(self) -> None:
        result = scrub_text("bic INGBNL2AXXX ok")
        assert result["text"] == "bic [BIC] ok"
        assert result["counts"]["bic"] == 1

    def test_rejects_unknown_country(self) -> None:
        result = scrub_text("code AAAAXX2A noted")
        assert result["counts"]["bic"] == 0


class TestCreditCard:
    def test_masks_compact_16(self) -> None:
        result = scrub_text("card 4111111111111111 exp 12/29")
        assert result["text"] == "card [CREDIT_CARD] exp 12/29"
        assert result["counts"]["credit_card"] == 1

    def test_masks_space_grouped(self) -> None:
        result = scrub_text("pay with 4111 1111 1111 1111 now")
        assert result["text"] == "pay with [CREDIT_CARD] now"

    def test_masks_dash_grouped(self) -> None:
        result = scrub_text("4111-1111-1111-1111")
        assert result["text"] == "[CREDIT_CARD]"

    def test_masks_amex(self) -> None:
        result = scrub_text("amex 378282246310005 ok")
        assert result["text"] == "amex [CREDIT_CARD] ok"

    def test_masks_amex_spaced(self) -> None:
        result = scrub_text("amex 3782 822463 10005 ok")
        assert result["text"] == "amex [CREDIT_CARD] ok"
        assert result["counts"]["credit_card"] == 1

    def test_rejects_luhn_fail(self) -> None:
        result = scrub_text("order 1234567812345678 shipped")
        assert result["counts"]["credit_card"] == 0

    def test_does_not_glue_following(self) -> None:
        result = scrub_text("4111 1111 1111 1111 4242")
        assert result["text"] == "[CREDIT_CARD] 4242"
        assert result["counts"]["credit_card"] == 1


class TestBsn:
    def test_masks_valid_9_digit(self) -> None:
        result = scrub_text("BSN 111222333 on file")
        assert result["text"] == "BSN [BSN] on file"
        assert result["counts"]["bsn"] == 1

    def test_rejects_bad_checksum(self) -> None:
        result = scrub_text("ticket 123456789 open")
        assert result["counts"]["bsn"] == 0

    def test_masks_4_2_3_grouping(self) -> None:
        for value in ["1234.56.782", "1234 56 782", "1234-56-782"]:
            result = scrub_text(f"BSN {value} on file", languages=["nl"])
            assert result["text"] == "BSN [BSN] on file", value
        assert scrub_text("ref 1234.56.789", languages=["nl"])["counts"]["bsn"] == 0

    def test_no_slice_of_longer(self) -> None:
        result = scrub_text("id 11122233300")
        assert result["counts"]["bsn"] == 0

    def test_disabled_without_nl(self) -> None:
        """100000009: valid BSN 11-check, SSN-invalid (group 00)."""
        result = scrub_text("BSN 100000009 on file", languages=["en"])
        assert result["text"] == "BSN 100000009 on file"
        assert result["counts"]["bsn"] == 0
        assert result["counts"]["ssn"] == 0

    def test_preferred_over_ssn_when_both_packs(self) -> None:
        result = scrub_text("id 111222333", languages=["en", "nl"])
        assert result["text"] == "id [BSN]"
        assert result["counts"]["bsn"] == 1
        assert result["counts"]["ssn"] == 0


class TestBeNrn:
    def test_masks_grouped(self) -> None:
        for value in ("85.07.30-033.28", "85 07 30-033 28", "05.07.15-123.95"):
            result = scrub_text(f"rrn {value} on file", languages=["nl"])
            assert result["text"] == "rrn [BSN] on file", value
            assert result["counts"]["bsn"] == 1

    def test_masks_inside_json_and_csv(self) -> None:
        assert scrub_text('{"rrn": "85.07.30-033.28"}', languages=["nl"])["text"] == (
            '{"rrn": "[BSN]"}'
        )
        assert scrub_text("a,85.07.30-033.28,b", languages=["nl"])["text"] == "a,[BSN],b"

    def test_masks_unicode_separators(self) -> None:
        for value in ("85\u00a007\u00a030\u00a0033\u00a028", "85.07.30\u2013033.28"):
            result = scrub_text(f"rrn {value} on file", languages=["nl"])
            assert result["text"] == "rrn [BSN] on file", value

    def test_rejects_bad_checksum(self) -> None:
        text = "rrn 85.07.30-033.29 on file"
        assert scrub_text(text, languages=["nl"])["text"] == text

    def test_rejects_implausible_month_or_day(self) -> None:
        for bad in ("85.13.30-033.28", "85.07.32-033.28"):
            text = f"ref {bad}"
            assert scrub_text(text, languages=["nl"])["text"] == text, bad

    def test_rejects_non_ascii_digits(self) -> None:
        text = "rrn \u0668\u0665.\u0660\u0667.\u0663\u0660-\u0660\u0663\u0663.\u0662\u0668"
        assert scrub_text(text, languages=["nl"])["text"] == text

    def test_masks_incomplete_birth_date(self) -> None:
        for value in ("85.00.30-033.76", "85.07.00-028.60"):
            result = scrub_text(f"rrn {value} on file", languages=["nl"])
            assert result["text"] == "rrn [BSN] on file", value
            assert result["counts"]["bsn"] == 1

    def test_ignores_compact(self) -> None:
        result = scrub_text("ref 85073003328", languages=["nl"])
        assert result["text"] == "ref 85073003328"

    def test_disabled_without_nl(self) -> None:
        result = scrub_text("rrn 85.07.30-033.28 on file", languages=["en"])
        assert result["text"] == "rrn 85.07.30-033.28 on file"
        assert result["counts"]["bsn"] == 0

    @pytest.mark.parametrize("langs", [["nl"], ["en", "nl"], ["de", "nl"], ["en", "nl", "de"]])
    def test_preferred_over_phone_before_a_digit(self, langs: list[str]) -> None:
        result = scrub_text("rrn 85.07.30-033.28 2 kinderen", languages=langs)
        assert result["text"] == "rrn [BSN] 2 kinderen"
        assert result["counts"]["phone"] == 0

    def test_preferred_over_de_phone_when_both_packs(self) -> None:
        result = scrub_text("rrn 05.07.15-123.95 on file", languages=["de", "nl"])
        assert result["text"] == "rrn [BSN] on file"
        assert result["counts"]["bsn"] == 1
        assert result["counts"]["phone"] == 0


class TestDeVat:
    @pytest.mark.parametrize("value", ["DE136695976", "DE 136 695 976", "DE.136.695.976"])
    def test_masks_valid_id(self, value: str) -> None:
        result = scrub_text(f"VAT {value} on file", languages=["de"])
        assert result["text"] == "VAT [VAT_ID] on file"
        assert result["counts"]["vat_id"] == 1

    @pytest.mark.parametrize(
        "value",
        [
            "DE136695977",
            "DE036695976",
            "de136695976",
            "xDE136695976",
            "DE136695976x",
        ],
    )
    def test_rejects_invalid_id(self, value: str) -> None:
        result = scrub_text(value, languages=["de"])
        assert result["text"] == value
        assert result["counts"]["vat_id"] == 0

    def test_disabled_without_de(self) -> None:
        result = scrub_text("DE136695976", languages=["en", "nl"])
        assert result["text"] == "DE136695976"
        assert result["counts"]["vat_id"] == 0

    def test_masks_in_json(self) -> None:
        result = scrub_text('{"vat":"DE136695976"}', languages=["de"])
        assert result["text"] == '{"vat":"[VAT_ID]"}'


class TestDePassport:
    @pytest.mark.parametrize("value", ["L01X00T47", "M12X00T47", "Y99X00T47"])
    def test_masks_id_card_number_format_only(self, value: str) -> None:
        result = scrub_text(f"Ausweisnummer {value} gültig", languages=["de"])
        assert result["text"] == "Ausweisnummer [PASSPORT] gültig"
        assert result["counts"]["passport"] == 1

    @pytest.mark.parametrize("value", ["C01X00T47", "F12X00T47", "K99X00T47"])
    def test_masks_passport_number_format_only(self, value: str) -> None:
        result = scrub_text(f"Reisepass {value} gültig", languages=["de"])
        assert result["text"] == "Reisepass [PASSPORT] gültig"
        assert result["counts"]["passport"] == 1

    def test_masks_with_valid_mrz_check_digit(self) -> None:
        # Specimens from BSI/ICAO 9303: document number + check digit.
        for value in ("L01X00T471", "C01X00T478"):
            result = scrub_text(f"MRZ {value} end", languages=["de"])
            assert result["text"] == "MRZ [PASSPORT] end", value
            assert result["counts"]["passport"] == 1, value

    def test_masks_lowercased(self) -> None:
        result = scrub_text("ausweis l01x00t471 gültig", languages=["de"])
        assert result["text"] == "ausweis [PASSPORT] gültig"
        assert result["counts"]["passport"] == 1

    def test_rejects_wrong_check_digit(self) -> None:
        result = scrub_text("MRZ L01X00T470 end", languages=["de"])
        assert result["text"] == "MRZ L01X00T470 end"
        assert result["counts"]["passport"] == 0

    def test_rejects_forbidden_letters(self) -> None:
        for value in ("LA1X00T47", "LE1X00T47", "LO1X00T47", "LS1X00T47", "LU1X00T47"):
            result = scrub_text(f"doc {value}", languages=["de"])
            assert result["counts"]["passport"] == 0, value

    def test_rejects_first_letter_outside_either_set(self) -> None:
        for value in ("Z01X00T47", "S01X00T47", "A01X00T47"):
            result = scrub_text(f"doc {value}", languages=["de"])
            assert result["counts"]["passport"] == 0, value

    def test_requires_at_least_one_digit(self) -> None:
        result = scrub_text("doc LMNPRTVWX", languages=["de"])
        assert result["text"] == "doc LMNPRTVWX"
        assert result["counts"]["passport"] == 0

    def test_disabled_without_de(self) -> None:
        result = scrub_text("Ausweisnummer L01X00T47 gültig", languages=["en"])
        assert result["text"] == "Ausweisnummer L01X00T47 gültig"
        assert result["counts"]["passport"] == 0

    def test_masks_inside_json_and_csv(self) -> None:
        result = scrub_text('{"ausweis": "L01X00T47"}', languages=["de"])
        assert result["text"] == '{"ausweis": "[PASSPORT]"}'
        result = scrub_text("id,L01X00T47,2024-01-15,active", languages=["de"])
        assert result["text"] == "id,[PASSPORT],2024-01-15,active"

    def test_ignores_glued_tokens(self) -> None:
        for value in (
            "xL01X00T47",
            "L01X00T47x",
            "sku_L01X00T47",
            "ORD-L01X00T47",
            "L01X00T47-2",
            "aGVsbG8L01X00T47d29ybGQ=",
            "L01X00T47=",
        ):
            result = scrub_text(f"ref {value}", languages=["de"])
            assert result["text"] == f"ref {value}", value

    def test_leaves_base64_order_ref_and_sha256_noise_clean(self) -> None:
        for value in (
            "aGVsbG8gd29ybGQgdGVzdCBkYXRhIQ==",
            "ORD-2024-048213",
            "c0ffee00deadbeef1234567890abcdef00112233445566778899aabbccddee",
        ):
            result = scrub_text(f"ref {value} end", languages=["de"])
            assert result["text"] == f"ref {value} end", value
            assert result["counts"]["passport"] == 0, value


class TestNlVat:
    def test_masks_btw_id(self) -> None:
        result = scrub_text("factuur NL000099998B57", languages=["nl"])
        assert result["text"] == "factuur [VAT_ID]"
        assert result["counts"]["vat_id"] == 1

    def test_masks_lowercased(self) -> None:
        result = scrub_text("btw nl001631457b01", languages=["nl"])
        assert result["text"] == "btw [VAT_ID]"
        assert result["counts"]["vat_id"] == 1

    def test_disabled_without_nl(self) -> None:
        result = scrub_text("factuur NL000099998B57", languages=["en"])
        assert result["text"] == "factuur NL000099998B57"
        assert result["counts"]["vat_id"] == 0


class TestNlPassport:
    def test_masks_document_number(self) -> None:
        result = scrub_text("paspoort XR1001R58 geldig", languages=["nl"])
        assert result["text"] == "paspoort [PASSPORT] geldig"
        assert result["counts"]["passport"] == 1

    def test_masks_lowercased(self) -> None:
        result = scrub_text("paspoort xr1001r58 geldig", languages=["nl"])
        assert result["text"] == "paspoort [PASSPORT] geldig"
        assert result["counts"]["passport"] == 1

    def test_rejects_letter_o(self) -> None:
        result = scrub_text("doc XR1O01R58", languages=["nl"])
        assert result["counts"]["passport"] == 0

    def test_rejects_wrong_shape(self) -> None:
        result = scrub_text("doc 581001RXR", languages=["nl"])
        assert result["counts"]["passport"] == 0

    def test_disabled_without_nl(self) -> None:
        result = scrub_text("paspoort XR1001R58 geldig", languages=["en"])
        assert result["text"] == "paspoort XR1001R58 geldig"
        assert result["counts"]["passport"] == 0


class TestSsn:
    def test_masks_hyphenated(self) -> None:
        result = scrub_text("ssn 078-05-1120 on file", languages=["en"])
        assert result["text"] == "ssn [SSN] on file"
        assert result["counts"]["ssn"] == 1

    def test_masks_compact(self) -> None:
        result = scrub_text("ssn 078051120 on file", languages=["en"])
        assert result["text"] == "ssn [SSN] on file"
        assert result["counts"]["ssn"] == 1

    def test_rejects_invalid_area(self) -> None:
        for bad in ("000-12-3456", "666-12-3456", "900-12-3456"):
            result = scrub_text(f"ref {bad}", languages=["en"])
            assert result["counts"]["ssn"] == 0, bad

    def test_rejects_invalid_group_or_serial(self) -> None:
        assert scrub_text("ref 123-00-1234", languages=["en"])["counts"]["ssn"] == 0
        assert scrub_text("ref 123-45-0000", languages=["en"])["counts"]["ssn"] == 0

    def test_disabled_without_en(self) -> None:
        result = scrub_text("ssn 078-05-1120 on file", languages=["nl"])
        assert result["text"] == "ssn 078-05-1120 on file"
        assert result["counts"]["ssn"] == 0


class TestItin:
    def test_masks_grouped(self) -> None:
        for value in ("912-70-1234", "900 50 1234", "999\u201394\u20130001"):
            result = scrub_text(f"itin {value} on file", languages=["en"])
            assert result["text"] == "itin [TAX_ID] on file", value
            assert result["counts"]["tax_id"] == 1
            assert result["counts"]["ssn"] == 0

    def test_masks_inside_json_and_csv(self) -> None:
        assert scrub_text('{"tin": "950-99-0001"}', languages=["en"])["text"] == (
            '{"tin": "[TAX_ID]"}'
        )
        assert scrub_text("a,912-70-1234,b", languages=["en"])["text"] == "a,[TAX_ID],b"

    def test_rejects_non_itin_group(self) -> None:
        for bad in ("912-49-1234", "912-66-1234", "912-89-1234", "912-93-1234"):
            result = scrub_text(f"ref {bad}", languages=["en"])
            assert result["counts"]["tax_id"] == 0, bad

    def test_ignores_compact_and_dotted(self) -> None:
        for value in ("912701234", "912.70.1234", "912/70/1234"):
            result = scrub_text(f"ref {value}", languages=["en"])
            assert result["text"] == f"ref {value}", value

    def test_disabled_without_en(self) -> None:
        result = scrub_text("itin 912-70-1234", languages=["nl"])
        assert result["counts"]["tax_id"] == 0


class TestNhsNumber:
    def test_masks_grouped_as_ssn(self) -> None:
        for value in (
            "943 476 5919",
            "943-476-5919",
            "943\xa0476\xa05919",
            "943\u2013476\u20135919",
        ):
            result = scrub_text(f"NHS {value} on file", languages=["en"])
            assert result["text"] == "NHS [SSN] on file", value
            assert result["counts"]["ssn"] == 1
            assert result["counts"]["phone"] == 0

    def test_masks_inside_json_and_csv(self) -> None:
        assert scrub_text('{"nhs": "943-476-5919"}', languages=["en"])["text"] == (
            '{"nhs": "[SSN]"}'
        )
        assert scrub_text("a,943 476 5919,b", languages=["en"])["text"] == "a,[SSN],b"

    def test_masks_numbers_next_to_other_digits(self) -> None:
        for text, expected in (
            ("943 476 5919 943 476 5919", "[SSN] [SSN]"),
            ("401-023-2137 401-023-2137", "[SSN] [SSN]"),
            ("Patient 2 943 476 5919", "Patient 2 [SSN]"),
            ("NHS 401 023 2137 2 visits", "NHS [SSN] 2 visits"),
            ("ward 11 943 476 5919", "ward 11 [SSN]"),
        ):
            result = scrub_text(text, languages=["en"])
            assert result["text"] == expected, text
            assert result["counts"]["phone"] == 0, text

    def test_masks_with_default_packs(self) -> None:
        for text, expected in (
            ("401-023-2137 401-023-2137", "[SSN] [SSN]"),
            ("401 023 2137 943 476 5919", "[SSN] [SSN]"),
            ("NHS 401 023 2137 049", "NHS [SSN] 049"),
        ):
            assert scrub_text(text)["text"] == expected, text

    def test_leaves_leading_zero_to_nl_phone(self) -> None:
        result = scrub_text("bel 020 794 6095")
        assert result["text"] == "bel [PHONE]"
        assert result["counts"]["ssn"] == 0

    def test_leaves_failing_check_digit_to_phone(self) -> None:
        for bad in ("943 476 5918", "111 111 1111", "943-476 5919"):
            result = scrub_text(bad, languages=["en"])
            assert result["counts"]["ssn"] == 0, bad
            assert result["text"] == "[PHONE]", bad

    def test_leaves_check_digit_ten_unmasked_as_nhs(self) -> None:
        result = scrub_text("123 456 7890", languages=["en"])
        assert result["counts"]["ssn"] == 0

    def test_leaves_nanp_with_country_code_to_phone(self) -> None:
        for value in ("1-943-476-5919", "1 943 476 5919"):
            result = scrub_text(value, languages=["en"])
            assert result["text"] == "[PHONE]", value
            assert result["counts"]["ssn"] == 0, value

    def test_ignores_compact(self) -> None:
        result = scrub_text("ts 9434765919", languages=["en"])
        assert result["text"] == "ts 9434765919"

    def test_disabled_without_en(self) -> None:
        result = scrub_text("NHS 943 476 5919", languages=["nl"])
        assert result["counts"]["ssn"] == 0


class TestNino:
    def test_masks_compact_spaced_and_lowercase(self) -> None:
        for value in (
            "AB123456C",
            "AB 12 34 56 C",
            "ab 12 34 56 d",
            "jg103759a",
            "AB 12 34 56",
            "AB 123456 C",
            "AB123456 C",
            "AB 12 34 56C",
            "AB\xa012\xa034\xa056\xa0C",
        ):
            result = scrub_text(f"NINO {value} on file", languages=["en"])
            assert result["text"] == "NINO [SSN] on file", value
            assert result["counts"]["ssn"] == 1

    def test_masks_inside_json_and_csv(self) -> None:
        assert scrub_text('{"ni": "JG103759A"}', languages=["en"])["text"] == (
            '{"ni": "[SSN]"}'
        )
        assert scrub_text("a,JG 10 37 59 A,b", languages=["en"])["text"] == "a,[SSN],b"

    def test_rejects_unissued_prefixes_and_suffixes(self) -> None:
        for bad in (
            "QQ123456C",
            "QQ 12 34 56 C",
            "GB123456A",
            "ZZ 12 34 56 A",
            "DA123456A",
            "AO123456A",
            "AB123456E",
        ):
            result = scrub_text(f"ref {bad}", languages=["en"])
            assert result["text"] == f"ref {bad}", bad

    def test_rejects_every_unissued_prefix_letter_and_pair(self) -> None:
        bad = [f"{c}A" for c in "DFIQUV"] + [f"A{c}" for c in "DFIOQUV"]
        bad += ["BG", "GB", "KN", "NK", "NT", "TN", "ZZ"]
        for prefix in bad:
            value = f"{prefix}123456A"
            assert scrub_text(value, languages=["en"])["text"] == value, prefix

    def test_masks_thin_and_narrow_nbsp_and_glued_prefix(self) -> None:
        for value in (
            "AB\u200912\u200934\u200956\u2009C",
            "AB\u202f12\u202f34\u202f56",
            "AB12 34 56 C",
        ):
            assert scrub_text(value, languages=["en"])["text"] == "[SSN]", value

    def test_ignores_suffixless_forms_other_than_upper_spaced(self) -> None:
        for value in (
            "AB123456",
            "AB 123456",
            "ab 12 34 56",
            "meet at 10 15 20",
            "rose by 100000 a year",
            "at 123456 b",
        ):
            result = scrub_text(f"ref {value}", languages=["en"])
            assert result["text"] == f"ref {value}", value

    def test_ignores_glued_tokens_base64_and_order_refs(self) -> None:
        for value in (
            "xAB123456C",
            "AB123456Cx",
            "sku_AB123456C",
            "ORD-AB123456C",
            "AB123456C-2",
            "aGVsbG8AB123456Cd29ybGQ=",
            "AB123456C=",
        ):
            result = scrub_text(f"ref {value}", languages=["en"])
            assert result["text"] == f"ref {value}", value

    def test_masks_url_path_segments(self) -> None:
        for text, expected in (
            ("GET /api/claimants/AB123456C HTTP/1.1", "GET /api/claimants/[SSN] HTTP/1.1"),
            ("https://x.gov.uk/ni/AB123456C", "https://x.gov.uk/ni/[SSN]"),
            ("NINO:AB123456C/2", "NINO:[SSN]/2"),
        ):
            assert scrub_text(text, languages=["en"])["text"] == expected, text

    def test_masks_spaced_numbers_glued_to_punctuation(self) -> None:
        assert scrub_text("NINO AB 12 34 56 C/JG 10 37 59 A", languages=["en"])["text"] == (
            "NINO [SSN]/[SSN]"
        )
        assert scrub_text("AB 12 34 56 C-2024", languages=["en"])["text"] == "[SSN]-2024"

    def test_suffixless_hit_does_not_head_a_longer_digit_run(self) -> None:
        assert scrub_text("AB 12 34 56 78", languages=["en"])["text"] == "AB 12 34 56 78"
        assert scrub_text("AB 12 34 56 C 7 days", languages=["en"])["text"] == (
            "[SSN] 7 days"
        )

    def test_leaves_following_word_out(self) -> None:
        result = scrub_text("AB 12 34 56 Cat", languages=["en"])
        assert result["text"] == "[SSN] Cat"
        assert scrub_text("nino=AB123456C", languages=["en"])["text"] == "nino=[SSN]"

    def test_disabled_without_en(self) -> None:
        result = scrub_text("NINO AB123456C", languages=["nl"])
        assert result["counts"]["ssn"] == 0


class TestGbVat:
    @pytest.mark.parametrize(
        "value",
        [
            "GB123456782",
            "GB 123 4567 82",
            "XI123456782",
            "GB123456727",
            "GB123456740",
            "GB099999948",
            "GB123456782001",
            "GB 123 4567 82 001",
            "GB 001 7891 92 882",
        ],
    )
    def test_masks_valid_number(self, value: str) -> None:
        result = scrub_text(f"VAT {value} on file", languages=["en"])
        assert result["text"] == "VAT [VAT_ID] on file"
        assert result["counts"]["vat_id"] == 1

    @pytest.mark.parametrize(
        "value",
        [
            "GB123456783",
            "GB099999990",
            "GB802311781",
            "gb123456782",
            "xGB123456782",
            "GB123456782x",
            "GB1234567820",
        ],
    )
    def test_rejects_invalid_number(self, value: str) -> None:
        result = scrub_text(value, languages=["en"])
        assert result["text"] == value
        assert result["counts"]["vat_id"] == 0

    def test_disabled_without_en(self) -> None:
        result = scrub_text("GB123456782", languages=["nl", "de"])
        assert result["text"] == "GB123456782"
        assert result["counts"]["vat_id"] == 0

    def test_masks_in_json_and_csv(self) -> None:
        result = scrub_text('{"vat":"GB123456782"}', languages=["en"])
        assert result["text"] == '{"vat":"[VAT_ID]"}'
        result = scrub_text("vendor,GB 123 4567 82,active", languages=["en"])
        assert result["text"] == "vendor,[VAT_ID],active"

    def test_runs_before_bare_nine_digit_ids(self) -> None:
        result = scrub_text("VAT GB 123456782", languages=["en", "nl", "de"])
        assert result["text"] == "VAT [VAT_ID]"
        assert result["counts"]["vat_id"] == 1
        assert result["counts"]["ssn"] == 0
        assert result["counts"]["bsn"] == 0


class TestTaxId:
    def test_masks_valid_idnr(self) -> None:
        result = scrub_text("IdNr 36574261809 gespeichert", languages=["de"])
        assert result["text"] == "IdNr [TAX_ID] gespeichert"
        assert result["counts"]["tax_id"] == 1

    def test_rejects_bad_checksum(self) -> None:
        result = scrub_text("IdNr 36574261890", languages=["de"])
        assert result["counts"]["tax_id"] == 0

    def test_rejects_leading_zero(self) -> None:
        result = scrub_text("IdNr 01234567897", languages=["de"])
        assert result["counts"]["tax_id"] == 0

    def test_disabled_without_de(self) -> None:
        result = scrub_text("IdNr 36574261809", languages=["en"])
        assert result["text"] == "IdNr 36574261809"
        assert result["counts"]["tax_id"] == 0


class TestPhone:
    def test_nl_spaced_dash_after_area_code(self) -> None:
        for value in ["06 - 12 34 56 78", "020 - 123 45 67", "0513 \u2013 123 456"]:
            result = scrub_text(f"bel {value} graag", languages=["nl"])
            assert result["text"] == "bel [PHONE] graag", value

    def test_masks_e164(self) -> None:
        result = scrub_text("call +31 6 12345678 today")
        assert result["text"] == "call [PHONE] today"
        assert result["counts"]["phone"] == 1

    def test_masks_compact_international(self) -> None:
        result = scrub_text("uk +442079460958.")
        assert result["text"] == "uk [PHONE]."

    def test_masks_00_prefix(self) -> None:
        result = scrub_text("call 0031612345678 now")
        assert result["text"] == "call [PHONE] now"

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("?phone=%2B31612345678&ref=abc123", "?phone=[PHONE]&ref=abc123"),
            ("?phone=%2b31%206%2012345678", "?phone=[PHONE]"),
            ("?phone=%2B31+6+12345678&ref=a1", "?phone=[PHONE]&ref=a1"),
            ("?phone=%2B44%20%280%2920%207946%200958", "?phone=[PHONE]"),
            ("?next=%2Fa%3Ftel%3D%2B31612345678%26x%3D1", "?next=%2Fa%3Ftel%3D[PHONE]%26x%3D1"),
            ("?phone=0031%206%2012345678", "?phone=[PHONE]"),
            ("?phone=0031+6+12345678", "?phone=[PHONE]"),
            ("tel:+31%206%2012345678", "tel:[PHONE]"),
            ("?text=Bel%20+31612345678%20graag", "?text=Bel%20[PHONE]%20graag"),
        ],
    )
    def test_masks_percent_encoded_international(self, text: str, expected: str) -> None:
        result = scrub_text(text, languages=["en"])
        assert result["text"] == expected
        assert result["counts"]["phone"] == 1

    @pytest.mark.parametrize(
        "text",
        [
            "?at=2026-03-01T10%3A00%3A00%2B01%3A00",
            "?at=2026-03-01T10:00:00%2B0100&page=12345678",
            "?sum=1%2B12345678",
            "?q=c%2B%2B%2017",
            "?q=%2B31%20612",
        ],
    )
    def test_leaves_encoded_plus_without_a_number(self, text: str) -> None:
        assert scrub_text(text, languages=["en"])["text"] == text

    def test_masks_dutch_national(self) -> None:
        result = scrub_text("reach 06 12345678 or 0612345678")
        assert result["text"] == "reach [PHONE] or [PHONE]"
        assert result["counts"]["phone"] == 2

    def test_masks_nanp(self) -> None:
        result = scrub_text("(415) 555-0132 / 415-555-0132 / 415.555.0132")
        assert result["text"] == "[PHONE] / [PHONE] / [PHONE]"
        assert result["counts"]["phone"] == 3

    def test_masks_german_national(self) -> None:
        result = scrub_text("ruf 030 12345678 oder 0151 23456789", languages=["de"])
        assert result["text"] == "ruf [PHONE] oder [PHONE]"
        assert result["counts"]["phone"] == 2

    def test_ignores_year(self) -> None:
        result = scrub_text("in 2024 we shipped 500 units")
        assert result["found"] is False

    def test_ignores_ip_as_phone(self) -> None:
        result = scrub_text("host at 192.168.0.1 responds")
        assert result["counts"]["phone"] == 0
        assert result["counts"]["ip"] == 1
        assert result["text"] == "host at [IP] responds"

    def test_en_pack_skips_dutch_national(self) -> None:
        result = scrub_text("reach 0612345678", languages=["en"])
        assert result["counts"]["phone"] == 0

    def test_nl_pack_skips_nanp(self) -> None:
        result = scrub_text("call 415-555-0132", languages=["nl"])
        assert result["counts"]["phone"] == 0

    def test_de_pack_skips_nanp_and_nl(self) -> None:
        assert scrub_text("call 415-555-0132", languages=["de"])["counts"]["phone"] == 0
        assert scrub_text("reach 0612345678", languages=["de"])["counts"]["phone"] == 0

    def test_en_pack_skips_german_national(self) -> None:
        result = scrub_text("ruf 03012345678", languages=["en"])
        assert result["counts"]["phone"] == 0


class TestIp:
    def test_masks_ipv4(self) -> None:
        result = scrub_text("client 203.0.113.42 connected")
        assert result["text"] == "client [IP] connected"
        assert result["counts"]["ip"] == 1

    def test_masks_private_ipv4(self) -> None:
        result = scrub_text("bind 10.0.0.1 and 192.168.1.1")
        assert result["text"] == "bind [IP] and [IP]"
        assert result["counts"]["ip"] == 2

    def test_rejects_octet_out_of_range(self) -> None:
        result = scrub_text("bad 999.1.1.1 address")
        assert result["counts"]["ip"] == 0

    def test_masks_ipv6_full(self) -> None:
        result = scrub_text("peer 2001:0db8:85a3:0000:0000:8a2e:0370:7334 ok")
        assert result["text"] == "peer [IP] ok"
        assert result["counts"]["ip"] == 1

    def test_masks_ipv6_compressed(self) -> None:
        result = scrub_text("loopback ::1 and docs 2001:db8::1")
        assert result["text"] == "loopback [IP] and docs [IP]"
        assert result["counts"]["ip"] == 2

    def test_ignores_time_like_colons(self) -> None:
        result = scrub_text("meeting at 10:30 tomorrow")
        assert result["counts"]["ip"] == 0


class TestMac:
    def test_masks_colon_form(self) -> None:
        result = scrub_text("sta aa:bb:cc:dd:ee:ff associated")
        assert result["text"] == "sta [MAC] associated"
        assert result["counts"]["mac"] == 1

    def test_masks_dash_form(self) -> None:
        result = scrub_text("nic AA-BB-CC-DD-EE-FF up")
        assert result["text"] == "nic [MAC] up"
        assert result["counts"]["mac"] == 1

    def test_masks_cisco_dotted(self) -> None:
        result = scrub_text("host aabb.ccdd.eeff online")
        assert result["text"] == "host [MAC] online"
        assert result["counts"]["mac"] == 1

    def test_does_not_eat_ipv6(self) -> None:
        result = scrub_text("peer 2001:db8::1 ok")
        assert result["counts"]["mac"] == 0
        assert result["counts"]["ip"] == 1


class TestImei:
    def test_masks_hyphen_grouped(self) -> None:
        result = scrub_text("device 49-015420-323751-8 registered")
        assert result["text"] == "device [IMEI] registered"
        assert result["counts"]["imei"] == 1

    def test_masks_space_grouped(self) -> None:
        result = scrub_text("imei 49 015420 323751 8 ok")
        assert result["text"] == "imei [IMEI] ok"
        assert result["counts"]["imei"] == 1

    def test_masks_8_6_1(self) -> None:
        result = scrub_text("tac 49015420-323751-8 listed")
        assert result["text"] == "tac [IMEI] listed"
        assert result["counts"]["imei"] == 1

    def test_rejects_bad_luhn(self) -> None:
        result = scrub_text("device 49-015420-323751-9 registered")
        assert result["counts"]["imei"] == 0

    def test_compact_stays_under_credit_card(self) -> None:
        """Bare 15-digit Luhn collides with Amex; credit_card owns compact form."""
        result = scrub_text("amex 378282246310005 charged")
        assert result["counts"]["credit_card"] == 1
        assert result["counts"]["imei"] == 0


class TestLocation:
    def test_masks_amsterdam_coords(self) -> None:
        result = scrub_text("pin 52.3676, 4.9041 downtown")
        assert result["text"] == "pin [LOCATION] downtown"
        assert result["counts"]["location"] == 1

    def test_masks_negative_lon(self) -> None:
        result = scrub_text("at 40.7128, -74.0060 now")
        assert result["text"] == "at [LOCATION] now"
        assert result["counts"]["location"] == 1

    def test_rejects_out_of_range(self) -> None:
        result = scrub_text("bad 91.0000, 4.9041 coords")
        assert result["counts"]["location"] == 0

    def test_ignores_short_decimals(self) -> None:
        result = scrub_text("versions 1.0, 2.0 shipped")
        assert result["counts"]["location"] == 0

    def test_masks_the_first_valid_pair_not_the_leftmost(self) -> None:
        """A rejected pair must not hand the scan an overlapping window.

        ``0.5741, -0.9633`` is the leftmost match but both components are
        within 1.0, so it is open ocean / an embedding vector. The scan
        resumes after the rejected match, so the overlapping window
        ``-0.9633,-37.45816`` is never considered and ``-37.45816,41.605875``
        is masked.
        """
        result = scrub_text("scale 0.5741, -0.9633,-37.45816,41.605875")
        assert result["text"] == "scale 0.5741, -0.9633,[LOCATION]"
        assert result["counts"]["location"] == 1


class TestNlPostcode:
    def test_masks_spaced(self) -> None:
        result = scrub_text("woonachtig te 1012 AB Amsterdam", languages=["nl"])
        assert result["text"] == "woonachtig te [ADDRESS] Amsterdam"
        assert result["counts"]["address"] == 1

    def test_masks_compact(self) -> None:
        result = scrub_text("postcode 2511VA", languages=["nl"])
        assert result["text"] == "postcode [ADDRESS]"
        assert result["counts"]["address"] == 1

    def test_ignores_lowercase_letters(self) -> None:
        """Uppercase letters only — avoids year/word false positives."""
        result = scrub_text("in 2024 we shipped; ssn 078-05-1120 on file", languages=["nl"])
        assert result["counts"]["address"] == 0
        assert "2024 we" in result["text"]
        assert "1120 on" in result["text"]

    def test_rejects_sa_sd_ss(self) -> None:
        for letters in ("SA", "SD", "SS"):
            result = scrub_text(f"code 1234 {letters}", languages=["nl"])
            assert result["counts"]["address"] == 0, letters

    def test_disabled_without_nl(self) -> None:
        result = scrub_text("woonachtig te 1012 AB Amsterdam", languages=["en"])
        assert result["text"] == "woonachtig te 1012 AB Amsterdam"
        assert result["counts"]["address"] == 0


class TestUkPostcode:
    @pytest.mark.parametrize(
        "value",
        [
            "M1 1AE",  # A9
            "B33 8TH",  # A99
            "W1A 0AX",  # A9A
            "SW1A 1AA",  # AA9A
            "NW1 6XE",  # AA9
            "GU30 7RS",  # AA99
            "E1W 1AA",  # AA9A
            "JE2 3AA",  # Channel Islands
            "GY1 1AA",
            "ZE1 0AA",  # Shetland
            "NR1 3PS",
            "EC1A 1BB",
        ],
    )
    def test_masks_every_outward_shape(self, value: str) -> None:
        result = scrub_text(f"postcode {value}", languages=["en"])
        assert result["text"] == "postcode [ADDRESS]"
        assert result["counts"]["address"] == 1

    def test_masks_the_non_geographic_outward_code(self) -> None:
        result = scrub_text("GIR 0AA", languages=["en"])
        assert result["text"] == "[ADDRESS]"
        assert result["counts"]["address"] == 1

    def test_masks_across_whitespace_runs(self) -> None:
        for separator in (" ", "  ", "\t", "\u00a0", "\u202f"):
            value = f"postcode NW1{separator}6XE"
            result = scrub_text(value, languages=["en"])
            assert result["text"] == "postcode [ADDRESS]", repr(separator)
            assert result["counts"]["address"] == 1, repr(separator)

    def test_masks_postcode_after_a_street_address(self) -> None:
        result = scrub_text(
            "Ship to 221B Baker Street, London NW1 6XE", languages=["en"]
        )
        assert result["text"] == "Ship to [ADDRESS], London [ADDRESS]"
        assert result["counts"]["address"] == 2

    def test_masks_inside_json(self) -> None:
        result = scrub_text(
            '{"postcode": "EC1A 1BB", "city": "London"}', languages=["en"]
        )
        assert result["text"] == '{"postcode": "[ADDRESS]", "city": "London"}'

    def test_masks_inside_csv(self) -> None:
        result = scrub_text("id,SW1A 1AA,2024-01-15,active", languages=["en"])
        assert result["text"] == "id,[ADDRESS],2024-01-15,active"

    @pytest.mark.parametrize(
        "value",
        [
            "_NW1 6XE",
            "NW1 6XE_",
            "__NW1 6XE__",
            "\u00e9NW1 6XE",
            "NW1 6XE\u00e9",
            "\u0416NW1 6XE",
            "NW1 6XE\u0663",
        ],
    )
    def test_masks_when_the_neighbour_is_not_ascii_alphanumeric(
        self, value: str
    ) -> None:
        """Boundary is ``(?<![A-Za-z0-9])``, not ``\\b``, in every backend."""
        result = scrub_text(value, languages=["en"])
        assert result["counts"]["address"] == 1, value
        assert "[ADDRESS]" in result["text"], value

    @pytest.mark.parametrize("value", ["A4 2PK", "PS5 1TB", "A1 2PK"])
    def test_rejects_areas_that_do_not_exist(self, value: str) -> None:
        result = scrub_text(f"part {value} in stock", languages=["en"])
        assert result["counts"]["address"] == 0, value
        assert value in result["text"]

    @pytest.mark.parametrize(
        "value",
        [
            "AB12C 3DE",
            "M12C 3DE",
            "LA23J 2DX",
            "SW123 4AB",
        ],
    )
    def test_rejects_outward_shapes_that_do_not_exist(self, value: str) -> None:
        result = scrub_text(f"order {value} shipped", languages=["en"])
        assert result["counts"]["address"] == 0, value

    @pytest.mark.parametrize(
        "value",
        [
            "NW16XE",
            "nw1 6xe",
            "XNW1 6XE",
            "1NW1 6XE",
            "NW1 6XEa",
        ],
    )
    def test_ignores_out_of_scope_shapes(self, value: str) -> None:
        result = scrub_text(f"ref {value} end", languages=["en"])
        assert result["counts"]["address"] == 0, value

    def test_disabled_without_en(self) -> None:
        result = scrub_text("postcode NW1 6XE", languages=["nl"])
        assert result["text"] == "postcode NW1 6XE"
        assert result["counts"]["address"] == 0


class TestStreetAddress:
    @pytest.mark.parametrize(
        ("text", "lang", "expected"),
        [
            ("woont op Kerkstraat 12, 1234 AB Amsterdam", "nl", "woont op [ADDRESS], [ADDRESS] Amsterdam"),
            ("adres: Van Baerlestraat 12-3.", "nl", "adres: [ADDRESS]."),
            ("Sint-Jansstraat 4a", "nl", "[ADDRESS]"),
            ("ship to 221B Baker Street, London", "en", "ship to [ADDRESS], London"),
            ("1600 Pennsylvania Avenue NW", "en", "[ADDRESS] NW"),
            ("at 10 Downing St. today", "en", "at [ADDRESS] today"),
            ("12 Baker Street Station", "en", "[ADDRESS] Station"),
            ("Hauptstraße 5a, 10115 Berlin", "de", "[ADDRESS], 10115 Berlin"),
            ("Kölner Str. 5", "de", "[ADDRESS]"),
            ("Frankfurter Allee 12", "de", "[ADDRESS]"),
            ("Johann-Sebastian-Bach-Straße 5", "de", "[ADDRESS]"),
            ("Kaiser-Wilhelm-Platz 3", "de", "[ADDRESS]"),
            ("Hauptstr.5, Berlin", "de", "[ADDRESS], Berlin"),
            ("Kerkstraat  12", "nl", "[ADDRESS]"),
            ("Kerkstraat\t12", "nl", "[ADDRESS]"),
            ("Kerkstraat\u202f12", "nl", "[ADDRESS]"),
            ("Kerkstraat 12bis", "nl", "[ADDRESS]"),
            ("ship to 221-223 Baker Street", "en", "ship to [ADDRESS]"),
            ("Berliner\u00a0Straße 17", "de", "[ADDRESS]"),
            ("Berliner  Straße 17", "de", "[ADDRESS]"),
            ("Der Hauptstraße 5", "de", "Der [ADDRESS]"),
            ("Nieuwmarkt 4", "nl", "[ADDRESS]"),
            ("Binnenhof 1", "nl", "[ADDRESS]"),
            ("Jaagpad 3", "nl", "[ADDRESS]"),
            ("Reichpietschufer 60", "de", "[ADDRESS]"),
            ("Grote Markt 1", "nl", "[ADDRESS]"),
            ("Oude Gracht 12", "nl", "[ADDRESS]"),
            ("Laan van Meerdervoort 52", "nl", "[ADDRESS]"),
            ("Laan van Nieuw Oost-Indië 5", "nl", "[ADDRESS]"),
            ("Hohenzollernring 12", "de", "[ADDRESS]"),
            ("Kerkstraat nr. 12", "nl", "[ADDRESS]"),
            ("Kerkstr. 12", "nl", "[ADDRESS]"),
            ("Hauptstraße Nr. 5", "de", "[ADDRESS]"),
            ("123 Main Dr", "en", "[ADDRESS]"),
            ("5 Elm Ct.", "en", "[ADDRESS]"),
            ("12 Park Row", "en", "[ADDRESS]"),
            ("lives at 221B Baker Street.", "en", "lives at [ADDRESS]."),
            ("Birkhahnstraße, 676", "de", "[ADDRESS]"),
            ("Adresse: Kerkstraat, 12", "nl", "Adresse: [ADDRESS]"),
            ("518, Hollywater Road, Liphook", "en", "[ADDRESS], Liphook"),
            ("474, Lexington Drive, Colorado Springs", "en", "[ADDRESS], Colorado Springs"),
            ("Kerkstraat,\u00a012", "nl", "[ADDRESS]"),
            ("Kerkstraat,  12", "nl", "[ADDRESS]"),
            ("Hauptstr., 12", "de", "[ADDRESS]"),
            ("Berliner Straße, 17", "de", "[ADDRESS]"),
            ("Laan van Meerdervoort, 52", "nl", "[ADDRESS]"),
            ("Kerkstraat, nr. 12", "nl", "[ADDRESS]"),
            ("221B, Baker Street", "en", "[ADDRESS]"),
        ],
    )
    def test_masks_street_and_house_number(self, text: str, lang: str, expected: str) -> None:
        result = scrub_text(text, languages=[lang])
        assert result["text"] == expected
        assert result["counts"]["address"] == expected.count("[ADDRESS]")

    @pytest.mark.parametrize(
        ("text", "lang", "expected"),
        [
            ("Chapter 12, Main Street", "en", "Chapter [ADDRESS]"),
            ("Sections 3, Park Lane and 4", "en", "Sections [ADDRESS] and 4"),
            ("Kerkstraat, 2024", "nl", "[ADDRESS]"),
        ],
    )
    def test_comma_form_over_masks_like_the_comma_less_form(
        self, text: str, lang: str, expected: str
    ) -> None:
        """A street word plus a number is masked whichever separator joins them.

        Rejecting a year here would have to reject ``Kerkstraat 2024`` too,
        which leaks four-digit house numbers. Recall comes first.
        """
        assert scrub_text(text.replace(",", ""), languages=[lang])["counts"]["address"] == 1
        assert scrub_text(text, languages=[lang])["text"] == expected

    def test_csv_comma_is_a_field_separator(self) -> None:
        """A comma needs a space behind it, so CSV columns are not house numbers.

        Without the space rule, a bare street name in one column takes the next
        column's date as its number (``id,Kerkstraat,2024-01-15`` ->
        ``id,[ADDRESS]-15``), which the ``street_name`` clean samples forbid.
        """
        csv = "id,Kerkstraat,2024-01-15,active"
        assert scrub_text(csv, languages=["nl"])["text"] == csv
        assert scrub_text("Kerkstraat, 12", languages=["nl"])["counts"]["address"] == 1

    @pytest.mark.parametrize(
        ("text", "lang"),
        [
            ("de Kerkstraat is afgesloten", "nl"),
            ("Mr Baker Street", "en"),
            ("Amsterdam 2024", "nl"),
            ("Hier Platz 5", "de"),
            ("Wieder Platz 2 für Bayern", "de"),
            ("Der Weg 3 ist frei", "de"),
            ("Oder Ring 3", "de"),
            ("The Park 12 tickets", "nl"),
            ("Theme Park 2 opens", "nl"),
            ("Safe Haven 3 is out", "nl"),
            ("took 12 Main Streetcar", "en"),
            ("Auf Platz 3 landete", "de"),
            ("Spring 2024", "de"),
            ("3 new road maps", "en"),
            ("Foo, 12", "nl"),
            ("Foo, 12", "de"),
            ("12, Foo", "en"),
            ("de Kerkstraat, afgesloten", "nl"),
            ("Kerkstraat,12", "nl"),
            ("Birkhahnstraße,676", "de"),
            ("id,518,Hollywater Road,x", "en"),
        ],
    )
    def test_ignores_bare_names_and_lookalikes(self, text: str, lang: str) -> None:
        result = scrub_text(text, languages=[lang])
        assert result["text"] == text
        assert result["counts"]["address"] == 0

    def test_gated_by_language_pack(self) -> None:
        assert scrub_text("Kerkstraat 12", languages=["en"])["counts"]["address"] == 0
        assert scrub_text("12 Baker Street", languages=["nl"])["counts"]["address"] == 0
        assert scrub_text("Hauptstraße 5", languages=["en", "nl"])["counts"]["address"] == 0

    def test_long_capitalized_run_is_linear(self) -> None:
        text = "Aaaa " * 50_000 + "a" * 100_000
        started = time.perf_counter()
        scrub_text(text, languages=["en", "nl", "de"])
        assert time.perf_counter() - started < 5


class TestDob:
    def test_masks_date_after_en_label_keeps_label(self) -> None:
        result = scrub_text("Employee: Fatima Bouzid\nDOB: 1990-04-23")
        assert result["text"] == "Employee: Fatima Bouzid\nDOB: [DATE_OF_BIRTH]"
        assert result["counts"]["date_of_birth"] == 1

    def test_masks_nl_example_from_issue(self) -> None:
        result = scrub_text("Paspoort NWR5L3J81, geboren 14-07-1988 te Utrecht", languages=["nl"])
        assert result["text"] == "Paspoort [PASSPORT], geboren [DATE_OF_BIRTH] te Utrecht"
        assert result["counts"]["date_of_birth"] == 1

    def test_masks_every_label_form(self) -> None:
        cases = [
            ("D.O.B. 31/12/1999", ["en"]),
            ("date of birth: 23 April 1990", ["en"]),
            ("Birth date | 04/23/1990", ["en"]),
            ("born on April 23, 1990", ["en"]),
            ("born 23rd of April 1990", ["en"]),
            ('{"date_of_birth": "1990-04-23"}', ["en"]),
            ("birthDate=1990-4-3", ["en"]),
            ("patient_dob: 23-4-90", ["en"]),
            ("geboren op 14 juli 1988", ["nl"]),
            ("Geboortedatum: 14.07.1988", ["nl"]),
            ("geb. 14-7-1988", ["nl"]),
            ("geboren am 23. März 1990", ["de"]),
            ("Geburtsdatum: 23.04.1990", ["de"]),
            ("geb. 23. Apr. 1990", ["de"]),
        ]
        for text, languages in cases:
            result = scrub_text(text, languages=languages)
            assert result["counts"]["date_of_birth"] == 1, text
            assert not any(ch.isdigit() for ch in result["text"]), (text, result["text"])

    def test_leaves_unlabelled_and_far_dates(self) -> None:
        for text in [
            "invoice date 14-07-1988",
            "reborn 14-07-1988",
            "DOB unknown, born in 1990",
            "Date of birth\n1990-04-23",
            "geboren in Utrecht op 14-07-1988",
            "DOB: island 1990",
        ]:
            assert scrub_text(text, languages=["en", "nl", "de"])["text"] == text

    def test_rejects_impossible_dates(self) -> None:
        for text in ["DOB 13-13-1999", "DOB 1990-13-01", "DOB 32 April 1990", "DOB 0/5/1990"]:
            assert scrub_text(text, languages=["en"])["counts"]["date_of_birth"] == 0, text

    def test_labels_follow_the_language_pack(self) -> None:
        assert scrub_text("geboren 14-07-1988", languages=["en"])["counts"]["date_of_birth"] == 0
        assert scrub_text("DOB 1990-04-23", languages=["nl"])["counts"]["date_of_birth"] == 0
        assert scrub_text("geboren am 14.07.1988", languages=["de"])["counts"]["date_of_birth"] == 1

    def test_leaves_rijksregisternummer_to_its_detector(self) -> None:
        result = scrub_text("geboren 85.07.30-033.28 geboren 85.07.30 033.28", languages=["nl"])
        assert result["text"] == "geboren [BSN] geboren [BSN]"
        assert result["counts"]["date_of_birth"] == 0

    def test_masks_more_labels_and_date_forms(self) -> None:
        cases = [
            ("Date Of  Birth: 14/07/1988", ["en"]),
            ("geb.datum 14-07-1988", ["nl"]),
            ("Geb.-Datum: 14.07.1988", ["de"]),
            ("DOB: 23-Apr-1990", ["en"]),
            ("DOB 23-apr-90", ["en"]),
            ("DOB 1990-Apr-23", ["en"]),
            ("DOB 19900423", ["en"]),
            ("geboortedatum 14071988", ["nl"]),
            ("born May 5 '88", ["en"]),
            ("DOB 23 04 1990", ["en"]),
            ("geb. 23. 04. 1990", ["de"]),
            ("DOB 23\u201304\u20131990", ["en"]),
            ("DOB\u202f14\u00a0Jul\u20091988", ["en"]),
            ("GEBOREN OP 1 MÄRZ 1990", ["nl", "de"]),
            ("date of birth is 12 March 1985", ["en"]),
            ("Born on: March 12, 1985", ["en"]),
            ("geboortedatum is 12 maart 1985", ["nl"]),
            ("Geburtsdatum ist 12.03.1985", ["de"]),
        ]
        for text, languages in cases:
            result = scrub_text(text, languages=languages)
            assert result["counts"]["date_of_birth"] == 1, text
            assert not any(ch.isdigit() for ch in result["text"]), (text, result["text"])

    def test_rejected_date_does_not_hide_the_next(self) -> None:
        result = scrub_text("DOB 13-13-1999 DOB 12-12-1999", languages=["en"])
        assert result["text"] == "DOB 13-13-1999 DOB [DATE_OF_BIRTH]"

    def test_gap_between_label_and_date_is_at_most_24(self) -> None:
        assert scrub_text("DOB" + " " * 24 + "14-07-1988", languages=["en"])["counts"]["date_of_birth"] == 1
        text = "DOB" + " " * 25 + "14-07-1988"
        assert scrub_text(text, languages=["en"])["text"] == text

    def test_compact_date_must_be_a_valid_date(self) -> None:
        for text in ["dob 12345678", "dob 19901323"]:
            assert scrub_text(text, languages=["en"])["counts"]["date_of_birth"] == 0, text

    def test_date_followed_by_more_digits_is_left(self) -> None:
        for text in ["DOB 14-07-1988-5", "DOB 14-07-19885", "DOB 14-07-1988\u20135"]:
            assert scrub_text(text, languages=["en"])["counts"]["date_of_birth"] == 0, text

    def test_markup_and_quotes_between_label_and_date(self) -> None:
        cases = [
            ("**Date of Birth:** 23 April 1990", "**Date of Birth:** [DATE_OF_BIRTH]"),
            ("- **DOB**: 1990-04-23", "- **DOB**: [DATE_OF_BIRTH]"),
            ("dob: \u201c1990-04-23\u201d", "dob: \u201c[DATE_OF_BIRTH]\u201d"),
            ("DOB: `1990-04-23`", "DOB: `[DATE_OF_BIRTH]`"),
            ("<dob>1990-04-23</dob>", "<dob>[DATE_OF_BIRTH]</dob>"),
            ('{\\"dob\\":\\"1990-04-23\\"}', '{\\"dob\\":\\"[DATE_OF_BIRTH]\\"}'),
        ]
        for text, want in cases:
            assert scrub_text(text, languages=["en"])["text"] == want, text

    def test_abbreviated_label_with_preposition_and_quoted_short_year(self) -> None:
        assert scrub_text("geb. am 23.04.1990", languages=["de"])["text"] == "geb. am [DATE_OF_BIRTH]"
        assert scrub_text("geb. op 14-07-1988", languages=["nl"])["text"] == "geb. op [DATE_OF_BIRTH]"
        assert scrub_text("geb. 14-7-'88, DOB 4/23/'90", languages=["nl", "en"])["counts"]["date_of_birth"] == 2

    def test_markdown_emphasis_and_html_tags_between_label_and_date(self) -> None:
        cases = [
            ("_DOB_: 1990-04-23 __Date of birth:__ 23 April 1990", ["en"], "_DOB_: [DATE_OF_BIRTH] __Date of birth:__ [DATE_OF_BIRTH]"),
            ("<b>DOB:</b> 1990-04-23 <td>DOB</td><td>23/04/1990</td>", ["en"], "<b>DOB:</b> [DATE_OF_BIRTH] <td>DOB</td><td>[DATE_OF_BIRTH]</td>"),
            ("<dt>Date of birth</dt><dd>1990-04-23</dd>", ["en"], "<dt>Date of birth</dt><dd>[DATE_OF_BIRTH]</dd>"),
            ("Patient: Max Müller, Geb. Datum: 14.07.1988", ["de"], "Patient: Max Müller, Geb. Datum: [DATE_OF_BIRTH]"),
            ("DOB 14 07 88 DOB 1990 04 23", ["en"], "DOB [DATE_OF_BIRTH] DOB [DATE_OF_BIRTH]"),
        ]
        for text, languages, want in cases:
            assert scrub_text(text, languages=languages)["text"] == want, text

    def test_json_key_is_not_a_label(self) -> None:
        payload = {"dob": "1990-04-23", "note": "DOB: 1990-04-23"}
        assert scrub_payload(payload, languages=["en"])["payload"] == {
            "dob": "1990-04-23",
            "note": "DOB: [DATE_OF_BIRTH]",
        }

    def test_dotless_and_dotted_i_do_not_match_i(self) -> None:
        text = "Date of bırth: 14-07-1988; BİRTH DATE 14-07-1988; born 5 Aprıl 1990"
        assert scrub_text(text, languages=["en"])["text"] == text

    def test_dob_type_can_be_excluded(self) -> None:
        text = "DOB: 1990-04-23"
        result = scrub_text(text, languages=["en"], types=["email"])
        assert result["text"] == text
        assert result["counts"]["date_of_birth"] == 0


class TestNlLicensePlate:
    def test_masks_sidecode_4(self) -> None:
        result = scrub_text("auto X-123-YZ wacht, kenteken AB-12-CD gezien", languages=["nl"])
        assert result["text"] == "auto [LICENSE_PLATE] wacht, kenteken [LICENSE_PLATE] gezien"
        assert result["counts"]["license_plate"] == 2

    def test_masks_sidecode_6(self) -> None:
        result = scrub_text("plaat 12-AB-CD geparkeerd", languages=["nl"])
        assert result["text"] == "plaat [LICENSE_PLATE] geparkeerd"
        assert result["counts"]["license_plate"] == 1

    def test_rejects_sa_sd_ss(self) -> None:
        for plate in ("12-SA-34", "AB-SD-12", "12-SS-AB"):
            result = scrub_text(f"ref {plate}", languages=["nl"])
            assert result["counts"]["license_plate"] == 0, plate

    def test_disabled_without_nl(self) -> None:
        result = scrub_text("kenteken AB-12-CD gezien", languages=["en"])
        assert result["text"] == "kenteken AB-12-CD gezien"
        assert result["counts"]["license_plate"] == 0


class TestMultiple:
    def test_masks_together(self) -> None:
        result = scrub_text("mail ada@example.com or card 4111111111111111")
        assert result["text"] == "mail [EMAIL] or card [CREDIT_CARD]"
        assert result["counts"] == {
            "email": 1,
            "iban": 0,
            "credit_card": 1,
            "bic": 0,
            "mac": 0,
            "imei": 0,
            "ip": 0,
            "location": 0,
            "bsn": 0,
            "ssn": 0,
            "tax_id": 0,
            "vat_id": 0,
            "passport": 0,
            "phone": 0,
            "person": 0,
            "address": 0,
            "license_plate": 0,
            "date_of_birth": 0,
            "secret": 0,
        }

    def test_detector_order_card_not_phone(self) -> None:
        result = scrub_text("card 4111111111111111")
        assert result["text"] == "card [CREDIT_CARD]"
        assert result["counts"]["phone"] == 0
        assert result["counts"]["bsn"] == 0


class TestSecret:
    """Fake keys are built by concatenation so no literal trips push scanners."""

    @pytest.mark.parametrize(
        "key",
        [
            "sk-ant-api03-" + "A1b2" * 10,
            "sk-proj-" + "x9" * 12,
            "ghp_" + "a" * 36,
            "gho_" + "Z" * 40,
            "github_pat_" + "B" * 22,
            "AKIA" + "ABCDEFGHIJ234567",
            "ASIA" + "Q" * 16,
            "xoxb-" + "123456789012-abc",
            "sk_" + "live_" + "4" * 24,
            "rk_" + "test_" + "z" * 16,
            "AIza" + "S" * 35,
            "foro_pat_" + "Ab3" * 15,
            "foro_ort_" + "_-x" * 10,
            "eyJ" + "hbGciOiJI" * 2 + ".eyJ" + "zdWIiOiIx" * 2 + "." + "d" * 43,
        ],
    )
    def test_masks_prefixed_key(self, key: str) -> None:
        result = scrub_text(f"token={key} next")
        assert result["text"] == "token=[SECRET] next"
        assert result["counts"]["secret"] == 1

    def test_masks_bearer_credential_keeps_scheme(self) -> None:
        result = scrub_text("Authorization: Bearer abc123def456ghi789jkl012")
        assert result["text"] == "Authorization: Bearer [SECRET]"
        assert result["counts"]["secret"] == 1

    def test_bearer_any_case_and_padding(self) -> None:
        result = scrub_text("authorization: BEARER AbCdEfGhIjKlMnOpQr==")
        assert result["text"] == "authorization: BEARER [SECRET]"

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("postgres://app:" + "Sup3rS3cret!" + "@db.internal:5432/prod", "postgres://app:[SECRET]@db.internal:5432/prod"),
            ("redis://:" + "p4ssw0rd" + "@cache:6379", "redis://:[SECRET]@cache:6379"),
            ("mysql://app:" + "p@ss:w0rd" + "@db/app", "mysql://app:[SECRET]@db/app"),
            ("see https://user:" + "hunter2" + "@example.com/x", "see https://user:[SECRET]@example.com/x"),
            ("https://x:" + "ghp_" + "a" * 36 + "@github.com", "https://x:[SECRET]@github.com"),
        ],
    )
    def test_masks_url_password_keeps_the_rest(self, text: str, expected: str) -> None:
        result = scrub_text(text)
        assert result["text"] == expected
        assert result["counts"]["secret"] == 1
        assert result["counts"]["email"] == 0

    def test_url_without_password_untouched(self) -> None:
        for text in ["ssh://git@github.com:22/org/repo.git", "https://example.com/a?b=c:d@e"]:
            assert scrub_text(text)["counts"]["secret"] == 0, text

    def test_bearer_prefixed_key_counted_once(self) -> None:
        result = scrub_text("Bearer " + "sk-" + "k" * 30)
        assert result["text"] == "Bearer [SECRET]"
        assert result["counts"]["secret"] == 1

    @pytest.mark.parametrize(
        "text",
        [
            "the bearer responsibilities apply",
            "Bearer abc123",
            "risk-" + "a" * 30,
            "task_" + "live_" + "4" * 24,
            "xsk-" + "a" * 25,
            "AKIA" + "ABCDEFGHIJ2345678",
            "ghp_" + "a" * 35,
            "foro_cl_" + "a" * 30,
            "Tbearer abc123def456ghi789jkl012",
            "Bearer \u212abc123def456ghi789jkl",
        ],
    )
    def test_leaves_lookalikes(self, text: str) -> None:
        result = scrub_text(text)
        assert result["text"] == text
        assert result["counts"]["secret"] == 0

    def test_runs_before_phone_and_ids(self) -> None:
        key = "sk-" + "0612345678" * 3
        result = scrub_text(f"{key} and +31 6 12345678", languages=["en", "nl"])
        assert result["text"] == "[SECRET] and [PHONE]"


class TestSizeCap:
    def test_oversize_fails_closed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import pii_mcp.scrub as scrub_mod

        monkeypatch.setenv("PII_MCP_BACKEND", "python")
        original = scrub_mod.MAX_SCRUB_BYTES
        scrub_mod.MAX_SCRUB_BYTES = 64
        try:
            with pytest.raises(PiiScrubError, match="size cap"):
                scrub_text("x" * 100)
        finally:
            scrub_mod.MAX_SCRUB_BYTES = original

    def test_unknown_language(self) -> None:
        with pytest.raises(ValueError, match="unknown language"):
            scrub_text("hi", languages=["fr"])
