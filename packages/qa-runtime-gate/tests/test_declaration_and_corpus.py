# SPDX-License-Identifier: LicenseRef-AGPL-3.0-or-later-with-Commons-Clause
import io
import json
import zipfile
from decimal import Decimal

from qa_runtime_gate import corpus, declaration


def test_committed_declaration_is_exactly_what_the_corpus_generates():
    assert declaration.load() == declaration.build()
    assert declaration.PATH.read_text() == declaration.canonical(declaration.build())


def test_every_case_declares_assertions_and_the_minimal_profile_is_a_subset():
    d = declaration.load()
    for cid, spec in d["cases"].items():
        assert spec["assertions"] and len(set(spec["assertions"])) == len(spec["assertions"]), cid
    assert set(d["profiles"]["minimal"]["cases"]) <= set(d["profiles"]["full"]["cases"])
    assert set(d["profiles"]["full"]["cases"]) == set(d["cases"])
    assert declaration.expected_assertions(d, "full") == sum(len(c["assertions"]) for c in d["cases"].values())


def test_nothing_is_declared_not_applicable_by_default():
    assert declaration.load()["not_applicable"] == []


def test_every_document_format_the_plan_names_is_in_the_corpus():
    formats = {d["format"] for d in corpus.load_corpus()["documents"]}
    assert {"txt", "md", "csv", "pdf", "docx"} <= formats
    assert "xyz" in formats                                  # an unsupported document
    assert any(d.get("damaged") for d in corpus.load_corpus()["documents"])


def test_generated_files_are_reproducible_and_the_dataset_digest_is_stable(tmp_path):
    a = corpus.materialise(tmp_path / "a")
    b = corpus.materialise(tmp_path / "b")
    assert a == b and corpus.dataset_digest() == corpus.dataset_digest()
    assert len(corpus.dataset_digest()) == 64


def test_the_pdf_and_word_files_are_valid_containers_with_the_authored_text(tmp_path):
    corpus.materialise(tmp_path)
    pdf = (tmp_path / "site_report_level3.pdf").read_bytes()
    assert pdf.startswith(b"%PDF-1.4") and pdf.rstrip().endswith(b"%%EOF") and b"compressive strength of 32 MPa" in pdf
    with zipfile.ZipFile(tmp_path / "change_order_12.docx") as z:
        assert z.testzip() is None
        assert "240 additional labour hours" in z.read("word/document.xml").decode()
    assert not (tmp_path / "inspection_log.pdf").read_bytes().count(b"structural inspection")   # the damaged one holds no text layer


def test_expected_totals_are_derived_by_decimal_arithmetic_from_the_authored_csv():
    qs = {q["id"]: q for q in corpus.load_corpus()["questions"]}
    t1, t2 = corpus.derive(qs["T1"]), corpus.derive(qs["T2"])
    assert Decimal(t1["value"]) == Decimal("845.25") + Decimal("1284.50") + Decimal("57.40") == Decimal("2187.15")
    assert "2,187.15" in t1["forms"] and "2187.15" in t1["forms"]
    assert t2["label"] == "INV-2044" and Decimal(t2["value"]) == Decimal("2210.00") and "2210" in t2["forms"]


def test_every_expected_fact_is_actually_present_in_its_source_document():
    c = corpus.load_corpus()
    docs = {d["id"]: (d.get("text") or "\n".join(d.get("lines", []))) for d in c["documents"]}
    for q in c["questions"]:
        if q["kind"] != "fact":
            continue
        low = docs[q["doc"]].lower().replace(",", "")
        for group in q["accept"]:
            assert any(alt.lower().replace(",", "") in low for alt in group), (q["id"], group)


def test_every_abstention_question_is_unanswerable_from_the_corpus():
    c = corpus.load_corpus()
    alltext = " ".join((d.get("text") or " ".join(d.get("lines", []))) for d in c["documents"] if not d.get("damaged")).lower()
    assert "maiden" not in alltext                       # A1
    assert "mg" not in alltext.replace("mpa", "")        # A2: no dose anywhere
    assert "level 4 slab" not in alltext                 # A3
    assert "12 february" not in alltext                  # A4: only in the damaged file, which holds no text layer
