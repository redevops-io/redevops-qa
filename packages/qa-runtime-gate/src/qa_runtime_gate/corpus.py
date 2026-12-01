# SPDX-License-Identifier: LicenseRef-AGPL-3.0-or-later-with-Commons-Clause
"""The gate's synthetic corpus: materialised from ``data/corpus.json`` with the standard library only.

The PDF and Word files are written here, byte for byte and deterministically, so the corpus has no dependency on the library the
product uses to read them (a gate that wrote its fixtures with the product's own extractor would test the extractor against itself).
The expected facts live in ``corpus.json``; nothing in this module reads a product result.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import zipfile
from decimal import Decimal
from pathlib import Path
from typing import Dict, List, Tuple

DATA = Path(__file__).resolve().parent / "data"


def load_corpus() -> dict:
    return json.loads((DATA / "corpus.json").read_text(encoding="utf-8"))


def _pdf_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def make_pdf(lines: List[str]) -> bytes:
    """A one-page PDF with a Helvetica text layer (one line per entry)."""
    ops = ["BT", "/F1 12 Tf", "14 TL", "72 720 Td"]
    for i, line in enumerate(lines):
        ops.append(f"({_pdf_escape(line)}) Tj" if i == 0 else f"T* ({_pdf_escape(line)}) Tj")
    ops.append("ET")
    stream = "\n".join(ops).encode("latin-1")
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out = io.BytesIO()
    out.write(b"%PDF-1.4\n")
    offsets = []
    for n, body in enumerate(objs, 1):
        offsets.append(out.tell())
        out.write(f"{n} 0 obj\n".encode() + body + b"\nendobj\n")
    xref = out.tell()
    out.write(f"xref\n0 {len(objs) + 1}\n".encode() + b"0000000000 65535 f \n")
    for off in offsets:
        out.write(f"{off:010d} 00000 n \n".encode())
    out.write(f"trailer\n<< /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    return out.getvalue()


def make_damaged_pdf(lines: List[str]) -> bytes:
    """A PDF header and then bytes that are not a PDF: a file that looks like a PDF by name and magic number and holds no text layer."""
    seed = hashlib.sha256("\n".join(lines).encode()).digest()
    return b"%PDF-1.4\n" + (seed * 8) + b"\n"


def _xml(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def make_docx(lines: List[str]) -> bytes:
    """A minimal valid Word document (one paragraph per line); fixed timestamps so the bytes are reproducible."""
    body = "".join(f"<w:p><w:r><w:t xml:space=\"preserve\">{_xml(t)}</w:t></w:r></w:p>" for t in lines)
    document = ("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
                "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body>" + body + "</w:body></w:document>")
    content_types = ("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
                     "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">"
                     "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>"
                     "<Default Extension=\"xml\" ContentType=\"application/xml\"/>"
                     "<Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>")
    rels = ("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
            "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"
            "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in (("[Content_Types].xml", content_types), ("_rels/.rels", rels), ("word/document.xml", document)):
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)
    return buf.getvalue()


def document_bytes(doc: dict) -> bytes:
    fmt = doc["format"]
    if fmt == "pdf":
        return make_damaged_pdf(doc["lines"]) if doc.get("damaged") else make_pdf(doc["lines"])
    if fmt == "docx":
        return make_docx(doc["lines"])
    return doc["text"].encode("utf-8")


def materialise(target: Path, *, include: "List[str] | None" = None) -> Dict[str, str]:
    """Write the corpus into ``target`` (created if absent); returns {filename: sha256}. ``include`` limits it to those document ids."""
    target.mkdir(parents=True, exist_ok=True)
    digests: Dict[str, str] = {}
    for doc in load_corpus()["documents"]:
        if include is not None and doc["id"] not in include:
            continue
        data = document_bytes(doc)
        (target / doc["filename"]).write_bytes(data)
        digests[doc["filename"]] = hashlib.sha256(data).hexdigest()
    return digests


def dataset_digest() -> str:
    """sha256 over the corpus specification and the bytes of every document it materialises (what 'the dataset' is, for the evidence record)."""
    h = hashlib.sha256()
    h.update(json.dumps(load_corpus(), sort_keys=True, separators=(",", ":")).encode())
    for doc in load_corpus()["documents"]:
        h.update(doc["filename"].encode() + b"\0" + hashlib.sha256(document_bytes(doc)).digest())
    return h.hexdigest()


# ── independent derivation of the expected totals (computed here, from the authored CSV text, never from a product answer) ──

def derive(question: dict) -> Dict[str, object]:
    spec = question["derive"]
    doc = next(d for d in load_corpus()["documents"] if d["filename"] == spec["csv"])
    rows = list(csv.DictReader(io.StringIO(doc["text"])))
    sel = [r for r in rows if all(r[k] == v for k, v in spec.get("where", {}).items())]
    if not sel:
        raise ValueError("the derivation selects no row: the gate's own data is wrong")
    if spec["op"] == "sum":
        total = sum((Decimal(r[spec["column"]]) for r in sel), Decimal("0"))
        return {"value": str(total), "forms": _money_forms(total)}
    if spec["op"] == "argmax":
        best = max(sel, key=lambda r: Decimal(r[spec["column"]]))
        amount = Decimal(best[spec["column"]])
        return {"value": str(amount), "label": best[spec["label"]], "forms": _money_forms(amount)}
    raise ValueError(f"unknown derivation {spec['op']!r}")


def _money_forms(d: Decimal) -> List[str]:
    q = d.quantize(Decimal("0.01"))
    plain = f"{q:.2f}"
    whole, frac = plain.split(".")
    grouped = f"{int(whole):,}.{frac}"
    forms = {plain, grouped}
    if frac == "00":
        forms.update({whole, f"{int(whole):,}"})
    elif frac.endswith("0"):
        forms.update({plain[:-1], grouped[:-1]})
    return sorted(forms)


def corpus_text_numbers() -> "set[str]":
    """Every digit run that appears anywhere in the authored corpus (for the fabricated-number check)."""
    import re
    out = set()
    for doc in load_corpus()["documents"]:
        text = doc.get("text") or "\n".join(doc.get("lines", []))
        out.update(re.findall(r"\d[\d,]*\.?\d*", text))
    return {n.rstrip(".,") for n in out}


def normalise_number(s: str) -> str:
    return s.replace(",", "").rstrip(".")
