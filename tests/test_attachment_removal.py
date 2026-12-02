"""Tests for PdfReader.write_without_attachments."""
import hashlib
from io import BytesIO
from pathlib import Path

import pytest

from pypdf import PdfReader, PdfWriter
from pypdf.errors import PdfReadError
from pypdf.generic import (
    ArrayObject,
    DecodedStreamObject,
    DictionaryObject,
    EncodedStreamObject,
    NameObject,
    NumberObject,
    TextStringObject,
)

PROJECT_ROOT = Path(__file__).parent.parent.resolve()
RESOURCE_ROOT = PROJECT_ROOT / "resources"

SECRET_PAYLOAD = b"confidential payload"
PUBLIC_PAYLOAD = b"public payload"
SECRET_DIGEST = hashlib.sha256(SECRET_PAYLOAD).hexdigest()
PUBLIC_DIGEST = hashlib.sha256(PUBLIC_PAYLOAD).hexdigest()


def _make_filespec(writer: PdfWriter, name: str, data: bytes) -> DictionaryObject:
    stream = DecodedStreamObject()
    stream.set_data(data)
    stream[NameObject("/Type")] = NameObject("/EmbeddedFile")
    stream_ref = writer._add_object(stream)
    filespec = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Filespec"),
            NameObject("/F"): TextStringObject(name),
            NameObject("/UF"): TextStringObject(name),
            NameObject("/EF"): DictionaryObject({NameObject("/F"): stream_ref}),
        }
    )
    return writer._add_object(filespec)


def _name_tree_keys(reader: PdfReader) -> list[str]:
    tree = reader.root_object["/Names"]["/EmbeddedFiles"].get_object()
    keys: list[str] = []
    stack = [tree]
    while stack:
        node = stack.pop(0)
        if "/Kids" in node:
            stack = list(node["/Kids"].get_object()) + stack
        if "/Names" in node:
            names = node["/Names"].get_object()
            keys.extend(str(names[i]) for i in range(0, len(names), 2))
    return keys


def _build_document() -> bytes:
    """Document with a Kids name tree, /AF arrays and extra annotations."""
    writer = PdfWriter(clone_from=RESOURCE_ROOT / "attachment.pdf")

    secret_a = _make_filespec(writer, "secret-a.docx", SECRET_PAYLOAD)
    secret_b = _make_filespec(writer, "secret-b.docx", SECRET_PAYLOAD)
    public = _make_filespec(writer, "notes.txt", PUBLIC_PAYLOAD)
    same_name_other = _make_filespec(writer, "notes.txt", b"different bytes")

    leaf_one = writer._add_object(
        DictionaryObject(
            {
                NameObject("/Limits"): ArrayObject(
                    [TextStringObject("a-first"), TextStringObject("notes.txt")]
                ),
                NameObject("/Names"): ArrayObject(
                    [
                        TextStringObject("a-first"), secret_a,
                        TextStringObject("notes.txt"), public,
                    ]
                ),
            }
        )
    )
    leaf_two = writer._add_object(
        DictionaryObject(
            {
                NameObject("/Limits"): ArrayObject(
                    [TextStringObject("notes.txt"), TextStringObject("z-last")]
                ),
                NameObject("/Names"): ArrayObject(
                    [
                        TextStringObject("notes.txt"), same_name_other,
                        TextStringObject("z-last"), secret_b,
                    ]
                ),
            }
        )
    )
    tree = writer._add_object(
        DictionaryObject(
            {
                NameObject("/Limits"): ArrayObject(
                    [TextStringObject("a-first"), TextStringObject("z-last")]
                ),
                NameObject("/Kids"): ArrayObject([leaf_one, leaf_two]),
            }
        )
    )
    writer.root_object[NameObject("/Names")] = writer._add_object(
        DictionaryObject({NameObject("/EmbeddedFiles"): tree})
    )
    writer.root_object[NameObject("/AF")] = ArrayObject([secret_a, public])
    page = writer.pages[0]
    page[NameObject("/AF")] = ArrayObject([secret_b, public])

    extra_annotation = writer._add_object(
        DictionaryObject(
            {
                NameObject("/Type"): NameObject("/Annot"),
                NameObject("/Subtype"): NameObject("/FileAttachment"),
                NameObject("/Contents"): TextStringObject("secret-a.docx"),
                NameObject("/FS"): secret_a,
                NameObject("/Rect"): ArrayObject(
                    [
                        NumberObject(100),
                        NumberObject(700),
                        NumberObject(120),
                        NumberObject(720),
                    ]
                ),
            }
        )
    )
    page[NameObject("/Annots")].append(extra_annotation)

    buf = BytesIO()
    writer.write(buf)
    return buf.getvalue()


def test_returns_none_and_writes_to_empty_bytesio():
    reader = PdfReader(RESOURCE_ROOT / "attachment.pdf")
    out = BytesIO()
    assert reader.write_without_attachments(out, deny_sha256=()) is None
    assert out.tell() == len(out.getvalue())
    assert out.getvalue().startswith(b"%PDF-")


def test_removes_matching_attachment_from_sample():
    reader = PdfReader(RESOURCE_ROOT / "attachment.pdf")
    filespec = reader.pages[0]["/Annots"][0].get_object()["/FS"].get_object()
    digest = hashlib.sha256(filespec["/EF"]["/F"].get_object().get_data()).hexdigest()

    out = BytesIO()
    reader.write_without_attachments(out, deny_sha256=(digest,))
    out.seek(0)
    result = PdfReader(out)

    assert "/Annots" not in result.pages[0]
    # The embedded payload must be gone from the cross-reference table and
    # from the raw bytes of the produced file.
    assert filespec["/EF"]["/F"].get_object().get_data() not in out.getvalue()
    for idnum in result.xref.get(0, {}):
        obj = result.get_object(idnum)
        if hasattr(obj, "get_data"):
            assert digest != hashlib.sha256(obj.get_data()).hexdigest()


def test_removes_all_locations_and_updates_name_tree():
    reader = PdfReader(BytesIO(_build_document()))
    out = BytesIO()
    reader.write_without_attachments(out, deny_sha256=(SECRET_DIGEST,))
    out.seek(0)
    result = PdfReader(out)

    # Name tree: surviving keys keep their order, empty leaves disappear and
    # the /Limits are updated.
    assert _name_tree_keys(result) == ["notes.txt", "notes.txt"]
    tree = result.root_object["/Names"]["/EmbeddedFiles"].get_object()
    assert list(tree["/Limits"]) == ["notes.txt", "notes.txt"]
    for kid in tree["/Kids"].get_object():
        leaf = kid.get_object()
        assert list(leaf["/Limits"]) == ["notes.txt", "notes.txt"]

    # Same name, different content: both notes.txt entries survive.
    contents = {
        bytes(entry.content)
        for entry in result.attachment_list
    }
    assert PUBLIC_PAYLOAD in contents
    assert b"different bytes" in contents
    assert SECRET_PAYLOAD not in contents

    # Document and page /AF keep only the public entry.
    assert len(result.root_object["/AF"].get_object()) == 1
    assert len(result.pages[0]["/AF"].get_object()) == 1

    # The extra secret FileAttachment annotation is gone; the original one
    # from attachment.pdf (jpeg.pdf, non-matching content) remains.
    subtypes = [
        annot.get_object()["/Subtype"]
        for annot in result.pages[0]["/Annots"].get_object()
    ]
    assert subtypes == ["/FileAttachment"]
    remaining_fs = result.pages[0]["/Annots"][0].get_object()["/FS"].get_object()
    assert remaining_fs["/F"] == "jpeg.pdf"


def test_independent_streams_with_same_content_are_removed():
    reader = PdfReader(BytesIO(_build_document()))
    out = BytesIO()
    reader.write_without_attachments(out, deny_sha256=(SECRET_DIGEST,))
    assert SECRET_PAYLOAD not in out.getvalue()


def test_whole_name_tree_and_empty_arrays_are_removed():
    reader = PdfReader(BytesIO(_build_document()))
    out = BytesIO()
    reader.write_without_attachments(
        out, deny_sha256=(SECRET_DIGEST, PUBLIC_DIGEST)
    )
    out.seek(0)
    result = PdfReader(out)
    # The second notes.txt entry has yet another content, so the tree stays,
    # but removing every entry must drop /Names and /AF completely.
    assert "/Names" in result.root_object
    assert "/AF" not in result.root_object
    assert "/AF" not in result.pages[0]

    # Now remove everything that remains.
    out2 = BytesIO()
    remaining_digest = hashlib.sha256(b"different bytes").hexdigest()
    reader.write_without_attachments(
        out2,
        deny_sha256=(SECRET_DIGEST, PUBLIC_DIGEST, remaining_digest),
    )
    out2.seek(0)
    result2 = PdfReader(out2)
    assert "/Names" not in result2.root_object


def test_flat_name_tree_is_supported():
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    secret = _make_filespec(writer, "a", SECRET_PAYLOAD)
    public = _make_filespec(writer, "b", PUBLIC_PAYLOAD)
    tree = writer._add_object(
        DictionaryObject(
            {
                NameObject("/Names"): ArrayObject(
                    [TextStringObject("a"), secret, TextStringObject("b"), public]
                )
            }
        )
    )
    writer.root_object[NameObject("/Names")] = DictionaryObject(
        {NameObject("/EmbeddedFiles"): tree}
    )
    buf = BytesIO()
    writer.write(buf)

    out = BytesIO()
    PdfReader(buf).write_without_attachments(out, deny_sha256=(SECRET_DIGEST,))
    out.seek(0)
    result = PdfReader(out)
    assert _name_tree_keys(result) == ["b"]


def test_empty_tuple_and_unknown_digest_change_nothing():
    source = BytesIO(_build_document())
    reader = PdfReader(source)
    out = BytesIO()
    reader.write_without_attachments(out, deny_sha256=())
    out.seek(0)
    result = PdfReader(out)
    assert _name_tree_keys(result) == [
        "a-first",
        "notes.txt",
        "notes.txt",
        "z-last",
    ]

    out2 = BytesIO()
    reader.write_without_attachments(
        out2, deny_sha256=(hashlib.sha256(b"unknown").hexdigest(),)
    )
    out2.seek(0)
    result2 = PdfReader(out2)
    assert _name_tree_keys(result2) == [
        "a-first",
        "notes.txt",
        "notes.txt",
        "z-last",
    ]


def test_non_matching_digest_keeps_sample_attachment():
    reader = PdfReader(RESOURCE_ROOT / "attachment.pdf")
    out = BytesIO()
    reader.write_without_attachments(
        out, deny_sha256=(hashlib.sha256(b"other content").hexdigest(),)
    )
    out.seek(0)
    result = PdfReader(out)
    annotations = result.pages[0]["/Annots"].get_object()
    assert len(annotations) == 1
    assert annotations[0].get_object()["/Subtype"] == "/FileAttachment"


def test_commented_pdf_keeps_all_annotations():
    reader = PdfReader(RESOURCE_ROOT / "commented.pdf")
    out = BytesIO()
    reader.write_without_attachments(out, deny_sha256=(SECRET_DIGEST,))
    out.seek(0)
    result = PdfReader(out)
    for source_page, result_page in zip(reader.pages, result.pages):
        assert len(source_page["/Annots"].get_object()) == len(
            result_page["/Annots"].get_object()
        )


def test_page_content_and_metadata_are_preserved():
    reader = PdfReader(RESOURCE_ROOT / "attachment.pdf")
    filespec = reader.pages[0]["/Annots"][0].get_object()["/FS"].get_object()
    digest = hashlib.sha256(filespec["/EF"]["/F"].get_object().get_data()).hexdigest()

    out = BytesIO()
    reader.write_without_attachments(out, deny_sha256=(digest,))
    out.seek(0)
    result = PdfReader(out)
    assert result.pages[0].extract_text() == reader.pages[0].extract_text()
    assert result.metadata == reader.metadata


def test_reader_and_source_file_are_not_modified():
    path = RESOURCE_ROOT / "attachment.pdf"
    original_bytes = path.read_bytes()
    reader = PdfReader(path)
    filespec = reader.pages[0]["/Annots"][0].get_object()["/FS"].get_object()
    digest = hashlib.sha256(filespec["/EF"]["/F"].get_object().get_data()).hexdigest()

    first = BytesIO()
    reader.write_without_attachments(first, deny_sha256=(digest,))
    # Reuse the same reader with a different deny list.
    second = BytesIO()
    reader.write_without_attachments(
        second, deny_sha256=(hashlib.sha256(b"unknown").hexdigest(),)
    )
    assert path.read_bytes() == original_bytes
    assert len(reader.pages[0]["/Annots"].get_object()) == 1
    assert len(PdfReader(second).pages[0]["/Annots"].get_object()) == 1


@pytest.mark.parametrize(
    "deny_sha256",
    [
        ["a" * 64],
        {"a" * 64},
        "a" * 64,
        None,
        ("A" * 64,),
        ("g" * 64,),
        ("a" * 63,),
        ("a" * 65,),
        (123,),
        (b"a" * 64,),
    ],
)
def test_invalid_deny_list_raises_value_error(deny_sha256):
    reader = PdfReader(RESOURCE_ROOT / "attachment.pdf")
    out = BytesIO()
    with pytest.raises(ValueError):
        reader.write_without_attachments(out, deny_sha256=deny_sha256)
    assert out.getvalue() == b""


def test_out_must_be_empty_bytesio():
    reader = PdfReader(RESOURCE_ROOT / "attachment.pdf")
    with pytest.raises(ValueError):
        reader.write_without_attachments(object(), deny_sha256=())  # type: ignore[arg-type]

    non_empty = BytesIO(b"x")
    with pytest.raises(ValueError):
        reader.write_without_attachments(non_empty, deny_sha256=())
    assert non_empty.getvalue() == b"x"

    moved = BytesIO()
    moved.seek(5)
    with pytest.raises(ValueError):
        reader.write_without_attachments(moved, deny_sha256=())


def test_encrypted_document_is_rejected():
    reader = PdfReader(RESOURCE_ROOT / "encrypted-file.pdf")
    assert reader.is_encrypted
    out = BytesIO()
    with pytest.raises(ValueError):
        reader.write_without_attachments(out, deny_sha256=())
    assert out.getvalue() == b""


def test_undecodable_stream_raises_pdf_read_error_and_keeps_out_empty():
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    broken = EncodedStreamObject()
    broken._data = b"undecodable payload"
    broken[NameObject("/Type")] = NameObject("/EmbeddedFile")
    broken[NameObject("/Filter")] = NameObject("/BogusUnknownFilter")
    stream_ref = writer._add_object(broken)
    filespec = writer._add_object(
        DictionaryObject(
            {
                NameObject("/Type"): NameObject("/Filespec"),
                NameObject("/F"): TextStringObject("broken.bin"),
                NameObject("/EF"): DictionaryObject({NameObject("/F"): stream_ref}),
            }
        )
    )
    tree = writer._add_object(
        DictionaryObject(
            {NameObject("/Names"): ArrayObject([TextStringObject("broken.bin"), filespec])}
        )
    )
    writer.root_object[NameObject("/Names")] = DictionaryObject(
        {NameObject("/EmbeddedFiles"): tree}
    )
    buf = BytesIO()
    writer.write(buf)

    out = BytesIO()
    with pytest.raises(PdfReadError):
        PdfReader(buf).write_without_attachments(
            out, deny_sha256=(SECRET_DIGEST,)
        )
    assert out.getvalue() == b""


def test_dangling_reference_to_denied_stream_raises_pdf_read_error():
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    stream = DecodedStreamObject()
    stream.set_data(SECRET_PAYLOAD)
    stream[NameObject("/Type")] = NameObject("/EmbeddedFile")
    stream_ref = writer._add_object(stream)
    filespec = writer._add_object(
        DictionaryObject(
            {
                NameObject("/Type"): NameObject("/Filespec"),
                NameObject("/F"): TextStringObject("secret.bin"),
                NameObject("/EF"): DictionaryObject({NameObject("/F"): stream_ref}),
            }
        )
    )
    tree = writer._add_object(
        DictionaryObject(
            {NameObject("/Names"): ArrayObject([TextStringObject("secret.bin"), filespec])}
        )
    )
    writer.root_object[NameObject("/Names")] = DictionaryObject(
        {NameObject("/EmbeddedFiles"): tree}
    )
    # A retained object keeps a direct reference to the denied stream.
    writer.pages[0][NameObject("/CustomPointer")] = stream_ref
    buf = BytesIO()
    writer.write(buf)

    out = BytesIO()
    with pytest.raises(PdfReadError):
        PdfReader(buf).write_without_attachments(
            out, deny_sha256=(SECRET_DIGEST,)
        )
    assert out.getvalue() == b""


def test_shared_stream_is_removed_with_all_filespecs():
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    stream = DecodedStreamObject()
    stream.set_data(SECRET_PAYLOAD)
    stream[NameObject("/Type")] = NameObject("/EmbeddedFile")
    stream_ref = writer._add_object(stream)
    ef = DictionaryObject({NameObject("/F"): stream_ref})
    first = writer._add_object(
        DictionaryObject(
            {
                NameObject("/Type"): NameObject("/Filespec"),
                NameObject("/F"): TextStringObject("a.bin"),
                NameObject("/EF"): ef,
            }
        )
    )
    second = writer._add_object(
        DictionaryObject(
            {
                NameObject("/Type"): NameObject("/Filespec"),
                NameObject("/F"): TextStringObject("b.bin"),
                NameObject("/EF"): ef,
            }
        )
    )
    tree = writer._add_object(
        DictionaryObject(
            {
                NameObject("/Names"): ArrayObject(
                    [
                        TextStringObject("a.bin"), first,
                        TextStringObject("b.bin"), second,
                    ]
                )
            }
        )
    )
    writer.root_object[NameObject("/Names")] = DictionaryObject(
        {NameObject("/EmbeddedFiles"): tree}
    )
    buf = BytesIO()
    writer.write(buf)

    out = BytesIO()
    PdfReader(buf).write_without_attachments(out, deny_sha256=(SECRET_DIGEST,))
    assert SECRET_PAYLOAD not in out.getvalue()
    out.seek(0)
    assert "/Names" not in PdfReader(out).root_object
