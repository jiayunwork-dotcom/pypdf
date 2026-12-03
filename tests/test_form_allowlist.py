"""
Tests for the restricted, incremental, allowlist-based form filling API.

The feature adds:

* ``PdfWriter(source, incremental=True, form_allowlist=(name, ...))``:
  a fixed tuple of scoped text-field names that may be filled.
* ``PdfReader.get_fields(scoped_text_only=True)`` /
  ``PdfWriter.get_fields(scoped_text_only=True)``: text fields keyed by the
  dotted ``/T`` chain (``/TM`` ignored), with cycle/duplicate detection.
* A guarded ``update_page_form_field_values(None, {name: text},
  auto_regenerate=None)`` path with atomic batch validation and copy-on-write
  appearance streams.
* An increment audit shared by ``list_objects_in_increment()``, ``write()``
  and ``write_stream()``: any object change outside a sanctioned fill raises
  ``ValueError`` and leaves the output stream empty.

The two mandated samples are used:

* ``resources/FormTestFromOo.pdf`` (text fields ``Text1``, ``Text2``)
* ``resources/form_acrobatReader.pdf`` (text field ``foo``)
"""

import re
from io import BytesIO
from pathlib import Path

import pytest

from pypdf import PdfReader, PdfWriter
from pypdf.generic import (
    ArrayObject,
    ByteStringObject,
    DecodedStreamObject,
    DictionaryObject,
    IndirectObject,
    NameObject,
    NumberObject,
    TextStringObject,
)

RESOURCE_ROOT = Path(__file__).resolve().parent.parent / "resources"
FORM_FROM_OO = RESOURCE_ROOT / "FormTestFromOo.pdf"
FORM_ACROBAT = RESOURCE_ROOT / "form_acrobatReader.pdf"
ENCRYPTED_RC4 = RESOURCE_ROOT / "encryption" / "r2-empty-password.pdf"
HELLO_WORLD = RESOURCE_ROOT / "hello-world.pdf"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def scoped_names(path) -> tuple[str, ...]:
    return tuple(PdfReader(str(path)).get_fields(scoped_text_only=True))


def written_object_ids(output: bytes, original: bytes) -> set[int]:
    """Object ids with a ``N 0 obj`` header in the appended increment."""
    tail = output.removeprefix(original)
    return {int(m.group(1)) for m in re.finditer(rb"(?m)^(\d+) 0 obj\n", tail)}


def make_text_pdf_with_shared_appearance(*, two_pages_one_field=False):
    """
    Build a small form in memory.

    Default: two text fields (``fieldA``/``fieldB``) whose widgets share one
    normal appearance stream.

    With ``two_pages_one_field=True``: one text field ``multi`` with one
    widget on each of two pages, each widget with its own AP/N.
    """
    writer = PdfWriter()

    def helv_font() -> IndirectObject:
        font = DictionaryObject(
            {
                NameObject("/Type"): NameObject("/Font"),
                NameObject("/Subtype"): NameObject("/Type1"),
                NameObject("/BaseFont"): NameObject("/Helvetica"),
            }
        )
        font_ref = writer._add_object(font)
        dr = DictionaryObject(
            {NameObject("/Font"): DictionaryObject({NameObject("/Helv"): font_ref})}
        )
        return writer._add_object(dr)

    dr_ref = helv_font()
    acroform = DictionaryObject(
        {
            NameObject("/DR"): dr_ref,
            NameObject("/DA"): TextStringObject("/Helv 10 Tf 0 g"),
        }
    )

    if not two_pages_one_field:
        page = writer.add_blank_page(300, 200)
        shared_ap = DecodedStreamObject.initialize_from_dictionary(
            {
                NameObject("/Type"): NameObject("/XObject"),
                NameObject("/Subtype"): NameObject("/Form"),
                NameObject("/BBox"): ArrayObject(
                    [NumberObject(0), NumberObject(0), NumberObject(100), NumberObject(20)]
                ),
                "__streamdata__": ByteStringObject(
                    b"BT /Helv 10 Tf (SHARED-ORIGINAL) Tj ET"
                ),
            }
        )
        shared_ap_ref = writer._add_object(shared_ap)
        widget_refs = []
        field_refs = []
        for name, x in (("fieldA", 10), ("fieldB", 150)):
            field = DictionaryObject(
                {
                    NameObject("/T"): TextStringObject(name),
                    NameObject("/FT"): NameObject("/Tx"),
                    NameObject("/V"): TextStringObject(""),
                }
            )
            field_ref = writer._add_object(field)
            widget = DictionaryObject(
                {
                    NameObject("/Subtype"): NameObject("/Widget"),
                    NameObject("/Rect"): ArrayObject(
                        [
                            NumberObject(x),
                            NumberObject(100),
                            NumberObject(x + 100),
                            NumberObject(120),
                        ]
                    ),
                    NameObject("/AP"): DictionaryObject(
                        {NameObject("/N"): shared_ap_ref}
                    ),
                    NameObject("/Parent"): field_ref,
                }
            )
            widget_ref = writer._add_object(widget)
            field[NameObject("/Kids")] = ArrayObject([widget_ref])
            widget_refs.append(widget_ref)
            field_refs.append(field_ref)
        page[NameObject("/Annots")] = ArrayObject(widget_refs)
        acroform[NameObject("/Fields")] = ArrayObject(field_refs)
        acroform_ref = writer._add_object(acroform)
        writer.root_object[NameObject("/AcroForm")] = acroform_ref
        buf = BytesIO()
        writer.write(buf)
        return buf.getvalue()

    page1 = writer.add_blank_page(300, 200)
    page2 = writer.add_blank_page(300, 200)
    field = DictionaryObject(
        {
            NameObject("/T"): TextStringObject("multi"),
            NameObject("/FT"): NameObject("/Tx"),
            NameObject("/V"): TextStringObject(""),
        }
    )
    field_ref = writer._add_object(field)
    widget_refs = []
    for page, x, tag in ((page1, 10, b"OLD1"), (page2, 10, b"OLD2")):
        old_ap = DecodedStreamObject.initialize_from_dictionary(
            {
                NameObject("/Type"): NameObject("/XObject"),
                NameObject("/Subtype"): NameObject("/Form"),
                NameObject("/BBox"): ArrayObject(
                    [NumberObject(0), NumberObject(0), NumberObject(100), NumberObject(20)]
                ),
                "__streamdata__": ByteStringObject(
                    b"BT /Helv 10 Tf (" + tag + b") Tj ET"
                ),
            }
        )
        old_ap_ref = writer._add_object(old_ap)
        widget = DictionaryObject(
            {
                NameObject("/Subtype"): NameObject("/Widget"),
                NameObject("/Rect"): ArrayObject(
                    [
                        NumberObject(x),
                        NumberObject(100),
                        NumberObject(x + 100),
                        NumberObject(120),
                    ]
                ),
                NameObject("/AP"): DictionaryObject({NameObject("/N"): old_ap_ref}),
                NameObject("/Parent"): field_ref,
            }
        )
        widget_ref = writer._add_object(widget)
        page[NameObject("/Annots")] = ArrayObject([widget_ref])
        widget_refs.append(widget_ref)
    field[NameObject("/Kids")] = ArrayObject(widget_refs)
    acroform[NameObject("/Fields")] = ArrayObject([field_ref])
    acroform_ref = writer._add_object(acroform)
    writer.root_object[NameObject("/AcroForm")] = acroform_ref
    buf = BytesIO()
    writer.write(buf)
    return buf.getvalue()


def make_cyclic_or_duplicate_pdf(*, duplicate: bool):
    writer = PdfWriter()
    writer.add_blank_page(10, 10)
    if duplicate:
        refs = []
        for _ in range(2):
            field = DictionaryObject(
                {
                    NameObject("/T"): TextStringObject("same"),
                    NameObject("/FT"): NameObject("/Tx"),
                }
            )
            refs.append(writer._add_object(field))
        fields = ArrayObject(refs)
    else:
        field_a = DictionaryObject(
            {NameObject("/T"): TextStringObject("A"), NameObject("/FT"): NameObject("/Tx")}
        )
        ref_a = writer._add_object(field_a)
        field_b = DictionaryObject(
            {NameObject("/T"): TextStringObject("B"), NameObject("/FT"): NameObject("/Tx")}
        )
        ref_b = writer._add_object(field_b)
        field_a[NameObject("/Kids")] = ArrayObject([ref_b])
        field_b[NameObject("/Kids")] = ArrayObject([ref_a])
        fields = ArrayObject([ref_a])
    acroform = DictionaryObject({NameObject("/Fields"): fields})
    acroform_ref = writer._add_object(acroform)
    writer.root_object[NameObject("/AcroForm")] = acroform_ref
    buf = BytesIO()
    writer.write(buf)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Constructor validation
# ---------------------------------------------------------------------------


def test_allowlist_stored_as_fixed_tuple():
    writer = PdfWriter(
        str(FORM_FROM_OO), incremental=True, form_allowlist=("Text1", "Text2")
    )
    assert writer.form_allowlist == ("Text1", "Text2")
    assert isinstance(writer.form_allowlist, tuple)
    with pytest.raises(AttributeError):
        writer.form_allowlist = ("Text1",)  # type: ignore[misc]


@pytest.mark.parametrize(
    "bad",
    [
        (),
        ("",),
        ("Text1", ""),
        ("Text1", "Text1"),
        ("Text1", 1),
        ("Text1", None),
        ["Text1"],
        "Text1",
        42,
    ],
)
def test_bad_allowlist_shape_raises_value_error(bad):
    with pytest.raises(ValueError):
        PdfWriter(str(FORM_FROM_OO), incremental=True, form_allowlist=bad)


def test_allowlist_requires_incremental_mode():
    with pytest.raises(ValueError):
        PdfWriter(str(FORM_FROM_OO), incremental=False, form_allowlist=("Text1",))
    with pytest.raises(ValueError):
        PdfWriter(str(FORM_FROM_OO), form_allowlist=("Text1",))


def test_allowlist_rejects_encrypted_source():
    with pytest.raises(ValueError):
        PdfWriter(str(ENCRYPTED_RC4), incremental=True, form_allowlist=("x",))


def test_omitted_allowlist_keeps_legacy_mode():
    writer = PdfWriter(str(FORM_FROM_OO), incremental=True)
    assert writer.form_allowlist is None
    assert writer.list_objects_in_increment() == []
    out = BytesIO()
    writer.write(out)
    assert out.getvalue() == FORM_FROM_OO.read_bytes()


# ---------------------------------------------------------------------------
# scoped_text_only extraction
# ---------------------------------------------------------------------------


def test_scoped_text_fields_from_samples():
    oo = PdfReader(str(FORM_FROM_OO)).get_fields(scoped_text_only=True)
    assert set(oo) == {"Text1", "Text2"}
    assert all(hasattr(field, "field_type") for field in oo.values())
    assert oo["Text1"].field_type == "/Tx"

    writer = PdfWriter(str(FORM_FROM_OO), incremental=True)
    assert set(writer.get_fields(scoped_text_only=True)) == {"Text1", "Text2"}

    ar = PdfReader(str(FORM_ACROBAT)).get_fields(scoped_text_only=True)
    assert set(ar) == {"foo"}
    assert ar["foo"]["/V"] == "Bar"
    assert set(
        PdfWriter(str(FORM_ACROBAT), incremental=True).get_fields(
            scoped_text_only=True
        )
    ) == {"foo"}


def test_scoped_text_fields_empty_without_form():
    assert PdfReader(str(HELLO_WORLD)).get_fields(scoped_text_only=True) == {}


def test_scoped_names_use_t_chain_and_ignore_tm():
    writer = PdfWriter()
    writer.add_blank_page(10, 10)
    parent = DictionaryObject(
        {
            NameObject("/T"): TextStringObject("outer"),
            NameObject("/TM"): TextStringObject("MappingName"),
            NameObject("/FT"): NameObject("/Tx"),
        }
    )
    parent_ref = writer._add_object(parent)
    child = DictionaryObject(
        {
            NameObject("/T"): TextStringObject("inner"),
            NameObject("/TM"): TextStringObject("ChildMapping"),
            NameObject("/FT"): NameObject("/Tx"),
        }
    )
    child_ref = writer._add_object(child)
    parent[NameObject("/Kids")] = ArrayObject([child_ref])
    child[NameObject("/Parent")] = parent_ref
    acroform = DictionaryObject(
        {NameObject("/Fields"): ArrayObject([parent_ref])}
    )
    acroform_ref = writer._add_object(acroform)
    writer.root_object[NameObject("/AcroForm")] = acroform_ref
    buf = BytesIO()
    writer.write(buf)
    reader = PdfReader(buf)
    names = reader.get_fields(scoped_text_only=True)
    assert set(names) == {"outer", "outer.inner"}


def test_scoped_duplicate_names_raise_for_reader_and_writer():
    data = make_cyclic_or_duplicate_pdf(duplicate=True)
    with pytest.raises(ValueError, match="Duplicate"):
        PdfReader(BytesIO(data)).get_fields(scoped_text_only=True)
    writer = PdfWriter(BytesIO(data), incremental=True)
    with pytest.raises(ValueError, match="Duplicate"):
        writer.get_fields(scoped_text_only=True)


def test_scoped_cycle_raises():
    data = make_cyclic_or_duplicate_pdf(duplicate=False)
    with pytest.raises(ValueError, match="Cycle"):
        PdfReader(BytesIO(data)).get_fields(scoped_text_only=True)
    writer = PdfWriter(BytesIO(data), incremental=True)
    with pytest.raises(ValueError, match="Cycle"):
        writer.get_fields(scoped_text_only=True)


def test_same_field_with_multiple_widgets_listed_once():
    data = make_text_pdf_with_shared_appearance(two_pages_one_field=True)
    names = PdfReader(BytesIO(data)).get_fields(scoped_text_only=True)
    assert list(names) == ["multi"]


# ---------------------------------------------------------------------------
# Restricted filling happy path
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "values"),
    [
        (FORM_FROM_OO, {"Text1": "Hello", "Text2": "Line1\nLine2"}),
        (FORM_ACROBAT, {"foo": "NewValue"}),
    ],
)
def test_restricted_fill_updates_v_and_each_widget_ap(path, values):
    original = path.read_bytes()
    names = scoped_names(path)
    writer = PdfWriter(str(path), incremental=True, form_allowlist=names)
    writer.update_page_form_field_values(None, values, auto_regenerate=None)

    listed = [ref.idnum for ref in writer.list_objects_in_increment()]
    out = BytesIO()
    writer.write(out)
    data = out.getvalue()

    # The copy starts with the original bytes; listed objects are exactly the
    # object definitions written in the increment (xref/trailer excluded).
    assert data.startswith(original)
    assert set(listed) == written_object_ids(data, original)

    reader = PdfReader(BytesIO(data))
    fields = reader.get_fields(scoped_text_only=True)
    source_fields = PdfReader(str(path)).get_fields(scoped_text_only=True)
    for name, text in values.items():
        assert fields[name]["/V"] == text
        field_obj = fields[name].indirect_reference.get_object()
        new_ap = field_obj["/AP"]["/N"]
        assert new_ap.get_data()
        original_ap_id = (
            source_fields[name].indirect_reference.get_object()["/AP"]["/N"]
            .indirect_reference.idnum
        )
        # Copy-on-write: the regenerated appearance is a new object.
        assert new_ap.indirect_reference.idnum != original_ap_id

    # write_stream must produce the same bytes.
    out2 = BytesIO()
    writer.write_stream(out2)
    assert out2.getvalue() == data


def test_restricted_fill_only_touches_allowlisted_field():
    writer = PdfWriter(
        str(FORM_FROM_OO), incremental=True, form_allowlist=("Text1",)
    )
    writer.update_page_form_field_values(None, {"Text1": "OnlyText1"}, auto_regenerate=None)
    ids = {ref.idnum for ref in writer.list_objects_in_increment()}
    # Text2 is object 8 and its original AP/N is object 44.
    assert 8 not in ids
    assert 44 not in ids

    out = BytesIO()
    writer.write(out)
    reader = PdfReader(BytesIO(out.getvalue()))
    fields = reader.get_fields(scoped_text_only=True)
    assert fields["Text1"]["/V"] == "OnlyText1"
    assert fields["Text2"]["/V"] == ""
    text2_ap = fields["Text2"].indirect_reference.get_object()["/AP"]["/N"]
    assert text2_ap.indirect_reference.idnum == 44


def test_multi_page_field_updates_every_widget_appearance():
    data = make_text_pdf_with_shared_appearance(two_pages_one_field=True)
    writer = PdfWriter(BytesIO(data), incremental=True, form_allowlist=("multi",))
    writer.update_page_form_field_values(None, {"multi": "shared-value"}, auto_regenerate=None)
    out = BytesIO()
    writer.write(out)
    reader = PdfReader(BytesIO(out.getvalue()))
    assert reader.get_fields(scoped_text_only=True)["multi"]["/V"] == "shared-value"
    widget_ap_ids = []
    for page in reader.pages:
        annots = page["/Annots"]
        assert len(annots) == 1
        widget = annots[0].get_object()
        ap_stream = widget["/AP"]["/N"].get_object()
        widget_ap_ids.append(ap_stream.indirect_reference.idnum)
        assert ap_stream.get_data()  # regenerated, non-empty
    assert len(set(widget_ap_ids)) == 2  # each widget gets its own new AP


def test_shared_appearance_other_reference_keeps_original():
    data = make_text_pdf_with_shared_appearance()
    reader = PdfReader(BytesIO(data))
    annots = reader.pages[0]["/Annots"]
    widget_a = annots[0].get_object()
    widget_b = annots[1].get_object()
    shared_id = widget_a["/AP"]["/N"].indirect_reference.idnum
    assert widget_b["/AP"]["/N"].indirect_reference.idnum == shared_id
    original_shared_data = widget_a["/AP"]["/N"].get_object().get_data()

    writer = PdfWriter(BytesIO(data), incremental=True, form_allowlist=("fieldA",))
    writer.update_page_form_field_values(None, {"fieldA": "NEW-A"}, auto_regenerate=None)
    ids = {ref.idnum for ref in writer.list_objects_in_increment()}
    assert shared_id not in ids

    out = BytesIO()
    writer.write(out)
    reopened = PdfReader(BytesIO(out.getvalue()))
    new_annots = reopened.pages[0]["/Annots"]
    new_a = new_annots[0].get_object()
    new_b = new_annots[1].get_object()
    assert reopened.get_fields(scoped_text_only=True)["fieldA"]["/V"] == "NEW-A"
    assert new_a["/AP"]["/N"].indirect_reference.idnum != shared_id
    # The other widget still references the untouched shared appearance.
    assert new_b["/AP"]["/N"].indirect_reference.idnum == shared_id
    assert new_b["/AP"]["/N"].get_object().get_data() == original_shared_data
    assert out.getvalue().startswith(data)


# ---------------------------------------------------------------------------
# Call-form restrictions and atomicity
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "call",
    [
        lambda w: w.update_page_form_field_values(
            w.pages[0], {"Text1": "x"}, auto_regenerate=None
        ),
        lambda w: w.update_page_form_field_values(
            [w.pages[0]], {"Text1": "x"}, auto_regenerate=None
        ),
        lambda w: w.update_page_form_field_values(
            None, {"Outside": "x"}, auto_regenerate=None
        ),
        lambda w: w.update_page_form_field_values(
            None, {"Text1": 123}, auto_regenerate=None
        ),
        lambda w: w.update_page_form_field_values(
            None, {"Text1": ["a", "b"]}, auto_regenerate=None
        ),
        lambda w: w.update_page_form_field_values(
            None, {"Text1": "x"}, auto_regenerate=True
        ),
        lambda w: w.update_page_form_field_values(
            None, {"Text1": "x"}, auto_regenerate=False
        ),
        lambda w: w.update_page_form_field_values(
            None, {"Text1": "x"}, auto_regenerate=None, flatten=True
        ),
        lambda w: w.update_page_form_field_values(
            None, {"Text1": "x"}, auto_regenerate=None, flags=1
        ),
        lambda w: w.update_page_form_field_values(None, [("Text1", "x")]),
    ],
)
def test_restricted_call_forms_and_values_rejected(call):
    writer = PdfWriter(
        str(FORM_FROM_OO), incremental=True, form_allowlist=("Text1", "Text2")
    )
    with pytest.raises(ValueError):
        call(writer)
    # Nothing was mutated: the increment stays empty.
    assert writer.list_objects_in_increment() == []
    assert (
        writer.get_fields(scoped_text_only=True)["Text1"].get("/V") == ""
    )


def test_invalid_batch_is_atomic():
    writer = PdfWriter(
        str(FORM_FROM_OO), incremental=True, form_allowlist=("Text1", "Text2")
    )
    with pytest.raises(ValueError):
        writer.update_page_form_field_values(
            None,
            {"Text1": "valid-looking", "Text2": 42},
            auto_regenerate=None,
        )
    assert writer.list_objects_in_increment() == []
    fields = writer.get_fields(scoped_text_only=True)
    assert fields["Text1"].get("/V") == ""
    assert fields["Text2"].get("/V") == ""
    # A later valid batch works.
    writer.update_page_form_field_values(None, {"Text1": "ok"}, auto_regenerate=None)
    assert writer.list_objects_in_increment() != []


def test_empty_batch_is_noop_and_emits_original_bytes():
    original = FORM_FROM_OO.read_bytes()
    writer = PdfWriter(
        str(FORM_FROM_OO), incremental=True, form_allowlist=("Text1", "Text2")
    )
    writer.update_page_form_field_values(None, {}, auto_regenerate=None)
    out = BytesIO()
    writer.write(out)
    assert out.getvalue() == original


# ---------------------------------------------------------------------------
# Write audit / three entry points
# ---------------------------------------------------------------------------


def test_stray_object_change_blocks_all_entry_points_until_reverted():
    writer = PdfWriter(
        str(FORM_FROM_OO), incremental=True, form_allowlist=("Text1",)
    )
    writer.update_page_form_field_values(None, {"Text1": "Good"}, auto_regenerate=None)
    good_ids = [ref.idnum for ref in writer.list_objects_in_increment()]

    writer.root_object[NameObject("/StrayMarker")] = TextStringObject("stray")

    with pytest.raises(ValueError):
        writer.list_objects_in_increment()

    out_write = BytesIO()
    with pytest.raises(ValueError):
        writer.write(out_write)
    assert out_write.getvalue() == b""

    out_stream = BytesIO()
    with pytest.raises(ValueError):
        writer.write_stream(out_stream)
    assert out_stream.getvalue() == b""

    # Revert the stray change -> writing works again.
    del writer.root_object[NameObject("/StrayMarker")]
    assert [ref.idnum for ref in writer.list_objects_in_increment()] == good_ids
    out = BytesIO()
    writer.write(out)
    reader = PdfReader(BytesIO(out.getvalue()))
    assert reader.get_fields(scoped_text_only=True)["Text1"]["/V"] == "Good"


def test_stray_new_object_blocks_writing_and_keeps_out_empty():
    writer = PdfWriter(
        str(FORM_FROM_OO), incremental=True, form_allowlist=("Text1",)
    )
    writer.update_page_form_field_values(None, {"Text1": "Good"}, auto_regenerate=None)
    writer._add_object(
        DictionaryObject({NameObject("/StrayNew"): TextStringObject("x")})
    )

    with pytest.raises(ValueError):
        writer.list_objects_in_increment()
    out = BytesIO()
    with pytest.raises(ValueError):
        writer.write(out)
    assert out.getvalue() == b""
    out2 = BytesIO()
    with pytest.raises(ValueError):
        writer.write_stream(out2)
    assert out2.getvalue() == b""


def test_legacy_writer_without_allowlist_has_no_audit():
    writer = PdfWriter(str(FORM_FROM_OO), incremental=True)
    writer.root_object[NameObject("/StrayMarker")] = TextStringObject("stray")
    # Legacy behavior: the changed object is reported, no ValueError.
    assert any(
        ref.idnum == writer.root_object.indirect_reference.idnum
        for ref in writer.list_objects_in_increment()
    )
    out = BytesIO()
    writer.write(out)
    assert out.getvalue().startswith(FORM_FROM_OO.read_bytes())


# ---------------------------------------------------------------------------
# Repeated fills and copy independence
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("path", [FORM_FROM_OO, FORM_ACROBAT])
def test_repeated_fills_produce_independent_copies(path):
    original = path.read_bytes()
    names = scoped_names(path)
    target = names[0]
    writer = PdfWriter(str(path), incremental=True, form_allowlist=names)
    copies = []
    for value in ("first", "second", "third"):
        writer.update_page_form_field_values(None, {target: value}, auto_regenerate=None)
        out = BytesIO()
        writer.write(out)
        copies.append(out.getvalue())

    for data, expected in zip(copies, ("first", "second", "third")):
        assert data.startswith(original)
        reader = PdfReader(BytesIO(data))
        assert reader.get_fields(scoped_text_only=True)[target]["/V"] == expected
    # The earlier buffers were not mutated by later writes.
    assert PdfReader(BytesIO(copies[0])).get_fields(
        scoped_text_only=True
    )[target]["/V"] == "first"
