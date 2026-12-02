# Copyright (c) 2006, Mathieu Fenniak
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are
# met:
#
# * Redistributions of source code must retain the above copyright notice,
# this list of conditions and the following disclaimer.
# * Redistributions in binary form must reproduce the above copyright notice,
# this list of conditions and the following disclaimer in the documentation
# and/or other materials provided with the distribution.
# * The name of the author may not be used to endorse or promote products
# derived from this software without specific prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
# AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
# ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
# LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
# CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
# SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
# INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
# CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
# ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
# POSSIBILITY OF SUCH DAMAGE.

"""
Helpers for removing selected embedded files from a document.

The entry point :func:`strip_attachments` is used by
:meth:`pypdf.PdfReader.write_without_attachments`. It operates on a cloned
:class:`~pypdf.PdfWriter` and removes every attachment item that points to a
file specification whose embedded content matches one of the SHA-256 digests
of the deny list.
"""
from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterator
from typing import TYPE_CHECKING, cast

from pypdf.errors import PdfReadError
from pypdf.generic import (
    ArrayObject,
    DictionaryObject,
    IndirectObject,
    NameObject,
    PdfObject,
    StreamObject,
    TextStringObject,
    is_null_or_none,
)

if TYPE_CHECKING:
    from pypdf._writer import PdfWriter

_HEX_DIGITS = frozenset("0123456789abcdef")
_RegisterCallback = Callable[[object], None]


def validate_deny_sha256(deny_sha256: tuple[str, ...]) -> None:
    """
    Validate the ``deny_sha256`` argument.

    Args:
        deny_sha256: The tuple of SHA-256 digests provided by the caller.

    Raises:
        ValueError: If the argument is not a tuple or contains an entry that
            is not a 64 character long lowercase hexadecimal string.

    """
    if not isinstance(deny_sha256, tuple):
        raise ValueError(
            "deny_sha256 must be a tuple of 64 character lowercase "
            "hexadecimal SHA-256 strings"
        )
    for digest in deny_sha256:
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(char not in _HEX_DIGITS for char in digest)
        ):
            raise ValueError(
                f"Invalid SHA-256 digest {digest!r}: expected a 64 character "
                "lowercase hexadecimal string"
            )


def _resolve(obj: object) -> object:
    """Resolve an indirect reference, returning the object itself otherwise."""
    if isinstance(obj, IndirectObject):
        return obj.get_object()
    return obj


def _as_array(obj: object) -> ArrayObject | None:
    """Resolve an optional array reference, returning None for other types."""
    obj = _resolve(obj)
    return obj if isinstance(obj, ArrayObject) else None


def _iter_embedded_streams(
    filespec: DictionaryObject,
) -> Iterator[PdfObject]:
    """Yield every embedded file stream referenced by a file specification."""
    ef = _resolve(filespec.raw_get("/EF")) if "/EF" in filespec else None
    if isinstance(ef, DictionaryObject):
        yield from ef.values()
    related = _resolve(filespec.raw_get("/RF")) if "/RF" in filespec else None
    if isinstance(related, DictionaryObject):
        for related_array in related.values():
            resolved_array = _as_array(related_array)
            if resolved_array is not None:
                yield from resolved_array


def _embedded_stream_digests(filespec: DictionaryObject) -> set[str]:
    """
    Compute the SHA-256 digests of every embedded stream of a filespec.

    Args:
        filespec: A file specification dictionary.

    Returns:
        The set of lowercase hexadecimal SHA-256 digests of the decoded
        embedded file streams.

    Raises:
        PdfReadError: If an embedded file stream cannot be read or decoded.

    """
    digests: set[str] = set()
    for value in _iter_embedded_streams(filespec):
        stream = _resolve(value)
        if is_null_or_none(stream):
            continue
        if not isinstance(stream, StreamObject):
            raise PdfReadError(
                "/EF entry of file specification does not point to a stream: "
                f"{filespec!r}"
            )
        try:
            data = stream.get_data()
        except PdfReadError:
            raise
        except Exception as exc:
            raise PdfReadError(
                f"Embedded file stream cannot be read or decoded: {exc}"
            ) from exc
        digests.add(hashlib.sha256(data).hexdigest())
    return digests


def _prune_name_node(
    node: DictionaryObject,
    denied_filespecs: set[int],
) -> bool:
    """
    Remove denied entries from one name tree node in place.

    Args:
        node: A name tree node (root, intermediate or leaf node).
        denied_filespecs: ``id()`` values of denied file specification
            dictionaries.

    Returns:
        True if the node is now empty, False otherwise.

    """
    kids = _as_array(node.get("/Kids"))
    if kids is not None:
        return _prune_intermediate_node(node, kids, denied_filespecs)

    names = _as_array(node.get("/Names"))
    if names is None:
        return True
    surviving = ArrayObject()
    for index in range(0, len(names), 2):
        filespec = _resolve(names[index + 1])
        if isinstance(filespec, DictionaryObject) and id(filespec) in denied_filespecs:
            continue
        surviving.append(names[index])
        surviving.append(names[index + 1])
    if not surviving:
        del node[NameObject("/Names")]
        node.pop(NameObject("/Limits"), None)
        return True
    node[NameObject("/Names")] = surviving
    if "/Limits" in node:
        node[NameObject("/Limits")] = ArrayObject(
            [cast(TextStringObject, surviving[0]), cast(TextStringObject, surviving[-2])]
        )
    return False


def _prune_intermediate_node(
    node: DictionaryObject,
    kids: ArrayObject,
    denied_filespecs: set[int],
) -> bool:
    """Prune the /Kids branch of a name tree node."""
    surviving_kids = ArrayObject()
    for kid_ref in kids:
        kid = cast(DictionaryObject, kid_ref.get_object())
        if not _prune_name_node(kid, denied_filespecs):
            surviving_kids.append(kid_ref)
    if not surviving_kids:
        del node[NameObject("/Kids")]
        node.pop(NameObject("/Limits"), None)
        return True
    node[NameObject("/Kids")] = surviving_kids
    if "/Limits" in node:
        first_kid = cast(DictionaryObject, surviving_kids[0].get_object())
        last_kid = cast(DictionaryObject, surviving_kids[-1].get_object())
        first_limits = cast(ArrayObject, first_kid["/Limits"])
        last_limits = cast(ArrayObject, last_kid["/Limits"])
        node[NameObject("/Limits")] = ArrayObject(
            [first_limits[0], last_limits[1]]
        )
    return False


def _filter_filespec_array(
    array: ArrayObject,
    denied_filespecs: set[int],
) -> ArrayObject:
    """Return a copy of a filespec array without denied entries."""
    surviving = ArrayObject()
    for entry in array:
        filespec = _resolve(entry)
        if isinstance(filespec, DictionaryObject) and id(filespec) in denied_filespecs:
            continue
        surviving.append(entry)
    return surviving


def _collect_filespecs(writer: PdfWriter) -> list[DictionaryObject]:
    """Collect all file specifications reachable from attachment locations."""
    root = writer.root_object
    filespecs: list[DictionaryObject] = []
    seen: set[int] = set()

    def register(obj: object) -> None:
        filespec = _resolve(obj)
        if isinstance(filespec, DictionaryObject) and id(filespec) not in seen:
            seen.add(id(filespec))
            filespecs.append(filespec)
    names = _resolve(root.get("/Names"))
    if isinstance(names, DictionaryObject):
        embedded_files = _resolve(names.get("/EmbeddedFiles"))
        if isinstance(embedded_files, DictionaryObject):
            _register_name_tree_filespecs(embedded_files, register)

    root_af = _as_array(root.get("/AF"))
    if root_af is not None:
        for entry in root_af:
            register(entry)

    for page in writer.pages:
        page_af = _as_array(page.get("/AF"))
        if page_af is not None:
            for entry in page_af:
                register(entry)
        annots = _as_array(page.get("/Annots"))
        if annots is None:
            continue
        for annot_ref in annots:
            annot = cast(DictionaryObject, annot_ref.get_object())
            if annot.get("/Subtype") == "/FileAttachment" and "/FS" in annot:
                register(annot.raw_get("/FS"))
    return filespecs


def _register_name_tree_filespecs(
    root_node: DictionaryObject,
    register: _RegisterCallback,
) -> None:
    """Walk a name tree and register every referenced file specification."""
    stack = [root_node]
    while stack:
        node = stack.pop()
        kids = _as_array(node.get("/Kids"))
        if kids is not None:
            stack.extend(cast(DictionaryObject, kid.get_object()) for kid in kids)
        names = _as_array(node.get("/Names"))
        if names is not None:
            for index in range(1, len(names), 2):
                register(names[index])


def _classify_filespecs(
    filespecs: list[DictionaryObject],
    denied_digests: set[str],
) -> tuple[set[int], set[int]]:
    """Split filespecs and their streams into denied sets."""
    denied_filespecs: set[int] = set()
    denied_streams: set[int] = set()
    for filespec in filespecs:
        if not (_embedded_stream_digests(filespec) & denied_digests):
            continue
        denied_filespecs.add(id(filespec))
        for stream_ref in _iter_embedded_streams(filespec):
            stream = _resolve(stream_ref)
            if isinstance(stream, StreamObject):
                denied_streams.add(id(stream))
    return denied_filespecs, denied_streams


def _prune_name_tree(writer: PdfWriter, denied_filespecs: set[int]) -> None:
    """Remove denied entries from the /Names /EmbeddedFiles name tree."""
    root = writer.root_object
    names = _resolve(root.get("/Names"))
    if not isinstance(names, DictionaryObject):
        return
    embedded_files = _resolve(names.get("/EmbeddedFiles"))
    if not isinstance(embedded_files, DictionaryObject):
        return
    if _prune_name_node(embedded_files, denied_filespecs):
        del names[NameObject("/EmbeddedFiles")]
        if not names:
            del root[NameObject("/Names")]


def _prune_associated_files(writer: PdfWriter, denied_filespecs: set[int]) -> None:
    """Remove denied entries from document- and page-level /AF arrays."""
    root = writer.root_object
    root_af = _as_array(root.get("/AF"))
    if root_af is not None:
        surviving = _filter_filespec_array(root_af, denied_filespecs)
        if surviving:
            root[NameObject("/AF")] = surviving
        else:
            del root[NameObject("/AF")]

    for page in writer.pages:
        page_af = _as_array(page.get("/AF"))
        if page_af is not None:
            surviving = _filter_filespec_array(page_af, denied_filespecs)
            if surviving:
                page[NameObject("/AF")] = surviving
            else:
                del page[NameObject("/AF")]


def _prune_annotations(writer: PdfWriter, denied_filespecs: set[int]) -> None:
    """Remove denied /FileAttachment annotations from every page."""
    for page in writer.pages:
        annots = _as_array(page.get("/Annots"))
        if annots is None:
            continue
        surviving_annots = ArrayObject()
        for annot_ref in annots:
            annot = cast(DictionaryObject, annot_ref.get_object())
            filespec = None
            if annot.get("/Subtype") == "/FileAttachment" and "/FS" in annot:
                filespec = _resolve(annot.raw_get("/FS"))
            if (
                isinstance(filespec, DictionaryObject)
                and id(filespec) in denied_filespecs
            ):
                continue
            surviving_annots.append(annot_ref)
        if surviving_annots:
            page[NameObject("/Annots")] = surviving_annots
        else:
            del page[NameObject("/Annots")]


def _detach_denied_streams(writer: PdfWriter, denied_streams: set[int]) -> None:
    """Remove denied streams from the writer object list."""
    for index, obj in enumerate(writer._objects):
        if obj is not None and id(obj) in denied_streams:
            writer._objects[index] = None


def strip_attachments(writer: PdfWriter, deny_sha256: tuple[str, ...]) -> set[int]:
    """
    Remove attachments matching the deny list from a cloned writer.

    Args:
        writer: A writer holding a full clone of the source document.
        deny_sha256: Tuple of lowercase hexadecimal SHA-256 digests. An empty
            tuple means that nothing is removed.

    Returns:
        The set of ``id()`` values of embedded file streams that belonged to
        denied file specifications and must not be written.

    Raises:
        PdfReadError: If an embedded file stream cannot be read or decoded,
            or if a retained object still references a denied embedded file
            stream.

    """
    if not deny_sha256:
        return set()

    filespecs = _collect_filespecs(writer)
    denied_filespecs, denied_streams = _classify_filespecs(
        filespecs, set(deny_sha256)
    )
    if not denied_filespecs:
        return set()

    _prune_name_tree(writer, denied_filespecs)
    _prune_associated_files(writer, denied_filespecs)
    _prune_annotations(writer, denied_filespecs)
    _detach_denied_streams(writer, denied_streams)
    _assert_no_dangling_references(writer, denied_filespecs)
    return denied_streams


def _assert_no_dangling_references(
    writer: PdfWriter,
    denied_filespecs: set[int],
) -> None:
    """
    Ensure no retained object references a removed embedded file stream.

    Denied file specification dictionaries are themselves detached from all
    attachment locations, so references found below them are not considered.

    Args:
        writer: The cloned writer after the attachment items were removed.
        denied_filespecs: ``id()`` values of denied file specification
            dictionaries.

    Raises:
        PdfReadError: If a retained object still points to a removed stream.

    """
    nulled_slots = {
        index + 1 for index, obj in enumerate(writer._objects) if obj is None
    }
    roots = [writer.root_object]
    info = getattr(writer, "_info_obj", None)
    if info is not None:
        roots.append(info)
    for root in roots:
        stack: list[object] = [root]
        visited: set[int] = set()
        while stack:
            current = stack.pop()
            if isinstance(current, IndirectObject):
                if current.pdf is writer and current.idnum in nulled_slots:
                    raise PdfReadError(
                        "A retained object still references an embedded file "
                        "stream selected for removal"
                    )
                current = current.get_object()
            if (
                isinstance(current, DictionaryObject)
                and id(current) in denied_filespecs
            ):
                continue
            marker = id(current)
            if marker in visited:
                continue
            visited.add(marker)
            if isinstance(current, DictionaryObject):
                stack.extend(current.raw_get(key) for key in current)
            elif isinstance(current, ArrayObject):
                stack.extend(current)
