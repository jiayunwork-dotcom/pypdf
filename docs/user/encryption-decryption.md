# Encryption and Decryption of PDFs

PDF encryption makes use of [`RC4`](https://en.wikipedia.org/wiki/RC4) and
[`AES`](https://en.wikipedia.org/wiki/Advanced_Encryption_Standard) algorithms
with different key length. `pypdf` supports all of them until `PDF-2.0`, which
is the latest PDF standard.

`pypdf` use an extra dependency to do encryption or decryption for `AES` algorithms.
We recommend [`pyca/cryptography`](https://cryptography.io/en/latest/). Alternatively,
you can use [`pycryptodome`](https://pypi.org/project/pycryptodome/).

```{note}
Please see the note in the [installation guide](installation.md)
for installing the extra dependencies if interacting with PDFs that use AES.
```

## Encrypt

You can encrypt a PDF by using a password:

```python
from pypdf import PdfReader, PdfWriter

reader = PdfReader("example.pdf")
writer = PdfWriter(clone_from=reader)

# Add a password to the new PDF
writer.encrypt("my-secret-password", algorithm="AES-256")

# Save the new PDF to a file
with open("encrypted-pdf.pdf", "wb") as f:
    writer.write(f)
```

The algorithm can be one of `RC4-40`, `RC4-128`, `AES-128`, `AES-256-R5`, `AES-256`.
We recommend using `AES-256-R5`.

```{warning}
pypdf uses `RC4` by default for compatibility if you omit the "algorithm" parameter.
Since `RC4` is insecure, you should use `AES` algorithms.
```

`encrypt()` takes two different passwords:

- the **user password** (`user_password`) is required to open the document and
  applies the restrictions given by `permissions_flag`;
- the **owner password** (`owner_password`) opens the document without those
  restrictions. If it is omitted (or `None`), it defaults to the user password.

After a successful `encrypt()` call, `writer.is_encrypted` is `True` and
`writer.user_access_permissions` reports the current permission bits as a
`UserAccessPermissions` flag set:

```python
from pypdf import PdfWriter
from pypdf.constants import UserAccessPermissions

writer = PdfWriter()
writer.encrypt(
    user_password="reader-password",
    owner_password="owner-password",
    algorithm="AES-256",
    permissions_flag=(
        UserAccessPermissions.PRINT | UserAccessPermissions.EXTRACT
    ),
)

print(writer.is_encrypted)  # True
print(writer.user_access_permissions)
# UserAccessPermissions.PRINT|UserAccessPermissions.EXTRACT
```

Passing an unsupported algorithm name raises `ValueError`; the previous
encryption configuration (if any) is left unchanged and can still be queried
and written.

### Writing several encrypted copies from one writer

A single configured `PdfWriter` can produce encrypted copies of several source
documents. Clone each unencrypted manuscript into the writer with
`clone_document_from_reader()` and write every copy to a **fresh**
`io.BytesIO` (or a newly opened file). Only the document content is replaced;
the passwords, algorithm and permissions stay in effect. The writer keeps the
file identifier paired with the encryption key, so manuscripts whose `/ID`
arrays differ still produce self-consistent encrypted files:

```python
import io
from pypdf import PdfReader, PdfWriter
from pypdf.constants import UserAccessPermissions

writer = PdfWriter()
writer.encrypt(
    user_password="archive-user",
    owner_password="archive-owner",
    algorithm="AES-256",
    permissions_flag=(
        UserAccessPermissions.PRINT
        | UserAccessPermissions.MODIFY
        | UserAccessPermissions.EXTRACT
    ),
)

for manuscript in ("manuscript-1.pdf", "manuscript-2.pdf"):
    reader = PdfReader(manuscript)
    # Swap the content of the writer; the encryption configuration persists.
    writer.clone_document_from_reader(reader)

    # Optional: merge identical objects before writing. This may be called
    # repeatedly, including before and after encrypt().
    writer.compress_identical_objects()

    # Always use a new, empty buffer for each write.
    output = io.BytesIO()
    writer.write(output)

    with open(f"encrypted-{manuscript}", "wb") as f:
        f.write(output.getvalue())
```

Each generated file references the current encryption dictionary (which is
written as an ordinary, unencrypted object). You can verify the result with
`PdfReader`: the user password resolves to
`PasswordType.USER_PASSWORD`, the owner password to
`PasswordType.OWNER_PASSWORD`, and `reader.user_access_permissions` matches
the flags configured on the writer.

### Rotating passwords, algorithm and permissions

Calling `encrypt()` again on the same writer replaces the active
configuration for subsequently written copies. Copies already written to disk
(or to earlier buffers) keep working with the passwords that were in effect
when they were produced; retired passwords no longer open the new copies:

```python
# First batch: AES-256 with the archival passwords.
writer.encrypt(
    user_password="archive-user",
    owner_password="archive-owner",
    algorithm="AES-256",
    permissions_flag=UserAccessPermissions.PRINT | UserAccessPermissions.EXTRACT,
)
writer.clone_document_from_reader(PdfReader("manuscript-1.pdf"))
first_copy = io.BytesIO()
writer.write(first_copy)  # opens with "archive-user" / "archive-owner"

# Rotate everything at once: new passwords, algorithm and permissions.
writer.encrypt(
    user_password="rotated-user",
    owner_password="rotated-owner",
    algorithm="RC4-128",
    permissions_flag=UserAccessPermissions.PRINT,
)
writer.clone_document_from_reader(PdfReader("manuscript-2.pdf"))
rotated_copy = io.BytesIO()
writer.write(rotated_copy)  # opens only with "rotated-user" / "rotated-owner"
```

`RC4-128`, `AES-128` and `AES-256` (as well as `RC4-40` and
`AES-256-R5`) are all supported for writing. Unencrypted documents and
incremental writes are unaffected by these encryption workflows.

## Decrypt

You can decrypt a PDF using the appropriate password:

```python
from pypdf import PdfReader, PdfWriter

reader = PdfReader("encrypted-pdf.pdf")

if reader.is_encrypted:
    reader.decrypt("my-secret-password")

writer = PdfWriter(clone_from=reader)

# Save the new PDF to a file
with open("decrypted-pdf.pdf", "wb") as f:
    writer.write(f)
```
