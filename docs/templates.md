# Template-driven Blob and Queue integration

`examples/templates.lms` authors JSON using `_json_` blocks: request parameters,
blob content with metadata fields, a queue message, and a SharedKey permission
configuration. Context includes quotes, a backslash, Unicode, numbers, lists,
and literal `${opaque}` text. Assertions verify the values survive SDK storage
and retrieval without double interpolation. `expand()` constructs policy resource
paths, never JSON.

Run from the repository root after building azuresim and fetching lmazure:

```bash
npm ci --ignore-scripts --prefix scripts/compiler
LMSCRIPT_BIN="$PWD/scripts/compiler/node_modules/@lmctl-ai/lmctl/bin/lmscript" \
  python3 scripts/test-templates.py target/azuresim target/lmazure
# Development validation with the fresh mono engine:
LMSCRIPT_BIN="$HOME/lmctl-mono/bin/lmscript" \
  python3 scripts/test-templates.py target/azuresim target/lmazure
```

Use `.exe` suffixes for native Windows executables. The Python runner launches
the JavaScript compiler with Node, avoiding platform-specific shell wrappers.
Node 24 and Python 3.12 are used in CI. The exact compiler pin lives in `scripts/compiler/package.json`,
with its integrity hash in the npm lockfile; installation does not change the global lmctl.

The runner first checks the script without effects, then runs its `prepare`
phase in a temporary directory. The exact generated `auth.json` is passed to
azuresim's `--auth-config` equivalent environment setting. Two fresh servers
exercise open mode without credentials and enforce mode with a dummy SharedKey.
The script performs container creation, blob upload/download, queue creation,
message send/peek, and an enforce-only denied container deletion. It asserts
client success/error envelopes and round-trip payload fields. The runner also
checks HTTP 200 and body content, and HTTP 403 plus XML/error headers for both
permission denial and missing authentication. Processes and temporary files are
cleaned up even after failed assertions.

This follows Wave 11's native `lmazure --simulator` interface, using array-valued
`system()` calls without shell interpolation. That interface is not exposed by
lmazure's cloud DSL schema, so this example does not pretend to import a simulator
host schema. JSON blob and message payloads reach the real Azure SDK; resource
parameters become CLI arguments. Metadata here is part of the stored JSON blob,
not Azure blob metadata headers. No mock client or Azure account is involved.

All five native CI jobs run the example alongside the existing suites. The
owned Java response templates use text blocks and value-boundary JSON/XML
escaping through `ResponseTemplates`; upstream response code is unchanged.

## Wave 13 review and deeper checks

The review found that Wave 12 checked selected fields rather than full payload
content, and lacked a tampered signature and policy rotation. It already covered
open/enforce modes, vendor errors, non-JSON `expand()` paths, and hostile content.
The simulator CLI does not expose blob metadata/tag or queue-update operations;
we use its existing queue receive/delete operations to extend the tested lifecycle.

The suite now performs **20 SDK calls and 7 direct HTTP checks** per engine:

- Blob downloads and queue peek/receive must equal the complete sent payload.
  Python also compares blob and received queue bytes, including quotes,
  backslashes, Unicode and the literal `${opaque}` marker.
- Queue receive returns a message ID and receipt used in a `_json_` delete
  request. After deletion, peek must have no message.
- A `_json_` probe supplies method/path for a genuine SharedKey request. The
  runner flips one bit of the computed signature and asserts HTTP 403,
  `AuthenticationFailed` XML and error header, with no credential leakage.
- A second `_json_` policy overwrites the same auth file and denies blob reads.
  After restart with the same persisted store, the previously successful read
  returns `AuthorizationPermissionMismatch` through both SDK and HTTP. Restoring
  the original policy and restarting makes the same read return identical bytes.
- Rendered documents reject unresolved `${` placeholders, except the explicitly
  required `${opaque}` hostile-data marker. Removing that marker would contradict
  the byte-preservation fixture.

Template examples require lmscript >= 0.2.501 (or lmscript-mono >= 2026-12-01).
Every consumed `_json_` block is immediately followed by `name = name.value();`.
The former serialization shim is retired; engines <= 0.2.444 are unsupported.
The test runs locally under both mono and the global engine without modifying
that installation. UTF-8 file reads remain explicit for Windows. The SDK may
create an empty destination file before a denied download; the example asserts
that such a file contains no data.
