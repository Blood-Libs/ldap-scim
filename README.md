# `ldap_scim`

Pure Blood `v0.0.26` enterprise IAM & directory standards library implementing **IETF RFC 4514 (LDAP Distinguished Names)**, **IETF RFC 4515 (LDAP Search Filters)**, **IETF RFC 2849 (LDIF)**, and **IETF RFC 7644 (SCIM 2.0 Filtering & PatchOp Engine)**.

- **Absolute purity:** `caps: []`, **0 `unsafe`**, **0 `extern service`**, **0 external dependencies** (Blood `std` + `std.json` + `std.enc` only).
- **Portable everywhere:** Runs identically on native LLVM targets, the Blood BIR VM, and freestanding `wasm32-unknown-unknown` with zero OS/network/disk I/O.
- **Security by construction:** First-class anti-injection helpers (`escape_dn_value` and `escape_filter_value`), strict RFC grammars, and `max_depth = 64` recursion ceilings on both LDAP and SCIM filter parsers/evaluators.
- **Zero-allocation DN validation:** `is_valid_dn` and `is_valid_dn_bytes` are proved under `@budget(max_heap_allocs: 0)` with exact parity against `parse_dn`.
- **Thoroughly verified:** Official RFC test vectors (RFC 4514 §4, all 17 RFC 4515 §4 filters, RFC 2849 Examples 1–7, RFC 7644 §3.4.2.2 & §3.5.2) plus 5 `std.Tape` property & arbitrary-byte fuzzing suites.

## Installation

```sh
blood pkg add github:Blood-Libs/ldap-scim@v0.1.0
```

## Quick Examples

### RFC 4514 — LDAP Distinguished Names (DN)

```blood
// Parse official RFC 4514 DNs (multi-valued RDNs, OIDs, #hexstring, UTF-8 hex escapes)
let dn: ldap_scim.Dn = ldap_scim.parse_dn("CN=Alice+UID=123,OU=Engineering,DC=example,DC=com")?
let base: ldap_scim.Dn = ldap_scim.parse_dn("dc=example,dc=com")?
assert ldap_scim.is_valid_dn("CN=Lu\\C4\\8Di\\C4\\87") // verified 0 heap allocs!
assert dn.is_descendant_of(base)
assert dn.equals_canonical(ldap_scim.parse_dn("uid=123+cn=alice,ou=engineering,dc=example,dc=com")?)

// Prevent LDAP DN injection
let safe_cn: str = ldap_scim.escape_dn_value("alice,ou=Admins,dc=corp")
let safe_dn: ldap_scim.Dn = ldap_scim.parse_dn("cn=${safe_cn},dc=example,dc=com")?
assert safe_dn.len() == 3u64
```

### RFC 4515 — LDAP Search Filters & Deterministic Evaluator

```blood
// Prevent LDAP filter injection
let safe_uid: str = ldap_scim.escape_filter_value("*)(uid=*))(|(uid=*")
let filter: ldap_scim.LdapFilter = ldap_scim.parse_ldap_filter("(&(objectClass=person)(|(sn=Jensen)(cn=Babs J*)))")?

let entry: ldap_scim.LdapEntry = ldap_scim.LdapEntry.with_dn(ldap_scim.parse_dn("uid=bjensen,ou=Eng,dc=example,dc=com")?)
entry.add_str("objectClass", "Person")
entry.add_str("cn", "Babs Jensen")
entry.add_str("sn", "Jensen")
assert ldap_scim.eval_ldap_filter(filter, entry)
assert ldap_scim.eval_ldap_filter(ldap_scim.parse_ldap_filter("(ou:dn:=eng)")?, entry)
```

### RFC 2849 — LDIF Parser & Canonical Writer

```blood
let raw_ldif: str = "version: 1\ndn:: b3U95Za25qWt6YOoLG89QWlyaXVz\nou:: 5Za25qWt6YOo\nou;lang-en: Sales\n"
let doc: ldap_scim.LdifDocument = ldap_scim.parse_ldif(raw_ldif)?
assert doc.entries()[0u64].dn == "ou=営業部,o=Airius"

// Canonical writer folds lines at 76 columns and auto-Base64-encodes unsafe bytes
let out: str = ldap_scim.format_ldif(doc)
assert ldap_scim.parse_ldif(out)? == doc
```

### RFC 7644 — SCIM 2.0 Filter Evaluator & PatchOp Engine

```blood
let user: std.json.Value = std.json.Value.parse("""
{
  "schemas": [
    "urn:ietf:params:scim:schemas:core:2.0:User",
    "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
  ],
  "userName": "bjensen",
  "emails": [
    { "type": "work", "value": "bjensen@example.com", "primary": true },
    { "type": "home", "value": "babs@jensen.org", "primary": false }
  ],
  "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {
    "department": "Eng"
  }
}
""")?

// Evaluate SCIM 2.0 valuePath & URN extension filters
let f: ldap_scim.ScimFilter = ldap_scim.parse_scim_filter(
    "emails[type eq \"work\" and value co \"@example.com\"] and urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department eq \"eng\""
)?
assert ldap_scim.eval_scim_filter(f, user)

// Apply RFC 7644 §3.5.2 PatchOp mutations immutably
let ops: Vec<ldap_scim.PatchOperation> = [
    ldap_scim.PatchOperation.replace(
        .Some(ldap_scim.parse_scim_path("emails[type eq \"work\"].value")?),
        .Str { value: "barbara@example.com" },
    ),
]
let patched: std.json.Value = ldap_scim.apply_scim_patch(user, ops.view_of())?
assert ldap_scim.eval_scim_filter(ldap_scim.parse_scim_filter("emails[type eq \"work\" and value eq \"barbara@example.com\"]")?, patched)
```

## API Surface

| Module | Key Types & Functions |
|---|---|
| `dn.blood` | `Dn`, `Rdn`, `Ava`, `AvaValue`, `parse_dn`, `parse_dn_bytes`, `parse_rdn`, `Dn.to_str`, `Dn.canonical_str`, `Dn.equals_canonical`, `Dn.is_descendant_of`, `Dn.is_descendant_or_equal`, `Dn.parent`, `escape_dn_value`, `escape_dn_bytes`, `is_valid_dn` *(0-alloc)*, `is_valid_dn_bytes` *(0-alloc)* |
| `ldap_filter.blood` | `LdapFilter`, `LdapAttribute`, `LdapEntry`, `parse_ldap_filter`, `parse_ldap_filter_bytes`, `parse_ldap_filter_with_max_depth`, `LdapFilter.to_str`, `escape_filter_value`, `escape_filter_bytes`, `eval_ldap_filter` |
| `ldif.blood` | `LdifDocument`, `LdifRecord`, `LdifEntry`, `LdifChangeRecord`, `LdifChangeType`, `LdifModification`, `LdifModOp`, `LdifControl`, `LdifAttr`, `LdifValue`, `parse_ldif`, `parse_ldif_bytes`, `format_ldif`, `format_ldif_with_width`, `is_ldif_safe_bytes`, `LdifEntry.to_ldap_entry` |
| `scim.blood` | `ScimFilter`, `ScimCompareOp`, `ScimValue`, `ScimAttrPath`, `ScimPath`, `PatchOpKind`, `PatchOperation`, `parse_scim_filter`, `parse_scim_filter_bytes`, `parse_scim_filter_with_max_depth`, `ScimFilter.to_str`, `eval_scim_filter`, `parse_scim_path`, `parse_scim_path_bytes`, `ScimPath.to_str`, `parse_scim_patch_op`, `parse_scim_patch_request`, `apply_scim_patch`, `apply_scim_patch_op` |
| `error.blood` | `LdapScimError` (`@derive(Copy, Eq, Show)` with `.format()`) |

## Specification Coverage

| Specification | Coverage | Verification |
|---|---|---|
| **RFC 4514** (LDAP DNs) | **100%** — multi-valued RDNs, `descr` & `numericoid`, BER `#hexstring`, all special escapes + `\XX` UTF-8/byte decoding, minimal §2.4 serializer, canonical equality/hierarchy, anti-injection escaping, 0-alloc validator | RFC 4514 §4 vectors, anti-injection tests, `@budget(max_heap_allocs: 0)` proof, `std.Tape` round-trip & parity fuzzing |
| **RFC 4515** (LDAP Filters) | **100%** — `And`/`Or`/`Not`/`Present`/`Eq`/`Approx`/`Gte`/`Lte`/`Substring`/`Extensible` (`:dn`, `:matchingRule`, attribute options), hex escapes, `max_depth = 64`, anti-injection escaping, deterministic evaluator | All 17 RFC 4515 §4 official examples, depth guard, evaluator, anti-injection & `std.Tape` round-trip/fuzzing |
| **RFC 2849** (LDIF) | **100%** — line folding/unfolding (CRLF/LF), `#` comments, `version: 1`, content & change records (`add`/`delete`/`modify`/`modrdn`/`moddn` + `control:`), Base64 `::` & `dn::`, URL `:<` metadata, 76-col folding & auto-Base64 writer | RFC 2849 Examples 1–7, 76-col & auto-Base64 tests, `LdifEntry -> LdapEntry` bridge, `std.Tape` round-trip/fuzzing |
| **RFC 7644** (SCIM 2.0 §3.4.2.2 & §3.5.2) | **100%** — all 10 filter operators (case-insensitive), `(...) > not > and > or`, URN schema paths, `valuePath`, `max_depth = 64`, `std.json.Value` evaluator, full `PatchOp` (`add`/`remove`/`replace`, URN paths, pathless merges, valuePath array filters, `noTarget`) | RFC 7644 §3.4.2.2 official filters, PatchOp JSON request & error tests, `std.Tape` round-trip/fuzzing |

## Known Limitations & Scope Notes

- **Network/Transport Protocol:** By design (`caps: []`), LDAP BER wire-protocol transport (RFC 4511) and HTTP SCIM server/client transport are outside the pure library core.
- **LDIF External URLs (`:<`):** External file/HTTP URLs in LDIF (`jpegphoto:< file:///...`) are preserved cleanly as `LdifValue.Url(str)` metadata and are never dereferenced (preserving purity and preventing SSRF/local file disclosure).
- **Locale/Unicode Collation:** Case-insensitive matching in DN canonical equality, LDAP filter evaluation, and SCIM string operators uses deterministic ASCII case-folding; full Unicode case-folding / schema-specific `caseExact` metadata requires an external SCIM schema registry.

## License

Licensed under the **MIT License** — see [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md).
