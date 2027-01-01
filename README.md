# `ldap_scim`

<!-- blood-libs:header:start -->
<p align="left"><a href="https://github.com/Blood-Libs/ldap-scim/actions/workflows/ci.yml"><img src="https://github.com/Blood-Libs/ldap-scim/actions/workflows/ci.yml/badge.svg" alt="CI"></a> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/blood-v0026.svg" alt="Blood v0.0.26"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/caps-empty.svg" alt="caps: []"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/unsafe-zero.svg" alt="0 unsafe"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/wasm-freestanding.svg" alt="wasm32 0 imports"> <img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/license-mit.svg" alt="MIT"> <a href="https://nerdofertas.com/"><img src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/badges/sponsor-nerd-ofertas.svg" alt="sponsor: Nerd Ofertas"></a></p>

> **Install (`Blood v0.0.26`):** `blood pkg add github:Blood-Libs/ldap-scim@v0.1.0 --name ldap_scim`
> **Docs & Benchmarks:** [blood-libs.github.io/ldap-scim/](https://blood-libs.github.io/ldap-scim/) · **Catalog:** [Blood-Libs Catalog](https://github.com/Blood-Libs/.github/blob/main/CATALOG.md) · **All 340 benchmarks:** [Blood-Libs/benchmarks](https://github.com/Blood-Libs/benchmarks) · **Category:** Web, HTTP & Wire Protocols

| Target | Blood `v0.0.26` | Rust `1.101` | Delta |
|---|---:|---:|---|
| Native x86_64 | 0.464 ms | 7.896 ms | **Blood 17.02× faster** |
| WASM32 `Oz` gz | 14.8 KiB | 205.3 KiB | -93% |
| Native ELF / RSS | 178.9 KiB / 1624 KiB | 1202.1 KiB / 3396 KiB | -85% ELF |
| LLVM Tests | 29/29 passed (0.90s) | N/A | `0 failed` |
<!-- blood-libs:header:end -->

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

<!-- blood-libs:benchmarks:start -->
## Benchmarks (Blood `v0.0.26` / pkg `v0.1.0` vs Rust `1.101`)

Measured on Linux x86_64 (AMD Ryzen 9 9950X3D, Ubuntu 24.04 Docker, Clang 18.1.3, LLD/`wasm-ld` 18.1.3, `rustc 1.101.0`, Node.js v22.24.0 V8, `wasm-opt` 108, `gzip -9 -n`) against `scim_v2` 1.1.0 using identical fixtures, identical FNV-1a 64-bit output checksums (`4126322700343785106`), ABBA interleaving, and `5×` liveness gates. Full harness and all 340 libraries: [`Blood-Libs/benchmarks`](https://github.com/Blood-Libs/benchmarks).

**Workload:** 85-ldap-scim Benchmark Workload (RFC 7644 §3.4.2.2 SCIM 2.0 Filter Parse & Canonical AST Traversal)

| Metric | Blood `v0.0.26` (`0 unsafe`) | Rust `1.101` (`lto=fat`) | Comparison |
|---|---:|---:|---|
| **Native x86_64 speed** (median, 15 ABBA) | 0.464 ms/call | 7.896 ms/call | **Blood 17.02× faster** |
| **Native Peak RSS** (`/usr/bin/time -v`) | 1624 KiB | 3396 KiB | -52% |
| **Native ELF binary** (stripped release) | 178.9 KiB | 1202.1 KiB | -85% |
| **Release build time** (cold) | 1.2s | 8.3s | 6.9× faster Blood build |
| **WASM32 speed** (Node V8, 0 host imports) | 0.834 ms/call | 11.992 ms/call | **Blood 14.39× faster** |
| **WASM32 `speed` size** (raw / `gzip -9 -n`) | 51.6 KiB / **18.9 KiB** | 732.0 KiB / 246.3 KiB | -92% gzip |
| **WASM32 `size + wasm-opt -Oz`** (raw / gz) | 35.9 KiB / **14.8 KiB** | 584.5 KiB / 205.3 KiB | -93% gzip |
| **Native LLVM test suite** (`--engine native`) | `ok listed=0 picked=29 executed=29 passed=29 failed=0 skipped=0 refused=0` (0.90s) | — | 0 failed, 0 refused |

> **Honest note:** **Blood is 17.02× faster natively** (`0.464 ms` vs `7.896 ms`) and **Blood is 14.39× faster in WASM32** (-93% `Oz` gz), with `0 unsafe`, `caps: []`, -85% native ELF, and -52% Peak RSS.
<!-- blood-libs:benchmarks:end -->

<!-- blood-libs:sponsor:start -->
## Sponsor

<p align="center">
  <a href="https://nerdofertas.com/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-light.svg">
      <img alt="Maintained and sponsored by Nerd Ofertas (nerdofertas.com)" src="https://raw.githubusercontent.com/Blood-Libs/.github/main/assets/sponsor-strip-light.svg" width="100%">
    </picture>
  </a>
</p>

Maintained and sponsored by [Nerd Ofertas](https://nerdofertas.com/).
<!-- blood-libs:sponsor:end -->

## License

Licensed under the **MIT License** — see [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md).
