# Third-Party Notices and Specification References

`ldap_scim` (`github:Blood-Libs/ldap-scim`) is a 100% independent, clean-room implementation written in pure Blood `v0.0.26` (`caps: []`, zero `unsafe`, zero `extern service`, zero I/O, zero external dependencies, compatible with native LLVM targets, the Blood BIR VM, and freestanding `wasm32-unknown-unknown`). No MPL, GPL, or third-party source code was copied or translated.

## Open IETF Specifications Implemented

### 1. IETF RFC 4514 — Lightweight Directory Access Protocol (LDAP): String Representation of Distinguished Names
- **Reference:** K. Zeilenga (Ed.), *Lightweight Directory Access Protocol (LDAP): String Representation of Distinguished Names*, IETF RFC 4514, June 2006 (<https://datatracker.ietf.org/doc/html/rfc4514>)
- **Scope:** Full ABNF Distinguished Name (`Dn`), Relative Distinguished Name (`Rdn`, including multi-valued `+`-separated RDNs), and Attribute Value Assertion (`Ava`) parser & canonical serializer (`Dn.to_str`, `Dn.canonical_str`); descriptive attribute types (`descr`) and numeric OIDs (`numericoid`); BER `#hexstring` values; special escapes (`\"`, `\+`, `\,`, `\;`, `\<`, `\>`, `\\`, `\ `, `\#`, `\=`) and `\XX` hex-pair decoding; anti-DN-injection escaping (`escape_dn_value`); canonical equality, `parent()`, `is_descendant_of()`; and zero-allocation validation (`is_valid_dn` verified under `@budget(max_heap_allocs: 0)`).

### 2. IETF RFC 4515 — Lightweight Directory Access Protocol (LDAP): String Representation of Search Filters
- **Reference:** M. Smith (Ed.) & T. Howes, *Lightweight Directory Access Protocol (LDAP): String Representation of Search Filters*, IETF RFC 4515, June 2006 (<https://datatracker.ietf.org/doc/html/rfc4515>)
- **Scope:** Complete filter AST (`And`, `Or`, `Not`, `Present`, `Eq`, `Approx`, `Gte`, `Lte`, `Substring`, `Extensible`), hex escapes (`\XX`), anti-filter-injection escaping (`escape_filter_value`), configurable recursion depth guard (`max_depth = 64`), canonical formatter (`to_str`), and deterministic evaluator (`eval_ldap_filter`) over `LdapEntry`.

### 3. IETF RFC 2849 — The LDAP Data Interchange Format (LDIF) Technical Specification
- **Reference:** G. Good, *The LDAP Data Interchange Format (LDIF) - Technical Specification*, IETF RFC 2849, June 2000 (<https://datatracker.ietf.org/doc/html/rfc2849>)
- **Scope:** Full LDIF parser & canonical writer (`format_ldif`) with RFC 2849 line folding/unfolding (CRLF & LF, single-space continuations), `#` comments, `version: 1`, content records (`LdifEntry`), change records (`add`, `delete`, `modify` with `add`/`delete`/`replace` + `-` separator, `modrdn`, `moddn` with `newrdn`/`deleteoldrdn`/`newsuperior`, and `control:`), Base64 (`attr::` and `dn::`), pure URL value metadata (`attr:<`, zero I/O), automatic 76-column folding, and auto-Base64 for non-`SAFE-STRING` values.

### 4. IETF RFC 7644 — System for Cross-domain Identity Management (SCIM): Protocol (v2.0)
- **Reference:** P. Hunt (Ed.), K. Grizzle, M. Ansari, E. Wahlstroem, & C. Mortimore, *System for Cross-domain Identity Management (SCIM): Protocol*, IETF RFC 7644, September 2015 (<https://datatracker.ietf.org/doc/html/rfc7644>)
- **Scope:**
  - **§3.4.2.2 Filtering:** Full `ScimFilter` AST (`And`, `Or`, `Not`, `Compare`, `Present`, `ValuePath`), all case-insensitive operators (`eq`, `ne`, `co`, `sw`, `ew`, `pr`, `gt`, `ge`, `lt`, `le`), precedence `(...) > not > and > or`, URN schema-prefixed attribute paths, JSON primitive comparison values, `max_depth = 64` guard, canonical formatter (`to_str`), and deterministic evaluation (`eval_scim_filter`) over `std.json.Value`.
  - **§3.5.2 Modifying with PATCH (`PatchOp`):** Full `ScimPath` parser (`displayName`, `name.familyName`, URN-prefixed paths, array value-selection filters `emails[type eq "work"].value`, `members[value eq "u1"]`), JSON request parser (`parse_scim_patch_request`), and immutable patch engine (`apply_scim_patch`) implementing `add`, `remove`, and `replace` (§3.5.2.1–§3.5.2.3) including deduplication, complex-object merging, and `noTarget` enforcement.
