# Changelog

All notable changes to `ldap_scim` are documented in this file.

## [0.1.0] - 2026-12-30

### Added
- **RFC 4514 LDAP Distinguished Names (`dn.blood`):**
  - Strict parser supporting descriptive attribute types (`descr`), numeric OIDs (`numericoid`), multi-valued RDNs (`cn=Alice+uid=123`), BER `#hexstring` values, all special escapes (`\"`, `\+`, `\,`, `\;`, `\<`, `\>`, `\\`, `\ `, `\#`, `\=`), and `\XX` hex-pair decoding into UTF-8 or raw bytes.
  - Canonical serializer (`Dn.to_str`, `Dn.canonical_str`) with minimal RFC 4514 §2.4 escaping, anti-DN-injection helpers (`escape_dn_value`, `escape_dn_bytes`), hierarchy/equality methods (`equals_canonical`, `is_descendant_of`, `is_descendant_or_equal`, `parent`), and zero-allocation validators (`is_valid_dn`, `is_valid_dn_bytes`) verified under `@budget(max_heap_allocs: 0)`.
- **RFC 4515 LDAP Search Filters (`ldap_filter.blood`):**
  - Complete filter AST (`And`, `Or`, `Not`, `Present`, `Eq`, `Approx`, `Gte`, `Lte`, `Substring`, `Extensible` with optional `:dn` and `:matchingRule`), attribute description options (`cn;lang-de`), `\XX` hex escaping, `max_depth = 64` recursion guard, canonical formatter (`to_str`), anti-filter-injection helper (`escape_filter_value`), and deterministic evaluator (`eval_ldap_filter`) over `LdapEntry`.
- **RFC 2849 LDIF Parser & Canonical Writer (`ldif.blood`):**
  - Full parser with CRLF/LF line folding/unfolding, `#` comments, `version: 1`, content entries (`LdifEntry`), change records (`add`, `delete`, `modify` with `add`/`delete`/`replace` + `-`, `modrdn`, `moddn`, `control:`), Base64 (`::` and `dn::`), and pure URL metadata (`:<`).
  - Canonical writer (`format_ldif`) with automatic 76-column line folding and automatic Base64 encoding for non-`SAFE-STRING` or trailing-space values, plus `LdifEntry.to_ldap_entry` bridge to `eval_ldap_filter`.
- **RFC 7644 SCIM 2.0 Filtering & PatchOp Engine (`scim.blood`):**
  - Full §3.4.2.2 `ScimFilter` AST (`And`, `Or`, `Not`, `Compare`, `Present`, `ValuePath`) with all case-insensitive operators (`eq`, `ne`, `co`, `sw`, `ew`, `pr`, `gt`, `ge`, `lt`, `le`), `(...) > not > and > or` precedence, URN schema-prefixed paths, JSON literals, `max_depth = 64` guard, canonical formatter (`to_str`), and deterministic `std.json.Value` evaluator (`eval_scim_filter`).
  - Full §3.5.2 `PatchOp` engine (`parse_scim_path`, `parse_scim_patch_op`, `parse_scim_patch_request`, `apply_scim_patch`, `apply_scim_patch_op`) supporting `add`, `remove`, and `replace` across simple attributes, sub-attributes, URN extensions, pathless objects, and valuePath array filters (`emails[type eq "work"].value`, `members[value eq "u1"]`) with deduplication and `noTarget` enforcement.
- **Verification Suite:** 29 Blood tests covering all official RFC 4514 §4, RFC 4515 §4 (all 17 examples), RFC 2849 Examples 1–7, and RFC 7644 §3.4.2.2 & §3.5.2 vectors, security anti-injection suites, `@budget(max_heap_allocs: 0)` proofs, and 5 `std.Tape` property/fuzz test suites.
