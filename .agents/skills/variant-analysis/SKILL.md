---
name: variant-analysis
description: Compare two samples of a case with artifact_compare to decide whether they are the same build, a variant of one family or unrelated, and say what changed, using linked cases' findings for history.
---

# Variant and family analysis

**Rules first:** similarity is a measurement, not attribution; shared libraries and compilers make unrelated files look alike; name a family only when recorded facts support it.

## 1. Compare

Call `artifact_compare` with `{"artifact": "<sha256 A>", "other": "<sha256 B>"}`. Both must be admitted to this case. It returns:

| field | meaning |
|---|---|
| `identical` | byte-identical files |
| `byte_similarity` | estimated share of 8-byte sequences the two files have in common, 0.0-1.0 |
| `code_similarity` | the same over executable sections only (PE), or null |
| `string_similarity` | estimated share of printable strings of 6 or more characters in common |
| `imphash_equal`, `rich_header_equal` | same import table, same build toolchain record (null when not a PE or absent) |
| `sections_identical` | how many PE sections are byte-identical |

## 2. Read it

| pattern | suggests |
|---|---|
| `code_similarity` 0.8 or more and `imphash_equal` | the same code base: a rebuild, a repack or a config change |
| high `code_similarity`, low `string_similarity` | the same code with different strings or config: a campaign variant |
| high `string_similarity`, low `code_similarity` | shared config or resources around different code, or a different architecture of the same tool |
| `sections_identical` above 0 with a different overlay or resource | one builder, different embedded payload or config |
| `rich_header_equal` | same compiler, linker and object set: strong toolchain link, but forgeable |
| everything below 0.1 | unrelated, or one of them is packed: check `artifact_structure` first |

Compare a packed sample only after you have its unpacked body as a case artifact.

## 3. Say what changed

For a variant, locate the differences with tools you trust more than a score: `artifact_structure` on both (section counts, imphash, overlay), `string_search` for config markers in both, `crypto_constants` on both, and `ghidra_functions` counts. Linked cases (`case_overview` `inherited_findings`) carry what earlier cases recorded about the family.

## Record

`record_observation`, kind `observed`, citing the `artifact_compare` evidence id with the numbers: "A and B share 0.86 of code and their imphash, but 0.31 of strings." Propose "variant of" as `inferred`, with what differs in `limitations`.

**Rules again:** similarity is not attribution; shared libraries inflate scores; name a family only on recorded facts.
