---
name: packing-and-entropy
description: Decide whether a PE is packed, encrypted or carries an embedded payload, from artifact_structure hints, section entropy, the overlay and carve_scan, and say what static analysis can still answer.
---

# Packing, entropy and embedded payloads

**Rules first:** entropy is a measurement, not a verdict; a packed file can be benign; never claim behavior you read only from a stub.

## 1. Measure

Call `artifact_structure` with `{"artifact": "<sha256>"}`. Read:

- `entropy` (whole file) and `entropy_profile` (up to 64 equal blocks, 0.0-8.0).
- `pe.hints`, `pe.high_entropy_sections`, `pe.writable_executable_sections`, `pe.import_functions`.
- `pe.overlay_offset`, `pe.overlay_bytes`, `pe.overlay_entropy`, `pe.certificate_bytes`.
- `pe.tls_callbacks`, `pe.entry_section_index`, `pe.dotnet`, `pe.imphash`.

Then call `carve_scan` with `{"artifact": "<sha256>"}` for files inside the file.

## 2. Read the signs

| sign | suggests | check |
|---|---|---|
| `high_entropy_section` and `import_count_low` or `import_table_empty` | packed or encrypted body | `capa_triage` for decompression or crypto loops |
| `entry_in_last_section` or `entry_outside_sections` | a packer stub runs first | decompile the entry point |
| `writable_executable_section` | self-modifying or unpacking code | look for `VirtualProtect` or `VirtualAlloc` in imports |
| `virtual_only_section` | space reserved for unpacked code | |
| `tls_callbacks` | code runs before the entry point, often anti-debug | `ghidra_xrefs` on the callback |
| `overlay_present` with `overlay_entropy` above 7.0 and no certificate | appended payload or encrypted config | `carve_scan` rows past `overlay_offset`, then `bytes_transform` (load `decode-and-config`) |
| overlay present and `certificate_bytes` covering it | an Authenticode signature, usually benign | |
| `entropy_profile` flat near 8.0 | compressed or encrypted throughout | |
| `entropy_profile` low then one spike | one embedded blob: note its block index | `bytes_transform` over that range |
| `carve_scan` row `pe` at an offset other than 0 | an embedded executable (dropper) | ask the operator to derive it |
| `dotnet` true | managed code: Ghidra sees only the loader stub | say managed analysis is needed |

Block `i` of `entropy_profile` starts near `i × size ÷ len(entropy_profile)`.

## 3. Say what static analysis can still answer

A packed body cannot be read until it is unpacked, and Prometheus never runs a sample to unpack it. What you can do:

1. Identify the stub's decompression or decryption routine with `capa_triage`, `crypto_constants` and `ghidra_decompile`.
2. If the routine is a standard step (zlib, LZMA, XOR, RC4 with a key you can see), decode the body with a `bytes_transform` recipe (load `decode-and-config`). If the output's `magic` is `pe`, the operator can derive it as a new artifact.
3. Otherwise record the packer evidence and state the limitation: "the body is encrypted; its behavior was not analysed".

## Record

`record_observation`, kind `observed`, citing the `artifact_structure` or `carve_scan` evidence id, with the numbers: "Section 3 of 4 has entropy 7.94; the entry point is in the last section; 6 imported functions." Propose "packed" as `inferred` unless a decoded body confirms it.

**Rules again:** entropy is a measurement; packed is not malicious by itself; do not describe behavior you did not read.
