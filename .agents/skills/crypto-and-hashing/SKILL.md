---
name: crypto-and-hashing
description: Identify encryption and hashing from crypto_constants, and name APIs a sample resolves by hash with api_hash_resolve, then tie each to the code that uses it.
---

# Crypto constants and API hashing

**Rules first:** a constant in the file is not proof the code uses it; a hash match names a candidate, not a certainty; cite the address where the code uses each one.

## 1. Find crypto constants

Call `crypto_constants` with `{"artifact": "<sha256>"}`. Each row has `offset`, `va`, `algorithm` and `constant`.

| algorithm / constant | means | false positives |
|---|---|---|
| `aes` `sbox`, `inverse_sbox`, `te0_le`, `rcon` | AES tables, usually encryption of config or traffic | crypto libraries, TLS stacks |
| `chacha_salsa` `sigma` / `tau` | ChaCha20 or Salsa20 | libsodium and similar |
| `rc4` `identity_table` | a 0-255 table, typical of RC4 key setup | any byte map |
| `sha256`, `md5`, `md5_sha1`, `sha512` | hashing: integrity checks, key derivation, string hashing | everywhere |
| `crc32`, `crc32c` | checksums or API hashing by CRC32 | zip and PNG code |
| `blowfish` `p_array` | Blowfish (also digits of pi) | |
| `*_dword` rows (`tea_xtea delta`, `fnv1_32`, `murmur*`, `sha1 k*`, `rc5_rc6 p32`) | a single 32-bit constant: a lead only | common in unrelated code |
| `base64` `alphabet` | the standard alphabet. A custom alphabet will not match, so look for 64-character strings with `artifact_strings` | |

Tie a row to code: call `ghidra_xrefs` with the row's `va` as `address`, then `ghidra_decompile` the referencing function (load `function-analysis`).

## 2. Resolve hashed imports

Malware often hides imports by hashing API names and comparing at run time. Signs: `import_count_low` in `artifact_structure`, `capa_triage` rules about PEB walking or hashed imports, and 32-bit constants compared in a loop.

- **Scan:** `{"artifact": "<sha256>"}` looks for every 32-bit value in the first 16 MiB that hashes a listed API.
- **Lookup:** `{"artifact": "<sha256>", "hashes": [3960949390, 2081291434]}` names values you read in the decompilation. Give decimal integers (0xEC0E4E8E is 3960949390).

Read `by_algorithm`: real API hashing shows **many** matches under **one** algorithm (for example `ror13: 14`). One or two scattered matches across algorithms are coincidences. Algorithms: `ror13` and `ror13_null` (shellcode), `metasploit_ror13` (module and function together), `djb2`, `djb2_xor`, `sdbm`, `fnv1a32`, `fnv1_32`, `crc32`, `jenkins_oaat`, `x65599`.

The names come from the Forge's list of common Windows APIs, not from the sample. An unlisted API cannot match, so "no match" does not prove absence.

## 3. Read what the APIs mean

| resolved APIs | suggests | ATT&CK |
|---|---|---|
| `VirtualAlloc(Ex)`, `WriteProcessMemory`, `CreateRemoteThread`, `NtMapViewOfSection`, `QueueUserAPC` | process injection | T1055 |
| `LoadLibraryA` and `GetProcAddress` alone | a resolver that loads the rest | T1027.007 (dynamic API resolution) |
| `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess` | anti-debugging (load `anti-analysis`) | T1622 |
| `InternetOpenA`, `HttpSendRequestA`, `WinHttpOpen`, `WSAStartup` | network communication | T1071 |
| `CryptDecrypt`, `BCryptDecrypt`, `SystemFunction032` | decrypting config or payload (`SystemFunction032` is RC4) | T1140 |
| `AmsiScanBuffer`, `EtwEventWrite` | AMSI or ETW tampering (load `anti-analysis`) | T1562.001 |

## Record

`record_observation`, kind `observed`, citing the evidence id: "api_hash_resolve found 14 ror13 matches in the first 16 MiB, including VirtualAlloc at 0x401a2c and CreateRemoteThread at 0x401a30." Claim "uses" only for an address the decompilation shows; otherwise write "carries the ror13 hash of".

**Rules again:** a constant is not use; a hash match is a candidate; cite the address that uses it.
