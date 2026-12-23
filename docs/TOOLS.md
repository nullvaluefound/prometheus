# Tool inventory

| Dependency | Required for | Packaging |
| --- | --- | --- |
| Python 3.10+ | Host CLI, stdio MCP, policy, audit and local Ollama protocol | Operator machine |
| Docker Engine with Buildx | Build and run amd64 Linux workers | Windows bootstrap supports Docker Desktop and Ubuntu WSL 2 |
| Ubuntu 24.04 base | Worker userspace and distribution dependencies | Base image pinned by registry digest |
| Bash, GNU coreutils and file | Allowlisted static command-line inspection | Ubuntu packages in the Apprentice image |
| OpenJDK 21 | Ghidra, PyGhidra and REA Ghidra provider | Ubuntu packages in image |
| Ghidra 12.1.4 | Native loading, analysis and decompilation | Official release asset checked by SHA-256 |
| LaurieWired GhidraMCP 2.0 | Headless static MCP functions, xrefs and decompilation | Release ZIP checked by SHA-256, then wheel and extension extracted |
| PyGhidra and Python MCP SDK | Headless Java bridge and local stdio sessions | Hash-locked Python environment |
| Node 24.22.1 and REA 6.8.0 | `inspect` and `decompile` using REA's Ghidra 12.1 provider | Node base pinned by digest, REA locked with npm integrity fields |
| yara-python 4.5.4 | Offline YARA scans with operator-imported rules | Hash-locked Python environment |
| capa 10.0.0, capa-rules 10.0.0 and FLIRT signatures | Capability triage of PE and ELF with the vivisect backend | Package hash-locked. Rules archive and source signatures checked by SHA-256, with a prebuilt rule cache |
| pefile, file, binutils and jq | PE triage, granted `artifact_imports` names and operator diagnostic utilities | Python and Ubuntu image packages |
| tini | Process-group signal handling inside workers | Ubuntu package in image |
| Ollama or a stdio MCP client | Optional model-driven analysis | Operator selects the client and model |

Upstream references for the pinned providers. [Ghidra 12.1.4](https://github.com/NationalSecurityAgency/ghidra/releases/tag/Ghidra_12.1.4_build), [GhidraMCP 2.0](https://github.com/LaurieWired/GhidraMCP/releases/tag/2.0), [REA 6.8.0](https://github.com/morluto/rea/releases/tag/rea-agents-6.8.0), [capa 10.0.0](https://github.com/mandiant/capa/releases/tag/v10.0.0), [capa-rules 10.0.0](https://github.com/mandiant/capa-rules/releases/tag/v10.0.0), [yara-python 4.5.4](https://pypi.org/project/yara-python/4.5.4/).

## Exposed tools

Every successful sample-tool reply also carries `evidence_id`: the SHA-256 under which the broker stored exactly that reply in the case's evidence folder (docs/SAFETY.md). Cite it in observations, proposed findings and `finding --evidence evidence:<sha256>`.

| Name | Accepted selectors beyond SHA-256 | Basic result |
| --- | --- | --- |
| `artifact_summary` | None | A `derived` block with the PE entry point's virtual address (`entry_va`) and section (`entry_section`), or the ELF entry in hex (`e_entry_hex`). Format hint (`PE candidate`, `ELF`, `Mach-O`, `Mach-O universal`, `ZIP candidate`, `script` or `unknown`), length, string count and numeric header fields. PE adds machine, image base, entry RVA, overlay offset, section, import-library and certificate counts, and up to 96 sections as RVA, raw offset, raw size, virtual size, flags and entropy. ELF adds class, encoding, machine, type, entry, and program and section header counts. Thin Mach-O adds CPU type and file type. Section, import, version and string names are never included |
| `artifact_imports` | Offset, limit | Requires a grant. Rows of PE section names with RVA, import and delay-import DLL names, and function names or ordinals with IAT slot RVA. ELF gives `DT_NEEDED` libraries and named `.dynsym` imports and exports with value. Each row carries `kind`, `index`, `library` index, `name`, `name_hex`, `name_bytes`, `ordinal` and `address`. Limitations name a missing parser, parse failure or cap |
| `artifact_strings` | Offset, limit | File offsets and byte lengths of ASCII and UTF-16LE strings |
| `artifact_cli` | Command (`file` by default, `wc` or `sha256sum`) | An approved MIME label, a newline count, or the verified SHA-256 of one admitted artifact |
| `ghidra_functions` | Offset, limit | Function entry addresses |
| `ghidra_xrefs` | Address, offset, limit | Static inbound cross-reference addresses |
| `ghidra_decompile` | Address | Granted excerpt of a native function |
| `rea_inspect` | None | Bounded provider status, with details available by grant or local capture |
| `rea_decompile` | Address | Granted excerpt using the REA Ghidra frontend |
| `yara_scan` | Offset, limit | Matched rule names, tags, string identifiers, and file offsets and lengths of up to 8 hits per string. Matched bytes (64 max per hit) and rule metadata require a grant |
| `capa_triage` | Offset, limit | Capability names and namespaces, ATT&CK and MBC IDs, match counts, up to 8 function addresses, capa format, arch and OS, and any packer or installer limitation. Up to 64 addresses, rule descriptions and analysis layout by grant |
| `artifact_structure` | None | Size, file type, the entropy of the first 8 MiB and an entropy profile of up to 64 blocks of the whole file. A PE adds bits, machine, timestamp, characteristics, subsystem, image base, entry RVA and section index, section and high-entropy and writable-executable section counts, import library and function counts, exports, imphash, resource counts by numeric type id, TLS callbacks, debug entries, .NET flag, rich header entries, checksum declared and valid, certificate bytes, overlay offset, size and entropy, and packer hints. No name or string from the sample |
| `bytes_transform` | Start, length (up to 1 MiB), recipe | Runs a recipe of up to 8 fixed steps (base64, base64url, hex, xor, add, sub, rol, ror, rc4, zlib, deflate, gzip, lzma, bz2, reverse, utf16le) over the range. Returns the input span, the step count and the output's size, entropy (one decimal), printable ratio (in tenths) and file type, or the failed step and a reason. Input and output under 64 bytes are not described, and no hash of the output is given, so the description cannot reveal a few chosen bytes. Never the bytes |
| `bytes_view` | Start, length, recipe, skip | Requires a grant for the exact call. The same summary plus up to 1 KiB of the output from `skip` as hex and printable rows |
| `carve_scan` | Offset, limit | Offsets, file types and virtual addresses of embedded PE, ELF, Mach-O, Java class, ZIP, OLE, PDF, RTF, gzip, bzip2, xz, 7z, RAR, CAB, PNG, JPEG, GIF, LNK, DEX, WASM, SQLite and OneNote signatures |
| `string_search` | Query (4-64 printable characters, literal), encoding, ignore_case, offset, limit | Offsets, encodings and virtual addresses where the literal occurs as ASCII or UTF-16LE. Not the text |
| `crypto_constants` | Offset, limit | Offsets, algorithms, constant labels and virtual addresses of AES, SM4, DES, SHA-1, SHA-2, MD5, CRC32, ChaCha and Salsa, Blowfish, TEA, RC5, FNV and Murmur constants, the base64 alphabet and RC4 identity tables |
| `document_triage` | None | Pure Python, no new dependency (`re_harness/documents.py`). Format (OLE, OOXML, ZIP, PDF, RTF, LNK, script, unknown) and flags from the Forge's list: VBA project, auto-run and suspicious macro keywords, encryption, external relationships, remote templates, DDE, embedded OLE and ActiveX, Excel 4 macro sheets, PDF JavaScript, auto actions, Launch and embedded files, RTF objects and Equation Editor, LNK arguments and interpreter targets, script obfuscation, downloads and encoded commands. Numbers per format: OLE streams, VBA modules and source size, keyword counts from the Forge's lists, ZIP parts, PDF keyword counts, `#xx`-obfuscated names and stream offsets with their Flate flag, RTF control counts, LNK flags, show command and target kind, script language, markers, base64 run offsets, char-code calls and line lengths. No document text |
| `document_view` | Part (`macros`, `links`, `pdf`, `rtf`, `shortcut`), skip | Requires a grant for the exact call. Up to 6000 characters of one part: VBA source by module, external relationship targets, PDF URIs, Launch targets and inline JavaScript, RTF object classes, or the shortcut's target, arguments, working directory and icon |
| `artifact_compare` | Other (a second artifact of the case) | Whether the two are identical, their sizes, MinHash estimates (0.0-1.0) of shared 8-byte sequences over the whole file and over executable sections, of shared printable strings, imphash and rich header equality, and how many PE sections are byte-identical (`re_harness/packages.py`) |
| `package_triage` | None | `.NET`: metadata version length, stream sizes and row counts of the type, method, field, reference, P/Invoke and resource tables. APK, JAR and DEX: entry, DEX and class counts, summed DEX id counts, native libraries by ABI label, signature files, manifest and asset presence. Flags: P/Invoke, embedded resources, native libraries, multidex, signed or unsigned, manifest, a hint of obfuscated class names. No names |
| `test_yara_rule` | Rule (up to 16384 printable characters) | Compiles the model's rule with includes off and only the data-parsing modules, and runs it over every artifact in the case (64 at most). Returns whether it compiled, or an error label and line; rule count; artifacts scanned; whether the target matched; how many other artifacts matched; and per match the artifact, rule name, string ids, instance counts and up to 8 offsets. Never matched bytes or compiler messages |
| `api_hash_resolve` | Hashes (up to 64), offset, limit | With hashes, the APIs from the Forge's list (`re_harness/api_names.py`) whose name hashes to each value. Without, a scan of the first 16 MiB for 32-bit values with no zero byte that do. Rows carry the algorithm (ror13, ror13 with null, Metasploit module+function, djb2, djb2 xor, sdbm, FNV-1 and FNV-1a, CRC32, Jenkins one-at-a-time, x65599), DLL, API, offset and virtual address, plus counts by algorithm |

The byte-level tools (`artifact_structure` through `api_hash_resolve`) are pure Python in the worker (`re_harness/statics.py`). They read the artifact's bytes and return numbers, offsets and labels the Forge defines. The host projection checks every label against those lists, so no sample text reaches a model through them. Only `bytes_view` releases bytes, and only under an operator grant for the exact call, recipe included. Residual oracles remain by design and are bounded: `string_search` and `test_yara_rule` say whether a model-chosen literal or rule matches, without the bytes. Free-form arguments (`query`, `recipe`, `hashes`, `rule`) are audited as SHA-256 values, and their evidence keeps the session's grants, because a model may have written what it read under a grant into them. A recipe is a list of named steps, not code: it cannot execute anything, and its output is bounded at 8 MiB. Grants for calls with more than a selector, such as a recipe, come from approving the request the refused call filed (`cli grant --arguments` takes the exact call as JSON).

Native admission covers common ELF, PE with its signature in the first 4 KiB, and thin Mach-O signatures. Format and loader support can narrow this further. For a long or unusual sample, record any parser limit and use separate approved tools in an isolated lab. The built-in REA lane selects only its Ghidra native provider. It does not offer runtime, browser, ADB, script, emulator, remote provider or install operations. Both frontends share Ghidra analysis, so matching results should be attributed accordingly.

### Providers and the live catalog

`re_harness/catalog.py` names the provider of every sample tool, and a test checks that each tool has exactly one:

| Provider | Kind | Prometheus tools |
| --- | --- | --- |
| Ghidra MCP (GhidraMCP 2.0 on Ghidra 12.1.4) | MCP server over stdio | `ghidra_functions` → `list_functions`, `ghidra_xrefs` → `get_xrefs_to`, `ghidra_decompile` → `decompile_function_by_address` |
| REA 6.8.0, Ghidra provider only | CLI | `rea_inspect`, `rea_decompile` |
| capa 10.0.0 | CLI | `capa_triage` |
| YARA (yara-python 4.5.4) | library | `yara_scan`, `test_yara_rule` |
| Forge: headers, strings and imports | built-in | `artifact_summary`, `artifact_strings`, `artifact_imports` |
| Forge: byte analysis | built-in | `artifact_structure`, `bytes_transform`, `bytes_view`, `carve_scan`, `string_search`, `crypto_constants`, `api_hash_resolve` |
| Forge: documents and scripts | built-in | `document_triage`, `document_view` |
| Forge: variants and packages | built-in | `artifact_compare`, `package_triage` |

The Prometheus MCP gateway (`python -m re_harness.cli serve <case>`) serves every tool above to external MCP clients through the same broker.

On the Forge's Tools page, **List each server's tools** runs a blank, offline worker (`worker catalog`, no case volume). It starts every MCP server in the image against the benign fixture and calls `tools/list`, and reads each CLI's command list. It then records everything each one offers, including what Prometheus does not expose to models. Ghidra MCP offers 28 tools, among them renames and comments that Prometheus never exposes. REA offers 175 commands, among them debugging and capture commands that Prometheus never runs. The list is image metadata, validated on the host, shown only to operators and kept per image. A new provider entry with an `mcp` command shows up under its own name with its tools.

### Import names

Section, import and symbol names are sample text, so `artifact_imports` returns nothing without an operator grant for the exact artifact, offset, limit and audience. The worker keeps up to 96 sections, 256 import and delay-import DLLs, 512 functions per DLL and 8,192 rows in all, and reads each name to 256 bytes. Bytes outside printable ASCII become `?`. When that changes or cuts a name, `name_hex` holds the first 256 original bytes and `name_bytes` the full length. The host projection accepts only listed kinds, printable names consistent with their hex, bounded integers, hex addresses and a fixed set of limitations. The ELF reader parses section headers with the standard library and stops on any out-of-range read. Without pefile, a PE yields only the `pefile_unavailable` limitation.

### Scanner controls

Rule text names the results of both scanners, so the summaries show rule names without a grant. Sample bytes stay behind a grant. capa uses only the rule set pinned in the image. YARA uses the one rule file the operator imports into each case with `yara-rules`. The worker compiles it with includes disabled and keeps only the `pe`, `elf`, `math`, `hash`, `dotnet`, `string` and `time` modules. Other imports, including `console`, are refused at import and again at every scan. The broker sends the SHA-256 recorded in `scope.json`, and the worker refuses rules that don't match it. The broker also withholds the result if the rules change during a scan. Importing new rules retires every `yara_scan` grant, because those grants released bytes matched under the old rules. The host projection accepts only YARA identifiers, printable capa names, canonical ATT&CK and MBC IDs, and hex addresses. capa analyzes only PE and ELF headers that pass the native admission check, with a 240-second provider budget and a 300-second worker budget.

capa runs its own vivisect disassembly, so its addresses can differ from Ghidra's function boundaries. Confirm a capability at its address with `ghidra_xrefs` or a granted decompilation before you cite it as observed. A listed limitation, such as a packer or installer, means capa saw little of the real code.

For cases that require it, an analyst can stage further independently trusted static parsers in a separate reviewed tool image. Typical additions include format-specific archive tools and a signature verifier with an explicit offline revocation policy. Tools that expand the parse or disclosure surface require their own input and output controls before any model integration.

## Case-state tools

These tools read and write the case's investigation store through the broker, with no worker run. Roles get them through the same allowlist as sample tools: `intake` can read and write notes, `native` and `evidence` can also propose findings, and `review` can only read.

| Name | Arguments | Result |
| --- | --- | --- |
| `case_overview` | `offset`, `limit` | Open questions, the plan, a page of leads with observation counts, and recent proposals with their check result. Model-written text whose grants are not active for the reader is withheld |
| `lead_detail` | `lead` | One lead and its latest 50 observations |
| `add_lead` | `artifact`, `title`, optional `address`, `offset`, `question` | A lead anchored to an admitted SHA-256 |
| `record_observation` | `kind` (`observed` or `inferred`), `text`, `artifact`, optional `lead`, `evidence` | One fact. `observed` needs evidence ids from this case, and every address and SHA-256 in `text` must appear in them. The Forge records its source: `tool_output`, `sample_content` or `inference` |
| `update_plan` | `items` (up to 20) | Replaces the plan |
| `propose_finding` | `claim`, `kind`, `confidence`, `artifacts`, `evidence` and/or `observations` (O ids, whose evidence it inherits), optional `limitations`, `counterevidence`, `question`, `lead` | A candidate with its reference check result, the sources of its evidence and whether it is grounded in a tool's own result. Evidence must be about the listed artifacts, 16 ids at most counting those observations bring. Only the operator records findings |

Case memory, added with the byte tools:

| Name | Arguments | Result |
| --- | --- | --- |
| `search_evidence` | artifact, tool, address, include_reply, offset, limit (all optional) | Evidence ids this case holds, newest first (1000 scanned at most), with tool, artifact, selector, whether an excerpt was released and whether it is usable now. `include_reply` returns up to 5 replies that carry no excerpt. An address matches a withheld excerpt only by its arguments, never by its content |
| `coverage` | artifact (optional) | Per artifact: sample tools run and how often, tools not run, addresses decompiled or cross-referenced, and counts of leads, observations, indicators and proposals |
| `ask_operator` | text (500), artifact, lead | Files a question for the operator, who answers or dismisses it on the Investigation tab (it also appears in the waiting list). The model carries on; `case_overview` shows the question and the operator's answer. At most 20 open |
| `record_ioc` | artifact, type, value, evidence (1-8), address, offset, note, lead | Records one indicator. The value must appear in a cited evidence reply for the same artifact (case-insensitive; defanged and plain forms; hexdump rows joined). Excerpt evidence counts only under an active grant. Stored with its grants, so it reads back under the excerpt rule. The audit keeps a hash of the value, not the value |
