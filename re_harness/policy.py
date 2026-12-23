"""Closed tool contract shared by the host broker and offline worker."""

import copy
import re

from . import documents, statics

DIGEST = r"[a-f0-9]{64}"
ADDRESS = r"0x[0-9a-f]{1,16}"
CASE_ID = r"[a-z0-9][a-z0-9-]{0,47}"
MAX_ARTIFACT = 128 * 1024 * 1024
MAX_EXCERPT = 8192
MAX_TOOL_CALLS = 32
MAX_LINE = 128 * 1024
MAX_YARA_RULES = 1024 * 1024
YARA_IDENTIFIER = r"[A-Za-z_][A-Za-z0-9_]{0,127}"
YARA_STRING = r"\$[A-Za-z0-9_]{0,127}"
# Only data-parsing modules. console writes to stdout, and others are not compiled in.
YARA_MODULES = frozenset({"pe", "elf", "math", "hash", "dotnet", "string", "time"})
CAPA_TEXT = r"[ -~]{1,200}"
CAPA_NAMESPACE = r"[a-z0-9][a-z0-9/_.-]{0,127}"
CAPA_ENUM = r"[a-z0-9_]{1,16}"
ATTACK_ID = r"T[0-9]{4}(?:\.[0-9]{3})?"
MBC_ID = r"[A-Z][0-9]{4}(?:\.[a-z0-9]{3})?"
MAX_IMPORT_NAME = 256
MAX_IMPORT_ROWS = 8192
IMPORT_NAME = r"[ -~]{0,256}"
IMPORT_KINDS = frozenset({"pe_section", "pe_library", "pe_import", "pe_delay_library", "pe_delay_import",
                          "elf_needed", "elf_import", "elf_export"})
IMPORT_LIMITATIONS = frozenset({"pefile_unavailable", "pe_parse_failed", "elf_parse_failed", "unsupported_format",
                                "sections_capped", "libraries_capped", "functions_capped", "rows_capped"})
CLI_COMMANDS = ("file", "wc", "sha256sum")
CLI_MIME_TYPES = frozenset({
    "application/octet-stream", "application/x-empty", "inode/x-empty", "application/pdf",
    "application/x-dosexec", "application/vnd.microsoft.portable-executable", "application/x-executable",
    "application/x-pie-executable", "application/x-sharedlib", "application/x-object", "application/x-mach-binary",
    "application/zip", "application/java-archive", "application/gzip", "application/x-7z-compressed",
    "application/x-rar", "application/vnd.rar", "application/x-tar", "application/x-ole-storage",
    "text/plain", "text/x-shellscript", "image/png", "image/jpeg", "other",
})

TOOLS = {
    "artifact_summary": "Verify one artifact and summarize its headers and string count.",
    "artifact_cli": "Run an allowlisted static utility through Bash on one case artifact in the offline Apprentice. "
                    "Choose file for a MIME label, wc for a newline count, or sha256sum to verify its digest.",
    "artifact_strings": "Page string offsets and lengths. String contents require an operator grant.",
    "ghidra_functions": "List Ghidra function entry addresses. Symbol names require an operator grant.",
    "ghidra_xrefs": "Inspect cross-references to an address in Ghidra.",
    "ghidra_decompile": "Produce a bounded Ghidra decompilation excerpt under an operator grant.",
    "rea_inspect": "Inspect a native binary with REA's static Ghidra provider.",
    "rea_decompile": "Produce a bounded REA decompilation excerpt under an operator grant.",
    "yara_scan": "Page the case's operator-imported YARA rule matches with string offsets. Matched bytes require "
                 "an operator grant.",
    "capa_triage": "Page capa capability matches from the pinned capa rules, with ATT&CK and MBC IDs and "
                   "function addresses.",
    "artifact_imports": "Page PE section and import names, or ELF needed libraries and dynamic symbols, under an "
                        "operator grant.",
    "artifact_structure": "Report numeric PE structure (bits, timestamp, imphash, resources by type id, TLS "
                          "callbacks, exports, rich header, checksum, certificate, overlay) with packer hints and "
                          "an entropy profile of the whole file.",
    "bytes_transform": "Run a recipe of fixed decode steps over a byte range of one artifact: base64, base64url, "
                       "hex, xor, add, sub, rol, ror, rc4, zlib, deflate, gzip, lzma, bz2, reverse, utf16le. Returns "
                       "the output's size, SHA-256, entropy, printable ratio and file type, never its bytes.",
    "bytes_view": "Show the bytes of a range, after an optional recipe, as hex and printable text, under an "
                  "operator grant. skip moves the window through a longer output.",
    "carve_scan": "Page the offsets, file types and virtual addresses of files embedded in one artifact: PE, ELF, "
                  "Mach-O, Java class, ZIP, OLE, PDF, RTF, archives, compressed streams, images, LNK, DEX, WASM and "
                  "others.",
    "string_search": "Page the offsets and virtual addresses where a literal string of 4-64 printable characters "
                     "occurs, as ASCII, UTF-16LE or both. Contents still need a grant.",
    "crypto_constants": "Page the offsets of known cryptographic and hashing constants: AES, SM4, DES, SHA-1, "
                        "SHA-2, MD5, CRC32, ChaCha and Salsa, Blowfish, TEA, RC5, FNV, Murmur, base64 alphabets "
                        "and RC4 identity tables.",
    "document_triage": "Triage a document, shortcut or script: format (OLE, Office Open XML, ZIP, PDF, RTF, LNK, "
                       "script) and flags such as VBA macros, auto-run macros, remote templates, DDE, embedded "
                       "objects, PDF JavaScript and auto actions, RTF objects, a shortcut that runs an interpreter, "
                       "and script obfuscation, with keyword counts and offsets. No document text.",
    "document_view": "Read one part of a document's content under an operator grant: macros (VBA source), links "
                     "(external relationships), pdf (URIs, Launch targets, JavaScript), rtf (object classes) or "
                     "shortcut (target, arguments, working directory). skip pages through a long part.",
    "artifact_compare": "Compare two artifacts of the case for variant and family work: identical bytes, sizes, "
                        "estimated byte, code-section and string overlap (0.0-1.0), imphash and rich header "
                        "equality, and how many PE sections are byte-identical.",
    "package_triage": "Triage managed code and packages: .NET metadata table counts (types, methods, P/Invoke, "
                      "resources) and stream sizes, or an APK, JAR or DEX's entries, DEX ids, native libraries by "
                      "ABI and signature files. Numbers and labels only.",
    "test_yara_rule": "Compile a YARA rule you wrote and run it over every artifact in the case. Returns whether it "
                      "compiled (or the error kind and line), whether it matched the artifact you named and how many "
                      "other artifacts it matched. Which rules and strings matched, and where, need an operator grant "
                      "because a rule's conditions can read the sample's bytes. The operator imports a rule that works.",
    "api_hash_resolve": "Name the Windows APIs a sample resolves by hash. Give up to 64 32-bit values from the "
                        "decompilation, or none to scan the artifact. Each match names the algorithm, DLL and API "
                        "from the Forge's list. Two APIs can share a value, so treat a match as a lead.",
}
ADDRESSED = {"ghidra_xrefs", "ghidra_decompile", "rea_decompile"}
PAGED = {"artifact_strings", "ghidra_functions", "ghidra_xrefs", "yara_scan", "capa_triage", "artifact_imports",
         "carve_scan", "string_search", "crypto_constants", "api_hash_resolve"}
EXCERPT_ONLY = {"ghidra_decompile", "rea_decompile", "artifact_imports", "bytes_view", "document_view"}
# Tools whose results are numbers, offsets and Forge labels only. No grant applies to them, and none is needed.
METADATA_ONLY = {"artifact_summary", "artifact_cli", "artifact_structure", "bytes_transform", "carve_scan", "string_search",
                 "crypto_constants", "api_hash_resolve", "document_triage", "artifact_compare", "package_triage"}
MAX_TEST_RULE = 16384
YARA_ERRORS = ("syntax_error", "undefined_identifier", "duplicate_identifier", "invalid_hex_string", "invalid_regex",
               "unreferenced_string", "module_not_allowed", "include_forbidden", "too_large", "other")
STEP = {"type": "object", "properties": {
    "op": {"type": "string", "enum": list(statics.OPS)},
    "key": {"type": "string", "pattern": "^(?:[0-9a-f]{2}){1,64}$", "description": "hex bytes for xor, add, sub, rc4"},
    "count": {"type": "integer", "minimum": 1, "maximum": 7, "description": "bits for rol and ror"}},
    "required": ["op"], "additionalProperties": False}
RECIPE = {"type": "array", "items": STEP, "maxItems": statics.MAX_STEPS, "default": []}
RANGE = {"start": {"type": "integer", "minimum": 0, "maximum": MAX_ARTIFACT - 1},
         "length": {"type": "integer", "minimum": 1, "maximum": statics.MAX_RANGE}}
EXTRA = {
    "artifact_cli": ({"command": {"type": "string", "enum": list(CLI_COMMANDS), "default": "file"}}, []),
    "bytes_transform": ({**RANGE, "recipe": RECIPE}, ["start", "length"]),
    "bytes_view": ({**RANGE, "recipe": RECIPE,
                    "skip": {"type": "integer", "minimum": 0, "maximum": statics.MAX_OUTPUT, "default": 0}},
                   ["start", "length"]),
    "string_search": ({"query": {"type": "string", "pattern": "^[ -~]{4,64}$"},
                       "encoding": {"type": "string", "enum": ["both", "ascii", "utf16le"], "default": "both"},
                       "ignore_case": {"type": "boolean", "default": False}}, ["query"]),
    "artifact_compare": ({"other": {"type": "string", "pattern": "^" + DIGEST + "$"}}, ["other"]),
    "document_view": ({"part": {"type": "string", "enum": list(documents.PARTS)},
                       "skip": {"type": "integer", "minimum": 0, "maximum": documents.MAX_SOURCE * 4, "default": 0}},
                      ["part"]),
    "test_yara_rule": ({"rule": {"type": "string", "pattern": "^[\\t\\n\\r -~]{1,%d}$" % MAX_TEST_RULE}},
                       ["rule"]),
    "api_hash_resolve": ({"hashes": {"type": "array", "items": {"type": "integer", "minimum": 0,
                                                                "maximum": 0xFFFFFFFF},
                                     "maxItems": 64, "default": []}}, []),
}


# Arguments a model writes as free text or chooses byte by byte. They can carry what a model read under a grant.
FREE_FORM = frozenset({"query", "recipe", "hashes", "rule"})


def audit_arguments(arguments):
    """The arguments as the audit keeps them: free-form fields as a SHA-256, everything else as it is."""
    import hashlib
    import json
    return {key: ({"sha256": hashlib.sha256(json.dumps(value, sort_keys=True).encode("utf-8")).hexdigest()}
                  if key in FREE_FORM else value) for key, value in arguments.items()}


class Denied(ValueError):
    """An intent outside the tool contract."""


def tool_schema(name):
    properties = {"artifact": {"type": "string", "pattern": "^" + DIGEST + "$"}}
    required = ["artifact"]
    if name in ADDRESSED:
        properties["address"] = {"type": "string", "pattern": "^" + ADDRESS + "$"}
        required.append("address")
    if name in PAGED:
        properties["offset"] = {"type": "integer", "minimum": 0, "maximum": 10000, "default": 0}
        properties["limit"] = {"type": "integer", "minimum": 1, "maximum": 50, "default": 20}
    extra, needed = EXTRA.get(name, ({}, []))
    properties.update(copy.deepcopy(extra))
    required += needed
    return {"type": "object", "properties": properties, "required": required,
            "additionalProperties": False}


def match(value, pattern):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def validate(name, arguments):
    if not isinstance(name, str) or name not in TOOLS:
        raise Denied("unknown_tool")
    if not isinstance(arguments, dict):
        raise Denied("invalid_arguments")
    schema = tool_schema(name)
    properties = schema["properties"]
    if arguments.keys() - properties.keys() or set(schema["required"]) - arguments.keys():
        raise Denied("invalid_fields")
    values = {}
    for field, spec in properties.items():
        value = arguments.get(field, copy.deepcopy(spec.get("default")))
        if field == "recipe":
            value = recipe(value)
        elif not valid(spec, value):
            raise Denied("invalid_" + field)
        values[field] = value
    if "address" in values:
        values["address"] = hex(int(values["address"], 16))
    return values


def valid(spec, value):
    kind = spec["type"]
    if kind == "string":
        return match(value, spec["pattern"][1:-1]) if "pattern" in spec else value in spec["enum"]
    if kind == "boolean":
        return type(value) is bool
    if kind == "integer":
        return type(value) is int and spec["minimum"] <= value <= spec["maximum"]
    if kind == "array":
        return (isinstance(value, list) and len(value) <= spec["maxItems"] and
                all(valid(spec["items"], item) for item in value))
    return False


def recipe(steps):
    """The canonical recipe: each step names an op and only the field that op takes."""
    if not isinstance(steps, list) or len(steps) > statics.MAX_STEPS:
        raise Denied("invalid_recipe")
    canonical = []
    for step in steps:
        if not isinstance(step, dict) or step.get("op") not in statics.OPS:
            raise Denied("invalid_recipe")
        op = step["op"]
        expected = {"op"} | ({"key"} if op in statics.KEYED else set()) | ({"count"} if op in statics.COUNTED else set())
        if set(step) != expected:
            raise Denied("invalid_recipe")
        if "key" in step and not valid(STEP["properties"]["key"], step["key"]):
            raise Denied("invalid_recipe")
        if "count" in step and not valid(STEP["properties"]["count"], step["count"]):
            raise Denied("invalid_recipe")
        canonical.append({key: step[key] for key in sorted(expected)})
    return canonical
