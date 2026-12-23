"""Validate and reconstruct worker results before evidence crosses into MCP."""

from . import api_names, documents, packages, policy, statics


def invalid():
    return ValueError("worker_result_outside_contract")


def object_fields(value, fields):
    if not isinstance(value, dict) or value.keys() != fields:
        raise invalid()
    return value


def number(value, maximum=policy.MAX_ARTIFACT):
    if type(value) is not int or not 0 <= value <= maximum:
        raise invalid()
    return value


def boolean(value):
    if type(value) is not bool:
        raise invalid()
    return value


HEX16 = r"0x[0-9a-f]{1,4}"
HEX32 = r"0x[0-9a-f]{1,8}"
HEX64 = r"0x[0-9a-f]{1,16}"
MAX_SECTIONS = 96
PE_COUNTS = {"parsed", "sections_count", "import_libraries_count", "certificate_bytes"}
PE_HEADER = {"machine", "entry_rva", "image_base", "overlay_offset", "sections"}
SECTION = {"rva", "raw_offset", "raw_size", "virtual_size", "flags", "entropy"}
ELF_IDENT = {"elf_class", "data_encoding", "machine"}
ELF_HEADER = {"e_type", "e_entry", "phnum", "shnum"}


def entropy(value):
    if type(value) is not float or not 0.0 <= value <= 8.0 or round(value, 3) != value:
        raise invalid()
    return value


def pe_summary(value):
    if not isinstance(value, dict) or type(value.get("parsed")) is not bool:
        raise invalid()
    pe = object_fields(value, PE_COUNTS | PE_HEADER if value["parsed"] else PE_COUNTS)
    result = {"parsed": pe["parsed"], **{
        field: number(pe[field], 0xFFFFFFFF) for field in ("sections_count", "import_libraries_count", "certificate_bytes")}}
    if not pe["parsed"]:
        return result
    sections = listed(pe["sections"], MAX_SECTIONS)
    if len(sections) != min(result["sections_count"], MAX_SECTIONS):
        raise invalid()
    overlay = pe["overlay_offset"]
    result.update({"machine": text(pe["machine"], HEX16), "entry_rva": text(pe["entry_rva"], HEX32),
                   "image_base": text(pe["image_base"], HEX64),
                   "overlay_offset": None if overlay is None else number(overlay),
                   "sections": [{"rva": text(section["rva"], HEX32), "raw_offset": number(section["raw_offset"], 0xFFFFFFFF),
                                 "raw_size": number(section["raw_size"], 0xFFFFFFFF),
                                 "virtual_size": number(section["virtual_size"], 0xFFFFFFFF),
                                 "flags": text(section["flags"], HEX32), "entropy": entropy(section["entropy"])}
                                for section in sections if object_fields(section, SECTION)]})
    return result


def elf_summary(value):
    if not isinstance(value, dict) or value.keys() not in (ELF_IDENT, ELF_IDENT | ELF_HEADER):
        raise invalid()
    result = {field: number(value[field], 65535) for field in value if field != "e_entry"}
    if "e_entry" in value:
        result["e_entry"] = number(value["e_entry"], 2**64 - 1)
    return result


def technical_summary(value):
    mandatory = {"size", "format_hint", "strings_count", "strings_truncated"}
    if not mandatory <= value.keys() or value.keys() - mandatory - {"pe", "elf", "macho"}:
        raise invalid()
    kind = value["format_hint"]
    if kind not in ("PE candidate", "ELF", "Mach-O", "Mach-O universal", "ZIP candidate", "script", "unknown"):
        raise invalid()
    result = {"size": number(value["size"]), "format_hint": kind,
              "strings_count": number(value["strings_count"], 10000),
              "strings_truncated": boolean(value["strings_truncated"])}
    if "pe" in value and kind == "PE candidate":
        result["pe"] = pe_summary(value["pe"])
    if "elf" in value and kind == "ELF":
        result["elf"] = elf_summary(value["elf"])
    if "macho" in value and kind == "Mach-O":
        macho = object_fields(value["macho"], {"cputype", "filetype"})
        result["macho"] = {field: number(macho[field], 0xFFFFFFFF) for field in ("cputype", "filetype")}
    return result


def page(name, value, limit):
    other = "scan_truncated" if name == "artifact_strings" else "entries_returned"
    object_fields(value, {"rows", "has_more", other})
    rows = value["rows"]
    if not isinstance(rows, list) or len(rows) > limit:
        raise invalid()
    result = {"rows": [], "has_more": boolean(value["has_more"])}
    if name == "artifact_strings":
        result[other] = boolean(value[other])
        for row in rows:
            object_fields(row, {"offset", "encoding", "full_byte_length"})
            if row["encoding"] not in ("ascii", "utf-16le"):
                raise invalid()
            result["rows"].append({"offset": number(row["offset"]), "encoding": row["encoding"],
                                   "full_byte_length": number(row["full_byte_length"])})
    else:
        result[other] = number(value[other], limit)
        fields = ({"address", "entry", "entry_point"} if name == "ghidra_functions" else
                  {"from_address", "to_address", "from", "to", "address"})
        for row in rows:
            if not isinstance(row, dict) or not row or row.keys() - fields:
                raise invalid()
            if any(not policy.match(address, policy.ADDRESS) for address in row.values()):
                raise invalid()
            result["rows"].append(row)
    return result


def listed(value, maximum):
    if not isinstance(value, list) or len(value) > maximum:
        raise invalid()
    return value


def text(value, pattern):
    if not policy.match(value, pattern):
        raise invalid()
    return value


def yara_page(value, limit, rules):
    object_fields(value, {"rows", "has_more", "matched_rules", "matches_truncated", "rules_sha256"})
    if not policy.match(rules, policy.DIGEST) or value["rules_sha256"] != rules:
        raise invalid()
    rows = []
    for row in listed(value["rows"], limit):
        object_fields(row, {"rule", "namespace", "tags", "strings"})
        strings = []
        for found in listed(row["strings"], 32):
            object_fields(found, {"identifier", "instances", "matches"})
            hits = [{"offset": number(hit["offset"]), "length": number(hit["length"])}
                    for hit in listed(found["matches"], 8) if object_fields(hit, {"offset", "length"})]
            strings.append({"identifier": text(found["identifier"], policy.YARA_STRING),
                            "instances": number(found["instances"], 2**32 - 1), "matches": hits})
        rows.append({"rule": text(row["rule"], policy.YARA_IDENTIFIER),
                     "namespace": text(row["namespace"], policy.YARA_IDENTIFIER),
                     "tags": [text(tag, policy.YARA_IDENTIFIER) for tag in listed(row["tags"], 16)],
                     "strings": strings})
    return {"rows": rows, "has_more": boolean(value["has_more"]), "matched_rules": number(value["matched_rules"], 512),
            "matches_truncated": boolean(value["matches_truncated"]), "rules_sha256": rules}


def capa_page(value, limit):
    object_fields(value, {"rows", "has_more", "capabilities", "limitations", "rules_withheld", "format", "arch", "os"})
    rows = []
    for row in listed(value["rows"], limit):
        object_fields(row, {"rule", "namespace", "attack", "mbc", "matches", "addresses"})
        if row["namespace"] != "":
            text(row["namespace"], policy.CAPA_NAMESPACE)
        rows.append({"rule": text(row["rule"], policy.CAPA_TEXT), "namespace": row["namespace"],
                     "attack": [text(item, policy.ATTACK_ID) for item in listed(row["attack"], 16)],
                     "mbc": [text(item, policy.MBC_ID) for item in listed(row["mbc"], 16)],
                     "matches": number(row["matches"], 2**32 - 1),
                     "addresses": [text(item, policy.ADDRESS) for item in listed(row["addresses"], 8)]})
    return {"rows": rows, "has_more": boolean(value["has_more"]), "capabilities": number(value["capabilities"], 10000),
            "limitations": [text(item, policy.CAPA_TEXT) for item in listed(value["limitations"], 16)],
            "rules_withheld": number(value["rules_withheld"], 10000),
            **{field: text(value[field], policy.CAPA_ENUM) for field in ("format", "arch", "os")}}


IMPORT_ROW = {"kind", "index", "library", "name", "name_hex", "name_bytes", "ordinal", "address"}
LIBRARY_KINDS = {"pe_import": "pe_library", "pe_delay_import": "pe_delay_library"}


def optional(value, check):
    return None if value is None else check(value)


def imports_page(value, limit):
    object_fields(value, {"rows", "has_more", "total_rows", "format", "limitations"})
    if value["format"] not in ("pe", "elf", "unknown"):
        raise invalid()
    rows = []
    for row in listed(value["rows"], limit):
        object_fields(row, IMPORT_ROW)
        if row["kind"] not in policy.IMPORT_KINDS or (row["library"] is None) == (row["kind"] in LIBRARY_KINDS):
            raise invalid()
        name, raw = text(row["name"], policy.IMPORT_NAME), text(row["name_hex"], r"(?:[0-9a-f]{2}){0,256}")
        length = number(row["name_bytes"], 2**32 - 1)
        # Hex appears exactly when the printable name differs from, or cuts, the original bytes.
        original = bytes.fromhex(raw)
        printable = "".join(chr(byte) if 0x20 <= byte <= 0x7E else "?" for byte in original)
        if (len(name) != length if not raw else len(original) != min(length, policy.MAX_IMPORT_NAME) or
                name != printable or length == len(original) and printable.encode("ascii") == original):
            raise invalid()
        if row["ordinal"] is not None and row["kind"] not in LIBRARY_KINDS:
            raise invalid()
        rows.append({"kind": row["kind"], "index": number(row["index"], policy.MAX_IMPORT_ROWS),
                     "library": optional(row["library"], lambda item: number(item, 255)), "name": name,
                     "name_hex": raw, "name_bytes": length, "ordinal": optional(row["ordinal"], lambda item: number(item, 65535)),
                     "address": optional(row["address"], lambda item: text(item, HEX64))})
    limitations = listed(value["limitations"], len(policy.IMPORT_LIMITATIONS))
    if any(item not in policy.IMPORT_LIMITATIONS for item in limitations) or limitations != sorted(set(limitations)):
        raise invalid()
    return {"rows": rows, "has_more": boolean(value["has_more"]), "format": value["format"],
            "total_rows": number(value["total_rows"], policy.MAX_IMPORT_ROWS), "limitations": list(limitations)}


PE32_MACHINES = frozenset({"0x14c", "0x1c0", "0x1c2", "0x1c4"})  # i386 and 32-bit ARM: 32-bit pointers


def derived(reply):
    """Arithmetic on validated artifact_summary fields, so a model never has to convert or add addresses itself.

    PE: the entry point's virtual address (image_base + entry_rva, wrapped as the loader's pointer width wraps it)
    and the index of the section that holds it, or None when no section does. The index is left out when the
    header lists more sections than the summary carries, since the entry may be in one not shown.
    ELF: the entry address in hex. No judgments, only numbers the projected fields already imply.
    """
    summary = reply.get("summary") if isinstance(reply.get("summary"), dict) else {}
    found = {}
    pe = summary.get("pe")
    if isinstance(pe, dict) and pe.get("parsed") and "entry_rva" in pe:
        entry, base = int(pe["entry_rva"], 16), int(pe["image_base"], 16)
        width = 32 if pe.get("machine") in PE32_MACHINES and base <= 0xFFFFFFFF else 64
        found["entry_va"] = hex((base + entry) % (1 << width))
        if pe.get("sections_count") == len(pe["sections"]):
            found["entry_section"] = next((index for index, section in enumerate(pe["sections"])
                                           if int(section["rva"], 16) <= entry < int(section["rva"], 16)
                                           + max(section["virtual_size"], section["raw_size"])), None)
    elf = summary.get("elf")
    if isinstance(elf, dict) and "e_entry" in elf:
        found["e_entry_hex"] = hex(elf["e_entry"])
    return {**reply, "derived": found} if found else reply


def approved_excerpt(value):
    object_fields(value, {"trust", "text", "sha256_of_serialized_result", "serialized_bytes", "truncated"})
    if value["trust"] != "untrusted_sample_derived_data" or not isinstance(value["text"], str):
        raise invalid()
    if len(value["text"]) > policy.MAX_EXCERPT or any(not " " <= ch <= "~" for ch in value["text"]):
        raise invalid()
    if not policy.match(value["sha256_of_serialized_result"], policy.DIGEST):
        raise invalid()
    return {**value, "serialized_bytes": number(value["serialized_bytes"], 2**32 - 1),
            "truncated": boolean(value["truncated"])}


# ---- Byte-level tools: numbers, offsets and Forge labels only ------------------------------------------------

STATIC_ROW = {
    "carve_scan": {"offset", "type", "va"},
    "string_search": {"offset", "encoding", "va"},
    "crypto_constants": {"offset", "algorithm", "constant", "va"},
    "api_hash_resolve": {"offset", "value", "algorithm", "dll", "api", "va"},
}
MAGICS = set(statics.TYPES) | {"text", "unknown"}
FAILURES = set(statics.STEP_ERRORS) | {"range_outside_artifact"}
PE_HINTS = {"entry_outside_sections", "entry_in_last_section", "entry_section_not_executable", "high_entropy_section",
            "writable_executable_section", "import_count_low", "import_table_empty", "virtual_only_section", "overlay_present",
            "tls_callbacks"}
PE_NUMBERS = {"machine": 0xFFFF, "timestamp": 0xFFFFFFFF, "characteristics": 0xFFFF, "subsystem": 0xFFFF,
              "dll_characteristics": 0xFFFF, "image_base": 2**64 - 1, "entry_rva": 0xFFFFFFFF, "sections_count": 0xFFFF,
              "high_entropy_sections": 0xFFFF, "writable_executable_sections": 0xFFFF,
              "import_libraries": 0xFFFFFFFF, "import_functions": 0xFFFFFFFF, "exports": 0xFFFFFFFF,
              "debug_entries": 0xFFFF, "rich_header_entries": 0xFFFF, "checksum_declared": 0xFFFFFFFF,
              "certificate_bytes": 0xFFFFFFFF, "overlay_bytes": policy.MAX_ARTIFACT}


def ratio(value):
    if type(value) is not float or not 0.0 <= value <= 1.0 or round(value, 4) != value:
        raise invalid()
    return value


def optional_number(value, maximum=policy.MAX_ARTIFACT):
    return None if value is None else number(value, maximum)


def transform(value, arguments, view):
    outcome = "failure" if isinstance(value, dict) and "failure" in value else "output"
    object_fields(value, {"input", "steps", outcome} | ({"view"} if view else set()))
    span = object_fields(value["input"], {"start", "length"})
    if span["start"] != arguments["start"] or number(span["length"], arguments["length"]) != span["length"]:
        raise invalid()
    if value["steps"] != len(arguments["recipe"]):
        raise invalid()
    result = {"input": {"start": span["start"], "length": span["length"]}, "steps": value["steps"]}
    if outcome == "failure":
        failure = object_fields(value["failure"], {"failed_step", "reason"})
        step = failure["failed_step"]
        if failure["reason"] not in FAILURES or not (step is None or (type(step) is int and 0 <= step < value["steps"])):
            raise invalid()
        result["failure"] = {"failed_step": step, "reason": failure["reason"]}
    else:
        output = object_fields(value["output"], {"size", "entropy", "printable_ratio", "magic"})
        if output["magic"] not in MAGICS or round(output["entropy"], 1) != output["entropy"] or \
                round(output["printable_ratio"], 1) != output["printable_ratio"]:
            raise invalid()
        result["output"] = {"size": number(output["size"], statics.MAX_OUTPUT), "entropy": entropy(output["entropy"]),
                            "printable_ratio": ratio(output["printable_ratio"]), "magic": output["magic"]}
    if view:
        window = object_fields(value["view"], {"skip", "bytes"})
        if window["skip"] != arguments["skip"]:
            raise invalid()
        result["view"] = {"skip": window["skip"], "bytes": number(window["bytes"], statics.VIEW_BYTES)}
    return result


def static_row(name, row, arguments):
    object_fields(row, STATIC_ROW[name])
    lookup = name == "api_hash_resolve" and bool(arguments["hashes"])
    result = {"offset": None if lookup and row["offset"] is None else number(row["offset"]),
              "va": None if row["va"] is None else text(row["va"], policy.ADDRESS)}
    if name == "carve_scan":
        if row["type"] not in statics.TYPES:
            raise invalid()
        result["type"] = row["type"]
    elif name == "string_search":
        if row["encoding"] not in ("ascii", "utf16le"):
            raise invalid()
        result["encoding"] = row["encoding"]
    elif name == "crypto_constants":
        if row["algorithm"] not in statics.ALGORITHMS or row["constant"] not in statics.CONSTANT_LABELS:
            raise invalid()
        result.update(algorithm=row["algorithm"], constant=row["constant"])
    else:
        value = number(row["value"], 0xFFFFFFFF)
        if (row["algorithm"] not in statics.HASH_ALGORITHMS or row["dll"] not in api_names.APIS or
                row["api"] not in api_names.APIS[row["dll"]] or (lookup and value not in arguments["hashes"])):
            raise invalid()
        result.update(value=value, algorithm=row["algorithm"], dll=row["dll"], api=row["api"])
    return result


def static_page(name, value, arguments):
    fields = {"rows", "total", "has_more", "scan_truncated"}
    if name == "api_hash_resolve":
        fields |= {"mode", "scanned_bytes", "by_algorithm"}
    object_fields(value, fields)
    rows = listed(value["rows"], arguments["limit"])
    result = {"rows": [static_row(name, row, arguments) for row in rows],
              "total": number(value["total"], statics.MAX_ROWS), "has_more": boolean(value["has_more"]),
              "scan_truncated": boolean(value["scan_truncated"])}
    if name == "api_hash_resolve":
        if value["mode"] != ("lookup" if arguments["hashes"] else "scan"):
            raise invalid()
        counts = value["by_algorithm"]
        if not isinstance(counts, dict) or not set(counts) <= set(statics.HASH_ALGORITHMS):
            raise invalid()
        result.update(mode=value["mode"], scanned_bytes=number(value["scanned_bytes"], statics.HASH_SCAN_BYTES),
                      by_algorithm={key: number(count, statics.MAX_ROWS + 1) for key, count in counts.items()})
    return result


def pe_structure(value):
    if not isinstance(value, dict) or type(value.get("parsed")) is not bool:
        raise invalid()
    if not value["parsed"]:
        object_fields(value, {"parsed", "limitation"})
        if value["limitation"] not in ("pefile_unavailable", "pe_parse_failed"):
            raise invalid()
        return {"parsed": False, "limitation": value["limitation"]}
    flags = {"dll", "dotnet", "checksum_valid"}
    object_fields(value, set(PE_NUMBERS) | flags | {"parsed", "bits", "entry_section_index", "imphash", "resources",
                                                    "tls_callbacks", "overlay_offset", "overlay_entropy", "hints"})
    if value["bits"] not in (32, 64):
        raise invalid()
    resources = value["resources"]
    if not isinstance(resources, dict) or len(resources) > 64 or not all(
            policy.match(key, r"[0-9]{1,5}|named|large_id") for key in resources):
        raise invalid()
    hints = listed(value["hints"], len(PE_HINTS))
    if not set(hints) <= PE_HINTS or len(set(hints)) != len(hints):
        raise invalid()
    tls = value["tls_callbacks"]
    if type(tls) is not int or not -1 <= tls <= 64:
        raise invalid()
    return {"parsed": True, "bits": value["bits"],
            **{field: number(value[field], maximum) for field, maximum in PE_NUMBERS.items()},
            **{field: boolean(value[field]) for field in flags},
            "entry_section_index": optional_number(value["entry_section_index"], 0xFFFF),
            "imphash": None if value["imphash"] is None else text(value["imphash"], r"[0-9a-f]{32}"),
            "resources": {key: number(count, 0xFFFF) for key, count in resources.items()},
            "tls_callbacks": tls, "overlay_offset": optional_number(value["overlay_offset"]),
            "overlay_entropy": None if value["overlay_entropy"] is None else entropy(value["overlay_entropy"]),
            "hints": hints}


def structure_summary(value):
    if not isinstance(value, dict):
        raise invalid()
    object_fields(value, {"size", "magic", "entropy", "entropy_profile"} | ({"pe"} if "pe" in value else set()))
    if value["magic"] not in MAGICS:
        raise invalid()
    result = {"size": number(value["size"]), "magic": value["magic"], "entropy": entropy(value["entropy"]),
              "entropy_profile": [entropy(item) for item in listed(value["entropy_profile"], statics.PROFILE_BLOCKS)]}
    if "pe" in value:
        result["pe"] = pe_structure(value["pe"])
    return result


def yara_test(value):
    if not isinstance(value, dict) or type(value.get("compiled")) is not bool:
        raise invalid()
    if not value["compiled"]:
        object_fields(value, {"compiled", "error", "line"})
        if value["error"] not in policy.YARA_ERRORS:
            raise invalid()
        return {"compiled": False, "error": value["error"], "line": optional_number(value["line"], 99999)}
    # Which rules and strings matched, and where, is in the excerpt: a rule's conditions can read sample bytes.
    object_fields(value, {"compiled", "rules", "artifacts_scanned", "scan_errors", "scan_truncated", "target_matched",
                          "other_artifacts_matched"})
    return {"compiled": True, "rules": number(value["rules"], 100000),
            "artifacts_scanned": number(value["artifacts_scanned"], 256),
            "scan_errors": number(value["scan_errors"], 256), "scan_truncated": boolean(value["scan_truncated"]),
            "target_matched": boolean(value["target_matched"]),
            "other_artifacts_matched": number(value["other_artifacts_matched"], 256)}


def counts(value, keys, maximum=10 ** 7):
    if not isinstance(value, dict) or not set(value) <= set(keys):
        raise invalid()
    return {key: number(count, maximum) for key, count in value.items()}


DOCUMENT_NUMBERS = {"streams", "vba_modules", "vba_source_bytes", "parts", "encrypted_members", "external_relationships",
                    "dde_fields", "obfuscated_names", "base64_runs", "longest_base64_run", "char_code_calls",
                    "concatenations", "lines", "longest_line"}


def document_summary(value, arguments, view):
    if not isinstance(value, dict) or value.get("format") not in documents.FORMATS:
        raise invalid()
    allowed = DOCUMENT_NUMBERS | {"format", "size", "flags", "autoexec_keywords", "suspicious_keywords", "keywords",
                                  "streams", "controls", "lnk", "language", "markers", "base64_run_offsets"}
    if view:
        allowed |= {"view"}
    if not value.keys() <= allowed or not {"format", "size", "flags"} <= value.keys():
        raise invalid()
    result = {"format": value["format"], "size": number(value["size"])}
    flags = listed(value["flags"], len(documents.FLAGS))
    if not set(flags) <= set(documents.FLAGS):
        raise invalid()
    result["flags"] = flags
    for key in DOCUMENT_NUMBERS & value.keys():
        if key == "streams" and isinstance(value[key], list):
            continue
        result[key] = number(value[key], 2 ** 40)
    if isinstance(value.get("streams"), list):
        result["streams"] = []
        for row in listed(value["streams"], documents.MAX_ITEMS):
            object_fields(row, {"offset", "length", "flate"})
            result["streams"].append({"offset": number(row["offset"]), "length": number(row["length"]),
                                      "flate": boolean(row["flate"])})
    if "autoexec_keywords" in value:
        result["autoexec_keywords"] = counts(value["autoexec_keywords"], documents.AUTOEXEC)
    if "suspicious_keywords" in value:
        result["suspicious_keywords"] = counts(value["suspicious_keywords"], documents.SUSPICIOUS)
    if "keywords" in value:
        result["keywords"] = counts(value["keywords"], documents.PDF_KEYWORDS)
    if "controls" in value:
        result["controls"] = counts(value["controls"], ("object", "objdata", "objclass", "objupdate", "objemb",
                                                        "objlink", "bin"))
    if "lnk" in value:
        shortcut = object_fields(value["lnk"], {"flags", "file_attributes", "show_command", "arguments_length",
                                                "target_kind"})
        lnk_flags = listed(shortcut["flags"], len(documents.LNK_FLAGS))
        if not set(lnk_flags) <= set(documents.LNK_FLAGS) or shortcut["target_kind"] not in documents.TARGET_KINDS:
            raise invalid()
        result["lnk"] = {"flags": lnk_flags, "file_attributes": number(shortcut["file_attributes"], 0xFFFFFFFF),
                         "show_command": number(shortcut["show_command"], 0xFFFFFFFF),
                         "arguments_length": number(shortcut["arguments_length"], 65535),
                         "target_kind": shortcut["target_kind"]}
    if "language" in value:
        if value["language"] not in documents.LANGUAGES:
            raise invalid()
        result["language"] = value["language"]
        markers = documents.SCRIPT_MARKERS.get(value["language"], ())
        result["markers"] = counts(value.get("markers", {}), markers)
    if "base64_run_offsets" in value:
        result["base64_run_offsets"] = [
            {"offset": number(object_fields(row, {"offset", "length"})["offset"]), "length": number(row["length"])}
            for row in listed(value["base64_run_offsets"], 32)]
    if view:
        window = object_fields(value["view"], {"part", "skip", "returned", "total"})
        if window["part"] != arguments["part"] or window["skip"] != arguments["skip"]:
            raise invalid()
        result["view"] = {"part": window["part"], "skip": window["skip"],
                          "returned": number(window["returned"], documents.VIEW_CHARS),
                          "total": number(window["total"], 2 ** 31)}
    return result


def score(value):
    if value is None:
        return None
    if type(value) is not float or not 0.0 <= value <= 1.0 or round(value, 3) != value:
        raise invalid()
    return value


def optional_flag(value):
    return None if value is None else boolean(value)


def compare_summary(value, arguments):
    object_fields(value, {"identical", "sizes", "byte_similarity", "string_similarity", "imphash_equal",
                          "rich_header_equal", "sections_identical", "code_similarity", "other"})
    sizes = listed(value["sizes"], 2)
    if len(sizes) != 2 or value["other"] != arguments["other"]:
        raise invalid()
    return {"identical": boolean(value["identical"]), "sizes": [number(size) for size in sizes],
            "byte_similarity": score(value["byte_similarity"]), "string_similarity": score(value["string_similarity"]),
            "imphash_equal": optional_flag(value["imphash_equal"]),
            "rich_header_equal": optional_flag(value["rich_header_equal"]),
            "sections_identical": optional_number(value["sections_identical"], 0xFFFF),
            "code_similarity": score(value["code_similarity"]), "other": value["other"]}


def package_summary(value):
    if not isinstance(value, dict) or value.get("kind") not in packages.PACKAGE_KINDS:
        raise invalid()
    flags = listed(value.get("flags"), len(packages.PACKAGE_FLAGS))
    if not set(flags) <= set(packages.PACKAGE_FLAGS):
        raise invalid()
    kind = value["kind"]
    result = {"kind": kind, "flags": flags}
    if kind == "dotnet":
        object_fields(value, {"kind", "flags", "dotnet"})
        net = value["dotnet"]
        if not isinstance(net, dict) or type(net.get("parsed")) is not bool:
            raise invalid()
        if not net["parsed"]:
            object_fields(net, {"parsed"})
            result["dotnet"] = {"parsed": False}
        else:
            object_fields(net, {"parsed", "metadata_version_length", "streams", "tables"})
            result["dotnet"] = {"parsed": True,
                                "metadata_version_length": number(net["metadata_version_length"], 255),
                                "streams": counts(net["streams"], ("strings", "user_strings", "blob", "guid"), 2 ** 32),
                                "tables": counts(net["tables"], tuple(packages.NET_TABLES), 2 ** 32)}
    elif kind in ("apk", "jar", "zip") and "entries" in value:
        object_fields(value, {"kind", "flags", "entries", "dex_files", "dex", "classes", "native_libraries",
                              "signature_files", "android_manifest", "assets", "short_class_names"})
        result.update({key: number(value[key], 2 ** 32) for key in ("entries", "dex_files", "classes",
                                                                    "signature_files", "assets", "short_class_names")})
        result["dex"] = counts(value["dex"], ("string_ids", "type_ids", "proto_ids", "field_ids", "method_ids",
                                              "class_defs"), 2 ** 40)
        result["native_libraries"] = counts(value["native_libraries"], packages.ABIS, 2 ** 32)
        result["android_manifest"] = boolean(value["android_manifest"])
    elif kind == "dex" and "dex" in value:
        object_fields(value, {"kind", "flags", "dex"})
        result["dex"] = counts(value["dex"], ("string_ids", "type_ids", "proto_ids", "field_ids", "method_ids",
                                              "class_defs"), 2 ** 32)
    else:
        object_fields(value, {"kind", "flags"})
    return result


def artifact_cli(summary, arguments, size):
    command = arguments["command"]
    if command == "file":
        label = object_fields(summary, {"mime_type"})["mime_type"]
        if isinstance(label, str) and label in policy.CLI_MIME_TYPES:
            return {"mime_type": label}
    elif command == "wc":
        return {"newline_count": number(object_fields(summary, {"newline_count"})["newline_count"], size)}
    elif command == "sha256sum":
        digest = object_fields(summary, {"sha256"})["sha256"]
        if digest == arguments["artifact"]:
            return {"sha256": digest}
    raise invalid()


def project(reply, name, arguments, include, rules=None):
    required = {"tool", "artifact", "artifact_bytes", "summary"}
    if name in policy.METADATA_ONLY and include:
        raise invalid()
    # Import names are the granted result itself, so they cross as validated rows, not an excerpt.
    if include and name not in ("artifact_summary", "artifact_imports"):
        required.add("evidence_excerpt")
    object_fields(reply, required)
    if reply["tool"] != name or reply["artifact"] != arguments["artifact"]:
        raise invalid()
    size = number(reply["artifact_bytes"])
    summary = reply["summary"]
    if not isinstance(summary, dict):
        raise invalid()
    if name == "artifact_summary":
        summary = technical_summary(summary)
    elif name == "artifact_cli":
        summary = artifact_cli(summary, arguments, size)
    elif name == "yara_scan":
        summary = yara_page(summary, arguments["limit"], rules)
    elif name == "capa_triage":
        summary = capa_page(summary, arguments["limit"])
    elif name == "artifact_imports":
        if not include:
            raise invalid()
        summary = imports_page(summary, arguments["limit"])
    elif name in ("bytes_transform", "bytes_view"):
        summary = transform(summary, arguments, name == "bytes_view")
    elif name == "artifact_structure":
        summary = structure_summary(summary)
    elif name == "test_yara_rule":
        summary = yara_test(summary)
    elif name in ("document_triage", "document_view"):
        summary = document_summary(summary, arguments, name == "document_view")
    elif name == "artifact_compare":
        summary = compare_summary(summary, arguments)
    elif name == "package_triage":
        summary = package_summary(summary)
    elif name in STATIC_ROW:
        summary = static_page(name, summary, arguments)
    elif name in policy.PAGED:
        summary = page(name, summary, arguments["limit"])
    else:
        object_fields(summary, {"provider_response", "top_level_fields"})
        if summary["provider_response"] != "structured":
            raise invalid()
        summary = {"provider_response": "structured", "top_level_fields": number(summary["top_level_fields"], 10000)}
    result = {"tool": name, "artifact": arguments["artifact"], "artifact_bytes": size, "summary": summary}
    if "evidence_excerpt" in required:
        result["evidence_excerpt"] = approved_excerpt(reply["evidence_excerpt"])
    return result
