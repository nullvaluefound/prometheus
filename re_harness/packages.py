"""Static comparison of two artifacts, and triage of managed code and packages, for the offline worker.

compare(a, b) measures how alike two samples are, for variant and family work: identical sections, imphash and rich
header equality, and MinHash estimates of byte, code and string overlap. package(data) reads .NET metadata table
counts and Android or Java package structure. Both return numbers and Forge labels only: no names, strings or code.
"""

import hashlib
import io
import re
import struct
import zipfile
import zlib

SHINGLE = 8
SKETCH = 256
MAX_COMPARE = 4 * 1024 * 1024
ABIS = ("armeabi", "armeabi-v7a", "arm64-v8a", "x86", "x86_64", "mips", "mips64", "riscv64", "other")
NET_TABLES = {"type_ref": 0x01, "type_def": 0x02, "field": 0x04, "method_def": 0x06, "member_ref": 0x0A,
              "module_ref": 0x1A, "impl_map": 0x1C, "assembly_ref": 0x23, "manifest_resource": 0x28}
PACKAGE_KINDS = ("dotnet", "apk", "jar", "dex", "zip", "none")
PACKAGE_FLAGS = ("pinvoke", "embedded_resources", "native_libraries", "multidex", "signed", "unsigned",
                 "android_manifest", "obfuscated_names_hint", "parse_failed")
PARSE_ERRORS = (struct.error, ValueError, IndexError, OverflowError, MemoryError, zlib.error, EOFError,
                zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError)


# ---- Comparison -----------------------------------------------------------------------------------------------

def sketch(data):
    """A bottom-k MinHash sketch of the data's 8-byte shingles."""
    if len(data) < SHINGLE:
        return frozenset()
    view = data[:MAX_COMPARE]
    values = {zlib.crc32(view[index:index + SHINGLE]) for index in range(len(view) - SHINGLE + 1)}
    return frozenset(sorted(values)[:SKETCH * 4])


def similarity(first, second):
    """Estimated Jaccard similarity of two sketches, 0.0-1.0, to 3 places."""
    if not first or not second:
        return 0.0
    union = sorted(first | second)[:SKETCH]
    shared = sum(1 for value in union if value in first and value in second)
    return round(shared / len(union), 3)


def strings_sketch(data):
    return frozenset(zlib.crc32(match.group(0)) for match in re.finditer(rb"[\x20-\x7e]{6,}", data[:MAX_COMPARE]))


def pe_parts(data):
    """(imphash, rich header hash, {section sha256}, code bytes) for a PE, or None."""
    try:
        import pefile
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    except Exception:  # pefile raises many types on malformed input
        return None
    try:
        imphash = pe.get_imphash() or None
    except Exception:
        imphash = None
    rich = pe.parse_rich_header() if hasattr(pe, "parse_rich_header") else None
    rich_hash = hashlib.sha256(bytes(rich["clear_data"])).hexdigest() if rich and rich.get("clear_data") else None
    sections, code = set(), bytearray()
    for section in pe.sections:
        raw = section.get_data()[:MAX_COMPARE]
        if raw.strip(b"\x00"):
            sections.add(hashlib.sha256(raw).hexdigest())
        if section.Characteristics & 0x20000000 and len(code) < MAX_COMPARE:
            code += raw
    return imphash, rich_hash, sections, bytes(code[:MAX_COMPARE])


def compare(first, second):
    result = {"identical": first == second, "sizes": [len(first), len(second)],
              "byte_similarity": similarity(sketch(first), sketch(second)),
              "string_similarity": similarity(strings_sketch(first), strings_sketch(second)),
              "imphash_equal": None, "rich_header_equal": None, "sections_identical": None, "code_similarity": None}
    a, b = pe_parts(first), pe_parts(second)
    if a and b:
        result["imphash_equal"] = a[0] == b[0] if a[0] and b[0] else None
        result["rich_header_equal"] = a[1] == b[1] if a[1] and b[1] else None
        result["sections_identical"] = len(a[2] & b[2])
        result["code_similarity"] = similarity(sketch(a[3]), sketch(b[3])) if a[3] and b[3] else None
    return result


# ---- .NET metadata --------------------------------------------------------------------------------------------

def dotnet(data):
    """Row counts of the main .NET metadata tables and the metadata stream sizes, or None for a non-.NET file."""
    try:
        import pefile
        pe = pefile.PE(data=data, fast_load=True)
        directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]]
        if not directory.VirtualAddress or directory.Size < 72:
            return None
        header = pe.get_offset_from_rva(directory.VirtualAddress)
        # IMAGE_COR20_HEADER: cb, runtime version, then the metadata directory (RVA, size) and flags.
        metadata_rva, _, flags = struct.unpack_from("<III", data, header + 8)
        root = pe.get_offset_from_rva(metadata_rva)
    except Exception:  # pefile raises many types on malformed input
        return None
    if data[root:root + 4] != b"BSJB":
        return {"parsed": False}
    try:
        return metadata(data, root, flags)
    except PARSE_ERRORS:  # a truncated or hostile metadata root
        return {"parsed": False}


def metadata(data, root, flags):
    length = struct.unpack_from("<I", data, root + 12)[0]
    if length > 255:  # ECMA-335 II.24.2.1: the version string is at most 255 bytes
        return {"parsed": False}
    pos = root + 16 + ((length + 3) & ~3) + 2
    count = struct.unpack_from("<H", data, pos)[0]
    pos += 2
    streams = {}
    for _ in range(min(count, 16)):
        offset, size = struct.unpack_from("<II", data, pos)
        pos += 8
        end = data.index(b"\x00", pos, pos + 32)  # stream names are at most 32 bytes with their terminator
        name = data[pos:end].decode("latin-1")
        pos = (end + 4) & ~3
        streams[name] = (root + offset, size)
    sizes = {"strings": streams.get("#Strings", (0, 0))[1], "user_strings": streams.get("#US", (0, 0))[1],
             "blob": streams.get("#Blob", (0, 0))[1], "guid": streams.get("#GUID", (0, 0))[1]}
    tables = streams.get("#~") or streams.get("#-")
    rows = {}
    if tables:
        start = tables[0]
        valid = struct.unpack_from("<Q", data, start + 8)[0]
        cursor = start + 24
        for bit in range(64):
            if valid >> bit & 1:
                rows[bit] = struct.unpack_from("<I", data, cursor)[0]
                cursor += 4
    return {"parsed": True, "metadata_version_length": length, "streams": sizes,
            "tables": {name: rows.get(index, 0) for name, index in NET_TABLES.items()}, "flags_raw": flags}


# ---- Android and Java packages --------------------------------------------------------------------------------

def dex_header(data):
    if len(data) < 0x70 or not data.startswith(b"dex\n"):
        return None
    fields = struct.unpack_from("<8I", data, 0x38)
    return {"string_ids": fields[0], "type_ids": fields[2], "proto_ids": fields[4], "field_ids": fields[6],
            "method_ids": struct.unpack_from("<I", data, 0x58)[0], "class_defs": struct.unpack_from("<I", data, 0x60)[0]}


def archive(data):
    try:
        bundle = zipfile.ZipFile(io.BytesIO(data))
        names = [info.filename for info in bundle.infolist()[:20000]]
    except PARSE_ERRORS:
        return None
    dexes = [name for name in names if re.fullmatch(r"classes\d*\.dex", name)]
    kind = "apk" if "AndroidManifest.xml" in names or dexes else "jar" if any(
        name.endswith(".class") for name in names) or "META-INF/MANIFEST.MF" in names else "zip"
    abis = {}
    for name in names:
        match = re.fullmatch(r"lib/([^/]+)/[^/]+\.so", name)
        if match:
            abi = match.group(1) if match.group(1) in ABIS else "other"
            abis[abi] = abis.get(abi, 0) + 1
    dex = {"string_ids": 0, "type_ids": 0, "proto_ids": 0, "field_ids": 0, "method_ids": 0, "class_defs": 0}
    for name in dexes[:16]:
        info = bundle.getinfo(name)
        if info.file_size > 64 * 1024 * 1024:
            continue
        try:
            with bundle.open(name) as member:  # the header only, not the whole file
                header = dex_header(member.read(0x70))
        except PARSE_ERRORS:
            header = None
        for key, value in (header or {}).items():
            dex[key] += value
    signatures = sum(1 for name in names if re.fullmatch(r"META-INF/[^/]+\.(RSA|DSA|EC|SF)", name, re.IGNORECASE))
    short = sum(1 for name in names if re.fullmatch(r"(?:[a-z]{1,2}/)+[a-z]{1,2}\.class", name))
    return {"kind": kind, "entries": len(names), "dex_files": len(dexes), "dex": dex,
            "classes": sum(1 for name in names if name.endswith(".class")), "native_libraries": abis,
            "signature_files": signatures, "android_manifest": "AndroidManifest.xml" in names,
            "assets": sum(1 for name in names if name.startswith("assets/")), "short_class_names": short}


def package(data):
    """Numbers and labels for .NET assemblies, APK, JAR, DEX and other ZIPs. A structure that does not parse is the
    parse_failed flag, never an error."""
    try:
        return parse(data)
    except PARSE_ERRORS:
        kind = "dotnet" if data[:2] == b"MZ" else "zip" if data[:4] == b"PK\x03\x04" else (
            "dex" if data.startswith(b"dex\n") else "none")
        return {"kind": kind, "flags": ["parse_failed"]}


def parse(data):
    flags = set()
    summary = {"kind": "none"}
    if data[:2] == b"MZ":
        net = dotnet(data)
        if net is not None:
            summary = {"kind": "dotnet", "dotnet": net}
            if not net["parsed"]:
                flags.add("parse_failed")
            else:
                net.pop("flags_raw", None)
                if net["tables"]["impl_map"]:
                    flags.add("pinvoke")
                if net["tables"]["manifest_resource"]:
                    flags.add("embedded_resources")
    elif data[:4] == b"PK\x03\x04":
        found = archive(data)
        if found is None:
            flags.add("parse_failed")
            summary = {"kind": "zip"}
        else:
            summary = found
            if found["native_libraries"]:
                flags.add("native_libraries")
            if found["dex_files"] > 1:
                flags.add("multidex")
            flags.add("signed" if found["signature_files"] else "unsigned")
            if found["android_manifest"]:
                flags.add("android_manifest")
            if found["short_class_names"] > 20:
                flags.add("obfuscated_names_hint")
    elif data.startswith(b"dex\n"):
        header = dex_header(data)
        summary = {"kind": "dex", "dex": header} if header else {"kind": "dex"}
        if header is None:
            flags.add("parse_failed")
    summary["flags"] = sorted(flags)
    return summary
