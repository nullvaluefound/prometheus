"""Static byte analysis for the offline worker: recipes, carving, search, constants, API hashes and structure.

Every function reads bytes and returns numbers, offsets and Forge-defined labels. None executes, emulates or reaches
the network, and none returns sample text: decoded or matched bytes leave the worker only through bytes_view, as an
excerpt under an operator grant. A recipe is a fixed list of named steps, not code, so its result can be reproduced.
"""

import base64
import binascii
import bz2
import functools
import hashlib
import lzma
import math
import re
import struct
import zlib

from . import api_names

MAX_RANGE = 1024 * 1024  # input bytes one recipe reads
MAX_OUTPUT = 8 * 1024 * 1024  # bytes one recipe may produce
VIEW_BYTES = 1024  # output bytes bytes_view shows: 64 hexdump rows fit the excerpt budget
# bytes_transform describes an output without a grant, so the description must not act as an oracle on a few
# model-chosen bytes: no exact hash, nothing below this size, and coarse entropy and printable ratio.
MIN_DESCRIBED = 64
MAX_SECTION_SAMPLE = 1024 * 1024  # bytes of each section whose entropy is measured
MAX_CANDIDATES = 200000  # signature hits carving checks before it reports truncation
MAX_STEPS = 8
MAX_ROWS = 5000  # rows a scan keeps before it reports truncation
HASH_SCAN_BYTES = 16 * 1024 * 1024
PROFILE_BLOCKS = 64
OPS = ("base64", "base64url", "hex", "xor", "add", "sub", "rol", "ror", "rc4", "zlib", "deflate", "gzip", "lzma",
       "bz2", "reverse", "utf16le")
KEYED = frozenset({"xor", "add", "sub", "rc4"})
COUNTED = frozenset({"rol", "ror"})
STEP_ERRORS = ("invalid_base64", "invalid_hex", "invalid_utf16", "decompress_failed", "incomplete_stream",
               "output_too_large", "empty_input", "too_small_to_describe")


class StepError(ValueError):
    """A recipe step could not apply. str() is one of STEP_ERRORS."""


# ---- Measures -------------------------------------------------------------------------------------------------

def entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for value, count in zip(*_histogram(data)):
        counts[value] = count
    total = len(data)
    return round(-sum(c / total * math.log2(c / total) for c in counts if c), 3)


def _histogram(data):
    seen = {}
    for value in set(data):
        seen[value] = data.count(value)
    return list(seen), list(seen.values())


def printable_ratio(data):
    if not data:
        return 0.0
    printable = sum(data.count(value) for value in set(data) if 32 <= value < 127 or value in (9, 10, 13))
    return round(printable / len(data), 4)


# ---- Magic and carving ----------------------------------------------------------------------------------------

SIGNATURES = (
    ("elf", b"\x7fELF"), ("macho", b"\xfe\xed\xfa\xce"), ("macho", b"\xfe\xed\xfa\xcf"),
    ("macho", b"\xce\xfa\xed\xfe"), ("macho", b"\xcf\xfa\xed\xfe"), ("zip", b"PK\x03\x04"),
    ("ole", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"), ("pdf", b"%PDF-"), ("rtf", b"{\\rtf"),
    ("xz", b"\xfd7zXZ\x00"), ("7z", b"7z\xbc\xaf\x27\x1c"), ("rar", b"Rar!\x1a\x07"),
    ("cab", b"MSCF\x00\x00\x00\x00"), ("png", b"\x89PNG\r\n\x1a\n"), ("gif", b"GIF87a"), ("gif", b"GIF89a"),
    ("lnk", b"\x4c\x00\x00\x00\x01\x14\x02\x00"), ("dex", b"dex\n03"), ("wasm", b"\x00asm\x01\x00\x00\x00"),
    ("sqlite", b"SQLite format 3\x00"), ("onenote", bytes.fromhex("e4525c7b8cd8a74daeb15378d02996d3")),
)
TYPES = ("pe", "elf", "macho", "macho_fat", "java_class", "zip", "ole", "pdf", "rtf", "gzip", "bzip2", "xz", "7z",
         "rar", "cab", "png", "jpeg", "gif", "lnk", "dex", "wasm", "sqlite", "onenote")


def pe_at(data, offset, limit=0x1000):
    """True when a plausible PE header starts at offset: MZ, then PE\\0\\0 at e_lfanew inside the data."""
    if data[offset:offset + 2] != b"MZ" or offset + 0x40 > len(data):
        return False
    lfanew = struct.unpack_from("<I", data, offset + 0x3C)[0]
    return 0x40 <= lfanew <= limit and data[offset + lfanew:offset + lfanew + 4] == b"PE\x00\x00"


def is_pe(data):
    """A PE at offset 0, wherever its header sits in the file."""
    return pe_at(data, 0, limit=max(len(data) - 4, 0x40))


def type_at(data, offset):
    """The Forge label of the file type that starts at offset, or None."""
    if pe_at(data, offset) or (offset == 0 and is_pe(data)):
        return "pe"
    head = data[offset:offset + 16]
    for label, signature in SIGNATURES:
        if head.startswith(signature):
            return label
    if head.startswith(b"\xca\xfe\xba\xbe") and len(head) >= 8:
        # Mach-O fat headers count architectures (small); Java class files carry a major version of 45 or more.
        return "macho_fat" if struct.unpack_from(">I", head, 4)[0] < 30 else "java_class"
    if head.startswith(b"\x1f\x8b\x08") and len(head) >= 10 and not head[3] & 0xE0 and (head[9] <= 13 or
                                                                                         head[9] == 255):
        return "gzip"
    if head.startswith(b"BZh") and len(head) >= 10 and 0x31 <= head[3] <= 0x39 and head[4:10] == b"1AY&SY":
        return "bzip2"
    if head.startswith(b"\xff\xd8\xff") and len(head) >= 4 and head[3] in (0xDB, 0xE0, 0xE1, 0xEE):
        return "jpeg"
    return None


def magic(data):
    return type_at(data, 0) or ("text" if data and printable_ratio(data[:4096]) > 0.95 else "unknown")


def carve(data):
    """[{offset, type}] of every embedded file signature, sorted by offset, and whether the scan was capped."""
    found, checked = set(), 0
    starts = [b"MZ", b"\xca\xfe\xba\xbe", b"BZh", b"\xff\xd8\xff", b"\x1f\x8b\x08"] + [
        signature for _, signature in SIGNATURES]
    for start in starts:
        index = data.find(start)
        while index != -1 and len(found) <= MAX_ROWS and checked < MAX_CANDIDATES:
            checked += 1
            label = type_at(data, index)
            if label:
                found.add((index, label))
            index = data.find(start, index + 1)
    rows = [{"offset": offset, "type": label} for offset, label in sorted(found)]
    return rows[:MAX_ROWS], len(rows) > MAX_ROWS or checked >= MAX_CANDIDATES


# ---- Recipes --------------------------------------------------------------------------------------------------

def _keystream(key, length):
    return (key * (length // len(key) + 1))[:length]


def _xor(data, key):
    if len(key) == 1:
        return data.translate(bytes(value ^ key[0] for value in range(256)))
    stream = _keystream(key, len(data))
    return (int.from_bytes(data, "little") ^ int.from_bytes(stream, "little")).to_bytes(len(data), "little")


def _add(data, key, sign):
    if len(key) == 1:
        return data.translate(bytes((value + sign * key[0]) & 0xFF for value in range(256)))
    stream = _keystream(key, len(data))
    return bytes((value + sign * k) & 0xFF for value, k in zip(data, stream))


def _rotate(data, count, left):
    count = count if left else 8 - count
    return data.translate(bytes(((value << count) | (value >> (8 - count))) & 0xFF for value in range(256)))


def _rc4(data, key):
    state = list(range(256))
    j = 0
    for i in range(256):
        j = (j + state[i] + key[i % len(key)]) & 0xFF
        state[i], state[j] = state[j], state[i]
    out = bytearray(len(data))
    i = j = 0
    for index, value in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + state[i]) & 0xFF
        state[i], state[j] = state[j], state[i]
        out[index] = value ^ state[(state[i] + state[j]) & 0xFF]
    return bytes(out)


def _decompress(decompressor, data):
    try:
        output = decompressor.decompress(data, MAX_OUTPUT + 1)
    except (zlib.error, lzma.LZMAError, OSError, EOFError, ValueError) as error:
        raise StepError("decompress_failed") from error
    if len(output) > MAX_OUTPUT:
        raise StepError("output_too_large")
    if not decompressor.eof:
        raise StepError("incomplete_stream")
    return output


def _base64(data, alphabet):
    text = b"".join(data.split()).rstrip(b"=")
    try:
        return base64.b64decode(text + b"=" * (-len(text) % 4), altchars=alphabet, validate=True)
    except (binascii.Error, ValueError) as error:
        raise StepError("invalid_base64") from error


def apply(step, data):
    op = step["op"]
    if not data and op not in ("reverse",):
        raise StepError("empty_input")
    key = bytes.fromhex(step["key"]) if op in KEYED else b""
    if op == "base64":
        return _base64(data, None)
    if op == "base64url":
        return _base64(data, b"-_")
    if op == "hex":
        try:
            text = re.sub(rb"\s|0x|\\x|,", b"", data).decode("ascii")
            return bytes.fromhex(text)
        except (UnicodeDecodeError, ValueError) as error:
            raise StepError("invalid_hex") from error
    if op == "xor":
        return _xor(data, key)
    if op in ("add", "sub"):
        return _add(data, key, 1 if op == "add" else -1)
    if op in ("rol", "ror"):
        return _rotate(data, step["count"], op == "rol")
    if op == "rc4":
        return _rc4(data, key)
    if op == "zlib":
        return _decompress(zlib.decompressobj(15), data)
    if op == "deflate":
        return _decompress(zlib.decompressobj(-15), data)
    if op == "gzip":
        return _decompress(zlib.decompressobj(31), data)
    if op == "lzma":
        return _decompress(lzma.LZMADecompressor(), data)
    if op == "bz2":
        return _decompress(bz2.BZ2Decompressor(), data)
    if op == "reverse":
        return data[::-1]
    if op == "utf16le":
        try:
            return data.decode("utf-16-le").encode("utf-8")
        except UnicodeDecodeError as error:
            raise StepError("invalid_utf16") from error
    raise ValueError("unknown_step")


def run_recipe(data, steps, describe_only=False):
    """(output, None) or (None, {failed_step, reason}). With describe_only, input and output under MIN_DESCRIBED
    bytes fail, so a description never characterises a handful of bytes."""
    if describe_only and len(data) < MIN_DESCRIBED:
        return None, {"failed_step": None, "reason": "too_small_to_describe"}
    for index, step in enumerate(steps):
        try:
            data = apply(step, data)
        except StepError as error:
            return None, {"failed_step": index, "reason": str(error)}
        if len(data) > MAX_OUTPUT:
            return None, {"failed_step": index, "reason": "output_too_large"}
    if describe_only and len(data) < MIN_DESCRIBED:
        return None, {"failed_step": None, "reason": "too_small_to_describe"}
    return data, None


def describe(data):
    """Size, file type, entropy to one decimal and printable ratio in tenths. Never a hash of the bytes."""
    return {"size": len(data), "entropy": round(entropy(data), 1),
            "printable_ratio": math.floor(printable_ratio(data) * 10) / 10, "magic": magic(data)}


def hexdump(data):
    """Rows of 16 bytes: offset, hex and a printable rendering with dots. Sample-derived: released only under a grant."""
    rows = []
    for start in range(0, len(data), 16):
        chunk = data[start:start + 16]
        rows.append({"offset": start, "hex": chunk.hex(),
                     "text": "".join(chr(value) if 32 <= value < 127 else "." for value in chunk)})
    return rows


# ---- Search ---------------------------------------------------------------------------------------------------

def string_search(data, query, encoding, ignore_case):
    """[{offset, encoding}] where the literal query occurs, and whether the scan was capped."""
    needles = []
    if encoding in ("ascii", "both"):
        needles.append(("ascii", query.encode("ascii")))
    if encoding in ("utf16le", "both"):
        needles.append(("utf16le", query.encode("utf-16-le")))
    rows = []
    for label, needle in needles:
        # A lookahead finds overlapping occurrences too: "AAAA" in "AAAAAAAA" at 0 through 4.
        pattern = re.compile(b"(?=" + re.escape(needle) + b")", re.IGNORECASE if ignore_case else 0)
        for found in pattern.finditer(data):
            rows.append({"offset": found.start(), "encoding": label})
            if len(rows) > MAX_ROWS:
                break
    rows.sort(key=lambda row: (row["offset"], row["encoding"]))
    return rows[:MAX_ROWS], len(rows) > MAX_ROWS


# ---- Crypto constants -----------------------------------------------------------------------------------------

def _dwords(values, order):
    return b"".join(struct.pack(order + "I", value) for value in values)


def _qwords(values, order):
    return b"".join(struct.pack(order + "Q", value) for value in values)


def _constants():
    table = [
        ("aes", "sbox", bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")),
        ("aes", "inverse_sbox", bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb")),
        ("aes", "rcon", bytes.fromhex("01020408102040801b36")),
        ("sm4", "sbox", bytes.fromhex("d690e9fecce13db716b614c228fb2c05")),
        ("des", "sbox1", bytes.fromhex("0e040d01020f0b08030a060c05090007")),
        ("chacha_salsa", "sigma", b"expand 32-byte k"),
        ("chacha_salsa", "tau", b"expand 16-byte k"),
        ("base64", "alphabet", b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"),
        ("rc4", "identity_table", bytes(range(256))),
    ]
    groups = [
        ("aes", "te0", [0xC66363A5, 0xF87C7C84, 0xEE777799, 0xF67B7B8D]),
        ("sha256", "k", [0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5]),
        ("sha256", "init", [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A]),
        ("md5_sha1", "init", [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]),
        ("md5", "t", [0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE]),
        ("crc32", "table", [0x00000000, 0x77073096, 0xEE0E612C, 0x990951BA]),
        ("crc32c", "table", [0x00000000, 0xF26B8303, 0xE13B70F7, 0x1350F3F4]),
        ("blowfish", "p_array", [0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344]),
    ]
    for algorithm, label, values in groups:
        table.append((algorithm, label + "_le", _dwords(values, "<")))
        table.append((algorithm, label + "_be", _dwords(values, ">")))
    table.append(("sha512", "k_le", _qwords([0x428A2F98D728AE22, 0x7137449123EF65CD], "<")))
    table.append(("sha512", "k_be", _qwords([0x428A2F98D728AE22, 0x7137449123EF65CD], ">")))
    # Single 32-bit constants that also appear in unrelated code: a lead to check in the decompilation, not proof.
    for algorithm, label, value in (("tea_xtea", "delta", 0x9E3779B9), ("tea_xtea", "decrypt_sum", 0xC6EF3720),
                                    ("rc5_rc6", "p32", 0xB7E15163), ("fnv1_32", "offset_basis", 0x811C9DC5),
                                    ("fnv1_32", "prime", 0x01000193), ("murmur2", "m", 0x5BD1E995),
                                    ("murmur3", "c1", 0xCC9E2D51), ("sha1", "k1", 0x5A827999),
                                    ("sha1", "k2", 0x6ED9EBA1)):
        table.append((algorithm, label + "_dword", struct.pack("<I", value)))
    return tuple(table)


CONSTANTS = _constants()
ALGORITHMS = tuple(sorted({algorithm for algorithm, _, _ in CONSTANTS}))
CONSTANT_LABELS = tuple(sorted({label for _, label, _ in CONSTANTS}))


def crypto_scan(data):
    """[{offset, algorithm, constant}] for every known constant, sorted, and whether the scan was capped."""
    rows = []
    for algorithm, label, pattern in CONSTANTS:
        index = data.find(pattern)
        while index != -1 and len(rows) <= MAX_ROWS:
            rows.append({"offset": index, "algorithm": algorithm, "constant": label})
            index = data.find(pattern, index + 1)
    rows.sort(key=lambda row: (row["offset"], row["algorithm"], row["constant"]))
    return rows[:MAX_ROWS], len(rows) > MAX_ROWS


# ---- API hashes -----------------------------------------------------------------------------------------------

MASK = 0xFFFFFFFF


def _ror(value, count):
    return ((value >> count) | (value << (32 - count))) & MASK


def _ror13(name):
    value = 0
    for char in name:
        value = (_ror(value, 13) + char) & MASK
    return value


def _djb2(name):
    value = 5381
    for char in name:
        value = (value * 33 + char) & MASK
    return value


def _djb2_xor(name):
    value = 5381
    for char in name:
        value = ((value * 33) ^ char) & MASK
    return value


def _sdbm(name):
    value = 0
    for char in name:
        value = (char + (value << 6) + (value << 16) - value) & MASK
    return value


def _fnv1a(name):
    value = 0x811C9DC5
    for char in name:
        value = ((value ^ char) * 0x01000193) & MASK
    return value


def _fnv1(name):
    value = 0x811C9DC5
    for char in name:
        value = ((value * 0x01000193) ^ char) & MASK
    return value


def _jenkins(name):
    value = 0
    for char in name:
        value = (value + char) & MASK
        value = (value + (value << 10)) & MASK
        value ^= value >> 6
    value = (value + (value << 3)) & MASK
    value ^= value >> 11
    return (value + (value << 15)) & MASK


def _x65599(name):
    value = 0
    for char in name:
        value = (value * 65599 + char) & MASK
    return value


HASHES = {
    "ror13": _ror13, "ror13_null": lambda name: _ror13(name + b"\x00"), "djb2": _djb2, "djb2_xor": _djb2_xor,
    "sdbm": _sdbm, "fnv1a32": _fnv1a, "fnv1_32": _fnv1, "crc32": lambda name: zlib.crc32(name) & MASK,
    "jenkins_oaat": _jenkins, "x65599": _x65599,
}
HASH_ALGORITHMS = tuple(sorted(HASHES)) + ("metasploit_ror13",)


@functools.lru_cache(maxsize=1)
def hash_table():
    """{value: [(algorithm, dll, api)]} over the Forge's API list. Built once per worker process."""
    table = {}
    for dll, names in api_names.APIS.items():
        module = (dll.upper() + "\x00").encode("utf-16-le")
        module_hash = _ror13(module)
        for name in names:
            raw = name.encode("ascii")
            for algorithm, function in HASHES.items():
                table.setdefault(function(raw), []).append((algorithm, dll, name))
            table.setdefault((module_hash + _ror13(raw + b"\x00")) & MASK, []).append(("metasploit_ror13", dll, name))
    return table


def hash_lookup(values):
    """[{value, algorithm, dll, api}] for each given 32-bit value that names a listed API."""
    table = hash_table()
    rows = [{"offset": None, "value": value, "algorithm": algorithm, "dll": dll, "api": api}
            for value in values for algorithm, dll, api in table.get(value, ())]
    return rows[:MAX_ROWS], len(rows) > MAX_ROWS


def hash_scan(data):
    """[{offset, value, algorithm, dll, api}] where a little-endian 32-bit value at any offset names a listed API.

    Only the first HASH_SCAN_BYTES are read, and values with a zero byte are skipped as too common.
    Returns (rows, truncated, scanned_bytes).
    """
    table = hash_table()
    window = data[:HASH_SCAN_BYTES]
    rows = []
    for alignment in range(4):
        usable = (len(window) - alignment) // 4 * 4
        if usable <= 0:
            continue
        values = memoryview(window[alignment:alignment + usable]).cast("I")
        if struct.pack("=I", 1) != struct.pack("<I", 1):  # the worker is little-endian; stay correct elsewhere
            values = struct.unpack("<%dI" % (usable // 4), window[alignment:alignment + usable])
        for index, value in enumerate(values):
            # Small integers, flags and aligned addresses carry zero bytes; real API hashes rarely do.
            if value in table and 0 not in value.to_bytes(4, "little"):
                for algorithm, dll, api in table[value]:
                    rows.append({"offset": alignment + index * 4, "value": value, "algorithm": algorithm,
                                 "dll": dll, "api": api})
            if len(rows) > MAX_ROWS:
                break
    rows.sort(key=lambda row: (row["offset"], row["algorithm"], row["api"]))
    return rows[:MAX_ROWS], len(rows) > MAX_ROWS, len(window)


# ---- Structure ------------------------------------------------------------------------------------------------

def entropy_profile(data):
    """Entropy of up to PROFILE_BLOCKS equal blocks: where packed or encrypted regions sit."""
    if not data:
        return []
    size = max(256, -(-len(data) // PROFILE_BLOCKS))
    return [entropy(data[start:start + size]) for start in range(0, len(data), size)][:PROFILE_BLOCKS]


def pe_structure(data):
    """Numeric PE structure and packer hints, without any name or string from the sample, or None."""
    try:
        import pefile
    except ImportError:
        return {"parsed": False, "limitation": "pefile_unavailable"}
    try:
        pe = pefile.PE(data=data, fast_load=True)
        # The DEBUG directory is not parsed: its declared size can make pefile allocate gigabytes.
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY[key] for key in (
            "IMAGE_DIRECTORY_ENTRY_IMPORT", "IMAGE_DIRECTORY_ENTRY_EXPORT", "IMAGE_DIRECTORY_ENTRY_RESOURCE",
            "IMAGE_DIRECTORY_ENTRY_TLS")])
    except Exception:  # pefile raises many types on malformed input
        return {"parsed": False, "limitation": "pe_parse_failed"}
    header = pe.OPTIONAL_HEADER
    sections = pe.sections
    entry = header.AddressOfEntryPoint
    entry_index = next((index for index, section in enumerate(sections)
                        if section.VirtualAddress <= entry < section.VirtualAddress + max(section.Misc_VirtualSize,
                                                                                         section.SizeOfRawData)),
                       None)
    executable = 0x20000000
    writable = 0x80000000
    imports = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
    functions = sum(len(entry_.imports) for entry_ in imports)
    resources = {}
    for entry_ in getattr(getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None), "entries", []) or []:
        key = "named" if entry_.id is None else str(entry_.id) if entry_.id <= 0xFFFF else "large_id"
        count = len(getattr(getattr(entry_, "directory", None), "entries", []) or [])
        resources[key] = resources.get(key, 0) + max(count, 1)
    tls_callbacks = 0
    tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
    if tls is not None and tls.struct.AddressOfCallBacks:
        try:
            rva = tls.struct.AddressOfCallBacks - header.ImageBase
            if rva < 0:
                raise ValueError("callbacks below the image base")
            offset = pe.get_offset_from_rva(rva)
            if offset is None or offset < 0:
                raise ValueError("callbacks outside the file")
            width = 8 if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS else 4
            while tls_callbacks < 64 and offset + width <= len(data) and \
                    int.from_bytes(data[offset:offset + width], "little"):
                tls_callbacks += 1
                offset += width
        except Exception:
            tls_callbacks = -1
    rich = pe.parse_rich_header() if hasattr(pe, "parse_rich_header") else None
    overlay = pe.get_overlay_data_start_offset()
    security = header.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    try:
        imphash = pe.get_imphash() or None
    except Exception:
        imphash = None
    high = sum(1 for value in section_entropies(pe) if value > 7.2)
    wx = sum(1 for section in sections if section.Characteristics & executable and section.Characteristics & writable)
    hints = []
    if entry_index is None:
        hints.append("entry_outside_sections")
    elif entry_index == len(sections) - 1 and len(sections) > 1:
        hints.append("entry_in_last_section")
    if entry_index is not None and not sections[entry_index].Characteristics & executable:
        hints.append("entry_section_not_executable")
    if high:
        hints.append("high_entropy_section")
    if wx:
        hints.append("writable_executable_section")
    if imports and functions < 10:
        hints.append("import_count_low")
    if not imports:
        hints.append("import_table_empty")
    if any(section.SizeOfRawData == 0 and section.Misc_VirtualSize > 0 for section in sections):
        hints.append("virtual_only_section")
    if overlay is not None:
        hints.append("overlay_present")
    if tls_callbacks > 0:
        hints.append("tls_callbacks")
    return {
        "parsed": True, "bits": 64 if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS else 32,
        "machine": pe.FILE_HEADER.Machine, "timestamp": pe.FILE_HEADER.TimeDateStamp,
        "characteristics": pe.FILE_HEADER.Characteristics, "dll": bool(pe.FILE_HEADER.Characteristics & 0x2000),
        "subsystem": header.Subsystem, "dll_characteristics": header.DllCharacteristics,
        "image_base": header.ImageBase, "entry_rva": entry, "entry_section_index": entry_index,
        "sections_count": len(sections), "high_entropy_sections": high, "writable_executable_sections": wx,
        "import_libraries": len(imports), "import_functions": functions,
        "exports": len(getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", []) or []),
        "imphash": imphash, "resources": dict(sorted(resources.items())[:64]),
        "tls_callbacks": tls_callbacks, "debug_entries": len(getattr(pe, "DIRECTORY_ENTRY_DEBUG", []) or []),
        "dotnet": bool(getattr(pe, "DIRECTORY_ENTRY_COM_DESCRIPTOR", None)),
        "rich_header_entries": len(rich["values"]) // 2 if rich and isinstance(rich.get("values"), list) else 0,
        "checksum_declared": header.CheckSum, "checksum_valid": bool(header.CheckSum) and pe.verify_checksum(),
        "certificate_bytes": security.Size, "overlay_offset": overlay,
        "overlay_bytes": len(data) - overlay if overlay is not None else 0,
        "overlay_entropy": entropy(data[overlay:overlay + MAX_RANGE]) if overlay is not None else None,
        "hints": hints,
    }


def structure(data):
    result = {"size": len(data), "magic": magic(data), "entropy": entropy(data[:MAX_OUTPUT]),
              "entropy_profile": entropy_profile(data)}
    if is_pe(data):
        result["pe"] = pe_structure(data)
    return result


def section_entropies(pe, limit=96):
    """Entropy of the first MAX_SECTION_SAMPLE bytes of up to limit sections, each distinct range measured once:
    pefile allows 2048 sections, which can all span the whole file."""
    seen, values = {}, []
    for section in pe.sections[:limit]:
        key = (section.PointerToRawData, section.SizeOfRawData)
        if key not in seen:
            try:
                seen[key] = entropy(section.get_data(length=min(section.SizeOfRawData, MAX_SECTION_SAMPLE)) or b"")
            except Exception:  # a section outside the file
                seen[key] = 0.0
        values.append(seen[key])
    return values


@functools.lru_cache(maxsize=4)
def _pe_layout(digest, data):
    try:
        import pefile
        pe = pefile.PE(data=data, fast_load=True)
        bits = 64 if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS else 32
        # pefile's adjusted pointers: file alignment rounds PointerToRawData down, as the loader does.
        return pe.OPTIONAL_HEADER.ImageBase, bits, [
            (s.get_PointerToRawData_adj(), s.SizeOfRawData, s.get_VirtualAddress_adj()) for s in pe.sections]
    except Exception:
        return None


def virtual_address(data, offset, digest=""):
    """The VA a file offset loads at, as 0x hex within the pointer width, for a PE section that maps it; else None."""
    if not is_pe(data):
        return None
    layout = _pe_layout(digest or hashlib.sha256(data[:4096]).hexdigest(), data)
    if layout is None:
        return None
    base, bits, sections = layout
    for raw, size, rva in sections:
        if raw <= offset < raw + size:
            value = base + rva + offset - raw
            return hex(value) if value < 1 << bits else None
    return None


def by_algorithm(rows):
    """How many matches each algorithm has. Real API hashing shows many matches under one algorithm."""
    counts = {}
    for row in rows:
        counts[row["algorithm"]] = counts.get(row["algorithm"], 0) + 1
    return dict(sorted(counts.items()))
