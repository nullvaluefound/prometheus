"""Static triage of documents, shortcuts and scripts for the offline worker. Pure Python, no new dependencies.

triage(data) returns (summary, content). The summary holds numbers, offsets and Forge-defined labels only: formats,
flags and counts of keywords from the Forge's own lists. The content holds what the document says (macro source,
link targets, shortcut command lines, PDF URIs and JavaScript) and leaves the worker only through document_view, under
an operator grant. Nothing here executes a macro, follows a link or renders a document.
"""

import io
import json
import re
import struct
import zipfile
import zlib

MAX_STREAMS = 512
MAX_STREAM = 16 * 1024 * 1024
MAX_SOURCE = 64 * 1024  # macro source kept per document
MAX_ITEMS = 64
MAX_ZIP_MEMBERS = 2000
MAX_ZIP_PART = 4 * 1024 * 1024
MAX_ZIP_TOTAL = 64 * 1024 * 1024  # decompressed bytes read from one archive, across all its parts
MAX_PROJECTS = 16  # VBA projects (dir streams) read per document
MAX_MODULES = 256  # VBA modules read per document
MAX_VBA_WORK = 64 * 1024 * 1024  # stream bytes read plus bytes decompressed for VBA, per document
MAX_KEYWORD_TEXT = 4 * 1024 * 1024  # macro source the keyword counts run over
MAX_STARTS = 4096  # places a PDF content pattern is tried at, per pattern
FORMATS = ("ole", "ooxml", "zip", "pdf", "rtf", "lnk", "script", "unknown")
AUTOEXEC = ("autoopen", "auto_open", "autoexec", "autoclose", "auto_close", "document_open", "documentopen",
            "document_close", "workbook_open", "workbook_activate", "workbook_beforeclose")
SUSPICIOUS = ("shell", "createobject", "getobject", "wscript.shell", "shell.application", "powershell", "cmd.exe",
              "urldownloadtofile", "xmlhttp", "winhttprequest", "adodb.stream", "savetofile", "environ", "chrw",
              "chr", "strreverse", "base64", "callbyname", "virtualalloc", "rtlmovememory", "createthread", "lib",
              "kill", "executeexcel4macro", "macscript", "run", "mshta", "regsvr32", "rundll32", "certutil")
PDF_KEYWORDS = ("obj", "endobj", "stream", "endstream", "xref", "trailer", "startxref", "Page", "Encrypt", "ObjStm",
                "JS", "JavaScript", "AA", "OpenAction", "AcroForm", "JBIG2Decode", "RichMedia", "Launch",
                "EmbeddedFile", "XFA", "URI", "SubmitForm", "GoToR")
SCRIPT_MARKERS = {
    "powershell": ("invoke-expression", "iex", "frombase64string", "-encodedcommand", "-enc ", "net.webclient",
                   "downloadstring", "downloadfile", "start-process", "invoke-webrequest", "[char]", "-join",
                   "set-mppreference", "bypass", "hidden", "add-type"),
    "javascript": ("eval(", "string.fromcharcode", "activexobject", "wscript.shell", "unescape(", "atob(",
                   "settimeout(", "document.write", "createobject", "new function"),
    "vbscript": ("execute", "executeglobal", "createobject", "wscript.shell", "chr(", "chrw(", "strreverse",
                 "getobject", "msxml2.xmlhttp", "adodb.stream"),
    "batch": ("@echo off", "set ", "%comspec%", "certutil", "bitsadmin", "powershell", "start /b", "reg add",
              "schtasks", "wmic"),
}
TARGET_KINDS = ("cmd", "powershell", "mshta", "rundll32", "regsvr32", "wscript", "cscript", "certutil", "bitsadmin",
                "msiexec", "explorer", "other", "none")
LNK_FLAGS = ("has_target_id_list", "has_link_info", "has_name", "has_relative_path", "has_working_dir",
             "has_arguments", "has_icon_location", "is_unicode")
FLAGS = ("vba_project", "autoexec_macro", "suspicious_macro_keyword", "encrypted", "external_relationship",
         "remote_template", "dde_field", "embedded_ole", "activex", "excel4_macro_sheet", "pdf_javascript",
         "pdf_auto_action", "pdf_launch", "pdf_embedded_file", "rtf_ole_object", "rtf_equation_editor",
         "lnk_arguments", "lnk_runs_interpreter", "script_obfuscation", "script_download", "script_encoded_command",
         "parse_failed", "limits_reached")
PARSE_ERRORS = (struct.error, IndexError, ValueError, MemoryError, zlib.error, EOFError, zipfile.BadZipFile)


class Malformed(ValueError):
    """A structure that does not parse; triage records it as a flag and carries on."""


class TooLarge(Malformed):
    """A structure bigger than a Forge limit: triage flags limits_reached."""


# ---- OLE compound files ---------------------------------------------------------------------------------------

FREE, END = 0xFFFFFFFF, 0xFFFFFFFE


class Compound:
    """A read-only compound file (CFB, MS-CFB): streams by path, every read bounded."""

    def __init__(self, data):
        if data[:8] != bytes.fromhex("d0cf11e0a1b11ae1") or len(data) < 512:
            raise Malformed("not_ole")
        self.data = data
        self.sector = 1 << struct.unpack_from("<H", data, 0x1E)[0]
        self.mini = 1 << struct.unpack_from("<H", data, 0x20)[0]
        if self.sector not in (512, 4096) or self.mini != 64:
            raise Malformed("ole_header")
        self.cutoff = struct.unpack_from("<I", data, 0x38)[0]
        sectors = len(data) // self.sector - 1  # sector n starts at (n + 1) * sector size
        per_fat = self.sector // 4
        needed = -(-sectors // per_fat)  # FAT sectors it takes to map every sector in the file
        fat_ids = list(struct.unpack_from("<109I", data, 0x4C))
        difat, count = struct.unpack_from("<II", data, 0x44)
        visited = set()
        for _ in range(min(count, 4096)):
            if len(fat_ids) >= needed or difat in (FREE, END) or difat >= sectors or difat in visited:
                break
            visited.add(difat)
            entries = struct.unpack_from("<%dI" % per_fat, self.read_sector(difat))
            fat_ids += entries[:per_fat - 1]
            difat = entries[per_fat - 1]
        self.fat, used = [], set()
        for sid in fat_ids[:needed]:
            # FAT sectors map sector ids by position: the valid list is a prefix, and nothing past it is trusted.
            if sid in (FREE, END) or sid >= sectors or sid in used:
                break
            used.add(sid)
            self.fat += struct.unpack_from("<%dI" % per_fat, self.read_sector(sid))
        self.entries = []
        directory = self.chain(struct.unpack_from("<I", data, 0x30)[0])
        for start in range(0, min(len(directory), 128 * 65536), 128):
            raw = directory[start:start + 128]
            if len(raw) < 128:
                break
            length = min(struct.unpack_from("<H", raw, 64)[0], 64)
            name = raw[:max(length - 2, 0)].decode("utf-16-le", "replace")
            kind = raw[66]
            left, right, child = struct.unpack_from("<III", raw, 68)
            first, size = struct.unpack_from("<IQ", raw, 116)
            if self.sector == 512:
                size &= 0xFFFFFFFF
            self.entries.append({"name": name, "type": kind, "left": left, "right": right, "child": child,
                                 "start": first, "size": size})
        if not self.entries or self.entries[0]["type"] != 5:
            raise Malformed("ole_root")
        root = self.entries[0]
        self.ministream = self.chain(root["start"], root["size"]) if root["size"] else b""
        self.minifat = []
        minifat = self.chain(struct.unpack_from("<I", data, 0x3C)[0])
        self.minifat = list(struct.unpack_from("<%dI" % (len(minifat) // 4), minifat))
        self.paths = {}
        self.walk(root["child"], "", set())

    def read_sector(self, sid):
        offset = (sid + 1) * self.sector
        if offset + self.sector > len(self.data):
            raise Malformed("ole_sector")
        return self.data[offset:offset + self.sector]

    def chain(self, sid, size=None):
        out, seen = bytearray(), set()
        while sid not in (FREE, END) and sid < len(self.fat) and sid not in seen:
            seen.add(sid)
            out += self.read_sector(sid)
            if len(out) > MAX_STREAM:
                raise TooLarge("ole_stream_too_large")
            sid = self.fat[sid]
        return bytes(out[:size]) if size is not None else bytes(out)

    def mini_chain(self, sid, size):
        out, seen = bytearray(), set()
        while sid not in (FREE, END) and sid < len(self.minifat) and sid not in seen and len(out) < size:
            seen.add(sid)
            out += self.ministream[sid * self.mini:(sid + 1) * self.mini]
            sid = self.minifat[sid]
        return bytes(out[:size])

    def walk(self, index, prefix, seen):
        stack = [(index, prefix)]
        while stack and len(self.paths) < MAX_STREAMS:
            index, prefix = stack.pop()
            if index in seen or index >= len(self.entries):
                continue
            seen.add(index)
            entry = self.entries[index]
            path = prefix + entry["name"]
            if entry["type"] in (1, 2):
                self.paths[path.lower()] = index
            stack += [(entry["left"], prefix), (entry["right"], prefix)]
            if entry["type"] == 1:
                stack.append((entry["child"], path + "/"))

    def stream(self, path, budget=None):
        index = self.paths.get(path.lower())
        if index is None or self.entries[index]["type"] != 2:
            return None
        entry = self.entries[index]
        if entry["size"] > MAX_STREAM:
            raise TooLarge("ole_stream_too_large")
        if budget is not None and not budget.take(entry["size"]):
            return None
        if entry["size"] < self.cutoff:
            return self.mini_chain(entry["start"], entry["size"])
        return self.chain(entry["start"], entry["size"])

    def streams(self):
        return [path for path, index in self.paths.items() if self.entries[index]["type"] == 2]


class Budget:
    """One bound on the work a document's VBA takes, stream bytes read plus bytes decompressed, across every
    project in it. When it runs out, reading stops and the document is flagged limits_reached."""

    def __init__(self, limit=MAX_VBA_WORK):
        self.left = limit
        self.exhausted = False

    def take(self, size):
        if size > self.left:
            self.exhausted = True
            return False
        self.left -= size
        return True


def decompress_vba(data, limit=MAX_STREAM):
    """MS-OVBA 2.4.1 decompression of a compressed container, to at most limit bytes."""
    if not data or data[0] != 1:
        raise Malformed("vba_container")
    out = bytearray()
    pos = 1
    while pos + 2 <= len(data):
        header = struct.unpack_from("<H", data, pos)[0]
        chunk_end = min(len(data), pos + (header & 0x0FFF) + 3)
        pos += 2
        start = len(out)
        if not header & 0x8000:
            out += data[pos:pos + 4096]
            pos += 4096
            if len(out) > limit:
                raise TooLarge("vba_too_large")
            continue
        while pos < chunk_end:
            flags = data[pos]
            pos += 1
            for bit in range(8):
                if pos >= chunk_end:
                    break
                if not flags & (1 << bit):
                    out.append(data[pos])
                    pos += 1
                    continue
                if pos + 2 > chunk_end:
                    raise Malformed("vba_token")
                token = struct.unpack_from("<H", data, pos)[0]
                pos += 2
                done = len(out) - start
                bits = max((done - 1).bit_length(), 4) if done else 4
                offset = (token >> (16 - bits)) + 1
                length = (token & (0xFFFF >> bits)) + 3
                if offset > len(out) - start:
                    raise Malformed("vba_offset")
                if len(out) + length > limit:
                    raise TooLarge("vba_too_large")
                begin = len(out) - offset
                if offset >= length:
                    out += out[begin:begin + length]
                else:  # the copy overlaps what it writes: it repeats the last offset bytes
                    pattern = bytes(out[begin:])
                    out += (pattern * (length // offset + 1))[:length]
        if len(out) > limit:  # literals: at most one chunk's worth past the limit before this check
            raise TooLarge("vba_too_large")
    return bytes(out)


def vba_modules(compound, budget, modules=None):
    """[(module stream path, source text)] for every VBA project in the compound file, appended to modules. Each
    (stream, offset) is read once, and the projects, modules and work are bounded across the document."""
    modules = [] if modules is None else modules
    done, projects = set(), 0
    for path in compound.streams():
        if not path.endswith("/dir") and path != "dir":
            continue
        projects += 1
        if projects > MAX_PROJECTS or len(modules) >= MAX_MODULES:
            budget.exhausted = True
            break
        folder = path[:-3]
        try:
            raw = compound.stream(path, budget)
            if raw is None:
                continue
            records = decompress_vba(raw, min(MAX_STREAM, budget.left))
            budget.take(len(records))
        except TooLarge:
            budget.exhausted = True
            continue
        except Malformed:
            continue
        codepage, stream_name, pos = 1252, None, 0
        while pos + 6 <= len(records):
            ident, size = struct.unpack_from("<HI", records, pos)
            pos += 6
            if ident == 0x0009:  # PROJECTVERSION: its size field is 4, but 6 bytes follow
                pos += 6
                continue
            value = records[pos:pos + size]
            pos += size
            if ident == 0x0003 and len(value) == 2:
                codepage = struct.unpack("<H", value)[0]
            elif ident == 0x001A:
                stream_name = value
            elif ident == 0x0031 and len(value) == 4 and stream_name is not None:
                offset = struct.unpack("<I", value)[0]
                try:
                    name = stream_name.decode("cp%d" % codepage)
                except (LookupError, UnicodeDecodeError):
                    name = stream_name.decode("latin-1")
                stream_name = None
                if (folder + name.lower(), offset) in done:
                    continue
                done.add((folder + name.lower(), offset))
                if len(modules) >= MAX_MODULES:
                    budget.exhausted = True
                    break
                try:
                    raw = compound.stream(folder + name, budget)
                    if raw is None:
                        continue
                    code = decompress_vba(raw[offset:], min(MAX_STREAM, budget.left))
                except TooLarge:
                    budget.exhausted = True
                    continue
                except Malformed:
                    continue
                budget.take(len(code))
                try:
                    text = code.decode("cp%d" % codepage)
                except (LookupError, UnicodeDecodeError):
                    text = code.decode("latin-1")
                modules.append((folder + name, text))
    return modules


def keyword_counts(text, words):
    lowered = text.lower()
    counts = {}
    for word in words:
        found = len(re.findall(r"(?<![a-z0-9_])" + re.escape(word) + r"(?![a-z0-9_])", lowered))
        if found:
            counts[word] = found
    return counts


def macro_summary(modules, summary, content, flags):
    source = "\n".join(text for _, text in modules)
    summary["vba_modules"] = len(modules)
    summary["vba_source_bytes"] = len(source)
    if len(source) > MAX_KEYWORD_TEXT:
        flags.add("limits_reached")
    autoexec = keyword_counts(source[:MAX_KEYWORD_TEXT], AUTOEXEC)
    suspicious = keyword_counts(source[:MAX_KEYWORD_TEXT], SUSPICIOUS)
    summary["autoexec_keywords"] = autoexec
    summary["suspicious_keywords"] = suspicious
    if modules:
        flags.add("vba_project")
    if autoexec:
        flags.add("autoexec_macro")
    if suspicious:
        flags.add("suspicious_macro_keyword")
    kept, used = [], 0
    for name, text in modules:
        piece = text[:max(MAX_SOURCE - used, 0)]
        used += len(piece)
        kept.append({"module": name, "source": piece, "truncated": len(piece) < len(text)})
    content["macros"] = kept


def ole(data, summary, content, flags):
    compound = Compound(data)
    names = compound.streams()
    summary["streams"] = len(names)
    if any(name.endswith("encryptioninfo") or name.endswith("encryptedpackage") for name in names):
        flags.add("encrypted")
    if any(name.startswith("objectpool/") or name.endswith("ole10native") for name in names):
        flags.add("embedded_ole")
    budget = Budget()
    macro_summary(vba_modules(compound, budget), summary, content, flags)
    if budget.exhausted:
        flags.add("limits_reached")


# ---- Office Open XML and other ZIPs ---------------------------------------------------------------------------

def ooxml(data, summary, content, flags):
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        members = archive.infolist()[:MAX_ZIP_MEMBERS]
    except (zipfile.BadZipFile, ValueError, OSError) as error:
        raise Malformed("zip") from error
    names = [member.filename for member in members]
    office = "[Content_Types].xml" in names
    summary["format"] = "ooxml" if office else "zip"
    summary["parts"] = len(names)
    summary["encrypted_members"] = sum(1 for member in members if member.flag_bits & 0x1)

    left = [MAX_ZIP_TOTAL]

    def read(member):
        if member.file_size > MAX_ZIP_PART or member.flag_bits & 0x1:
            return None
        if member.file_size > left[0]:
            flags.add("limits_reached")
            return None
        left[0] -= member.file_size
        try:
            return archive.read(member)
        except (zipfile.BadZipFile, RuntimeError, ValueError, OSError, NotImplementedError, zlib.error, EOFError):
            return None

    links, external, dde = [], 0, 0
    modules, projects, budget = [], 0, Budget()
    for member in members:
        lower = member.filename.lower()
        if lower.endswith(".rels"):
            text = (read(member) or b"").decode("utf-8", "replace")
            for match in re.finditer(r"<Relationship\b[^>]{0,4096}>", text):
                tag = match.group(0)
                if 'TargetMode="External"' in tag:
                    external += 1
                    kind = re.search(r'Type="([^"]*)"', tag)
                    if kind and kind.group(1).endswith("/attachedTemplate"):
                        flags.add("remote_template")
                    if len(links) < MAX_ITEMS:
                        target = re.search(r'Target="([^"]*)"', tag)
                        links.append({"part": member.filename, "target": target.group(1) if target else "",
                                      "type": (kind.group(1).rsplit("/", 1)[-1] if kind else "")})
        elif lower.endswith("vbaproject.bin"):
            raw = read(member)
            if raw:
                try:
                    vba_modules(Compound(raw), budget, modules)
                    projects += 1
                except (Malformed, *PARSE_ERRORS):
                    flags.add("parse_failed")
        elif lower.startswith(("word/embeddings/", "xl/embeddings/", "ppt/embeddings/")):
            flags.add("embedded_ole")
        elif lower.startswith(("word/activex/", "xl/activex/", "ppt/activex/")):
            flags.add("activex")
        elif lower.startswith("xl/macrosheets/"):
            flags.add("excel4_macro_sheet")
        elif lower in ("word/document.xml", "word/footnotes.xml", "word/endnotes.xml") or lower.startswith(
                "word/header") or lower.startswith("word/footer"):
            text = (read(member) or b"").decode("utf-8", "replace")
            dde += len(re.findall(r"\bDDE(?:AUTO)?\b", text, re.IGNORECASE))
    if projects:
        macro_summary(modules, summary, content, flags)
    if budget.exhausted:
        flags.add("limits_reached")
    summary["external_relationships"] = external
    summary["dde_fields"] = dde
    if external:
        flags.add("external_relationship")
    if dde:
        flags.add("dde_field")
    content["external_relationships"] = links[:MAX_ITEMS]


# ---- PDF ------------------------------------------------------------------------------------------------------

PDF_NAMES = {keyword.encode() for keyword in PDF_KEYWORDS}
PDF_STRING = rb"((?:\\.|[^()\\]|\((?:\\.|[^()\\]){0,1024}\)){1,%d})\)"  # one level of nested parentheses
PDF_URI = re.compile(rb"/URI\s{0,64}\(" + PDF_STRING % 2048)
PDF_JS = re.compile(rb"/JS\s{0,64}\(" + PDF_STRING % 8192)
PDF_LAUNCH = re.compile(rb"/Launch[^>]{0,200}?/F\s{0,64}\(" + PDF_STRING % 1024)


def pdf_values(data, needle, pattern, flags):
    """The literal string pattern captures at each needle, tried at no more than MAX_STARTS needles."""
    found, pos, starts = [], 0, 0
    while len(found) < MAX_ITEMS:
        pos = data.find(needle, pos)
        if pos == -1:
            break
        starts += 1
        if starts > MAX_STARTS:
            flags.add("limits_reached")
            break
        hit = pattern.match(data, pos)
        pos += len(needle)
        if hit:
            found.append(hit.group(1).decode("latin-1"))
    return found


def pdf(data, summary, content, flags):
    names, obfuscated = {}, 0
    for match in re.finditer(rb"/([A-Za-z0-9#]{1,40})", data):
        raw = match.group(1)
        name = re.sub(rb"#([0-9A-Fa-f]{2})", lambda hit: bytes([int(hit.group(1), 16)]), raw) if b"#" in raw else raw
        if name in PDF_NAMES:
            names[name] = names.get(name, 0) + 1
        obfuscated += name != raw  # a name written with #xx escapes hides a keyword from plain searches
    counts = {}
    for keyword in PDF_KEYWORDS:
        if keyword in ("obj", "endobj", "stream", "endstream", "xref", "trailer", "startxref"):
            found = len(re.findall(rb"(?<![A-Za-z])" + keyword.encode() + rb"(?![A-Za-z])", data))
        else:
            found = names.get(keyword.encode(), 0)
        if found:
            counts[keyword] = found
    summary["keywords"] = counts
    summary["obfuscated_names"] = obfuscated
    if counts.get("JS") or counts.get("JavaScript"):
        flags.add("pdf_javascript")
    if counts.get("OpenAction") or counts.get("AA"):
        flags.add("pdf_auto_action")
    if counts.get("Launch"):
        flags.add("pdf_launch")
    if counts.get("EmbeddedFile"):
        flags.add("pdf_embedded_file")
    streams = []
    for match in re.finditer(rb"(?<!end)stream\r?\n", data):
        start = match.end()
        end = data.find(b"endstream", start)
        if end == -1:
            break
        before = data[max(0, match.start() - 512):match.start()]
        streams.append({"offset": start, "length": end - start, "flate": b"/FlateDecode" in before})
        if len(streams) >= MAX_ITEMS:
            break
    summary["streams"] = streams
    content["uris"] = pdf_values(data, b"/URI", PDF_URI, flags)
    content["javascript"] = pdf_values(data, b"/JS", PDF_JS, flags)
    content["launch"] = pdf_values(data, b"/Launch", PDF_LAUNCH, flags)


# ---- RTF ------------------------------------------------------------------------------------------------------

def rtf(data, summary, content, flags):
    lowered = data.lower()
    counts = {word: lowered.count(b"\\" + word.encode()) for word in ("object", "objdata", "objclass", "objupdate",
                                                                      "objemb", "objlink", "bin")}
    summary["controls"] = {key: value for key, value in counts.items() if value}
    if counts["objdata"] or counts["object"]:
        flags.add("rtf_ole_object")
    if b"equation.3" in lowered or b"equation.2" in lowered:
        flags.add("rtf_equation_editor")
    content["object_classes"] = [hit.decode("latin-1") for hit in re.findall(
        rb"\\objclass\s+([^}\\]{1,128})", data, re.IGNORECASE)][:MAX_ITEMS]


# ---- Windows shortcuts ----------------------------------------------------------------------------------------

def lnk(data, summary, content, flags):
    if len(data) < 0x4C or data[:4] != b"\x4c\x00\x00\x00":
        raise Malformed("lnk_header")
    link_flags, attributes = struct.unpack_from("<II", data, 0x14)
    show = struct.unpack_from("<I", data, 0x3C)[0]
    present = {name: bool(link_flags & (1 << bit)) for bit, name in enumerate(LNK_FLAGS)}
    unicode = present["is_unicode"]
    pos = 0x4C
    if present["has_target_id_list"]:
        pos += 2 + struct.unpack_from("<H", data, pos)[0]
    strings = {}
    if present["has_link_info"]:
        size = struct.unpack_from("<I", data, pos)[0]
        info = data[pos:pos + size]
        if len(info) >= 28:
            base = struct.unpack_from("<I", info, 16)[0]
            if 0 < base < len(info):
                strings["local_base_path"] = info[base:info.find(b"\x00", base)].decode("latin-1")
        pos += size
    for key in ("name", "relative_path", "working_dir", "arguments", "icon_location"):
        if not present["has_" + key]:
            continue
        if pos + 2 > len(data):
            raise Malformed("lnk_strings")
        count = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        width = 2 if unicode else 1
        raw = data[pos:pos + count * width]
        pos += count * width
        strings[key] = raw.decode("utf-16-le" if unicode else "latin-1", "replace")
    summary["lnk"] = {"flags": [name for name in LNK_FLAGS if present[name]], "file_attributes": attributes,
                      "show_command": show, "arguments_length": len(strings.get("arguments", "")),
                      "target_kind": target_kind(" ".join([strings.get("local_base_path", ""),
                                                           strings.get("relative_path", "")]))}
    if strings.get("arguments"):
        flags.add("lnk_arguments")
    if summary["lnk"]["target_kind"] not in ("other", "none", "explorer"):
        flags.add("lnk_runs_interpreter")
    content["shortcut"] = strings


def target_kind(path):
    lowered = path.lower().replace("/", "\\")
    if not lowered.strip():
        return "none"
    name = lowered.rstrip().rsplit("\\", 1)[-1]
    for kind in TARGET_KINDS[:-2]:
        if name.startswith(kind + ".") or name == kind:
            return kind
    return "other"


# ---- Scripts --------------------------------------------------------------------------------------------------

def script(data, summary, content, flags):
    text = data[:MAX_STREAM].decode("utf-8", "replace")
    lowered = text.lower()
    scores = {language: sum(lowered.count(marker) for marker in markers) for language, markers in SCRIPT_MARKERS.items()}
    language = max(scores, key=scores.get) if any(scores.values()) else "unknown"
    if "<script" in lowered or "<hta:" in lowered:
        language = "hta" if "<hta:" in lowered else "html"
    summary["language"] = language
    summary["markers"] = {marker: lowered.count(marker) for marker in SCRIPT_MARKERS.get(language, ())
                          if lowered.count(marker)}
    # Byte offsets, so bytes_transform can decode a run directly.
    runs = [(hit.start(), hit.end() - hit.start()) for hit in re.finditer(rb"[A-Za-z0-9+/]{40,}={0,2}", data)]
    summary["base64_runs"] = len(runs)
    summary["longest_base64_run"] = max((length for _, length in runs), default=0)
    summary["base64_run_offsets"] = [{"offset": offset, "length": length} for offset, length in runs[:32]]
    summary["char_code_calls"] = len(re.findall(r"chrw?\(|\[char\]|fromcharcode", lowered))
    summary["concatenations"] = lowered.count("+") + lowered.count("&")
    summary["lines"] = text.count("\n") + 1
    summary["longest_line"] = max((len(line) for line in text.split("\n")), default=0)
    if summary["char_code_calls"] > 20 or summary["longest_base64_run"] > 200 or summary["longest_line"] > 2000:
        flags.add("script_obfuscation")
    if re.search(r"downloadstring|downloadfile|invoke-webrequest|urldownloadtofile|xmlhttp|bitsadmin|certutil",
                 lowered):
        flags.add("script_download")
    if re.search(r"-e(?:nc(?:odedcommand)?)?\s+[a-z0-9+/=]{20,}", lowered):
        flags.add("script_encoded_command")


LANGUAGES = ("powershell", "javascript", "vbscript", "batch", "hta", "html", "unknown")


def detect(data):
    if data[:8] == bytes.fromhex("d0cf11e0a1b11ae1"):
        return "ole"
    if data[:4] == b"PK\x03\x04":
        return "zip"
    if data[:1024].lstrip().startswith(b"%PDF") or b"%PDF-" in data[:1024]:
        return "pdf"
    if data[:5].lower() == b"{\\rtf":
        return "rtf"
    if data[:20] == b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46":
        return "lnk"
    sample = data[:65536]
    if sample and sum(32 <= value < 127 or value in (9, 10, 13) for value in sample) / len(sample) > 0.9:
        return "script"
    return "unknown"


def triage(data):
    """(summary, content). summary: format, flags and per-format numbers. content: sample text for document_view."""
    kind = detect(data)
    summary = {"format": kind, "size": len(data)}
    content, flags = {}, set()
    handlers = {"ole": ole, "zip": ooxml, "pdf": pdf, "rtf": rtf, "lnk": lnk, "script": script}
    if kind in handlers:
        try:
            handlers[kind](data, summary, content, flags)
        except TooLarge:
            flags.update(("parse_failed", "limits_reached"))
        except (Malformed, *PARSE_ERRORS):
            flags.add("parse_failed")
    summary["flags"] = sorted(flags)
    return summary, content


PARTS = ("macros", "links", "pdf", "rtf", "shortcut")
VIEW_CHARS = 6000  # characters of one part per document_view call at most
VIEW_BYTES = 7900  # their cost escaped as JSON: the 8192-byte excerpt holds them and the window's own fields


def part_text(content, part):
    """One part of a document's content as plain text, for paging through document_view."""
    if part == "macros":
        return "".join(f"' ---- {row['module']} ----\n{row['source']}\n" for row in content.get("macros") or [])
    if part == "links":
        return "".join(f"{row['type']}\t{row['part']}\t{row['target']}\n"
                       for row in content.get("external_relationships") or [])
    if part == "pdf":
        lines = [f"uri\t{item}" for item in content.get("uris") or []]
        lines += [f"launch\t{item}" for item in content.get("launch") or []]
        lines += [f"javascript\t{item}" for item in content.get("javascript") or []]
        return "".join(line + "\n" for line in lines)
    if part == "rtf":
        return "".join(f"objclass\t{item}\n" for item in content.get("object_classes") or [])
    if part == "shortcut":
        return "".join(f"{key}\t{value}\n" for key, value in (content.get("shortcut") or {}).items())
    raise ValueError("unknown_part")


def view(content, part, skip):
    text = part_text(content, part)
    end, cost = skip, 0
    while end < len(text) and end - skip < VIEW_CHARS:
        size = len(json.dumps(text[end], ensure_ascii=True)) - 2
        if cost + size > VIEW_BYTES:
            break
        cost += size
        end += 1
    window = text[skip:end]
    return {"part": part, "skip": skip, "returned": len(window), "total": len(text)}, {"part": part, "skip": skip,
                                                                                         "text": window}
