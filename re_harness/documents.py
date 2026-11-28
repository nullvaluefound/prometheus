"""Static triage of documents, shortcuts and scripts for the offline worker. Pure Python, no new dependencies.

triage(data) returns (summary, content). The summary holds numbers, offsets and Forge-defined labels only: formats,
flags and counts of keywords from the Forge's own lists. The content holds what the document says (macro source,
link targets, shortcut command lines, PDF URIs and JavaScript) and leaves the worker only through document_view, under
an operator grant. Nothing here executes a macro, follows a link or renders a document.
"""

import io
import re
import struct
import zipfile

MAX_STREAMS = 512
MAX_STREAM = 16 * 1024 * 1024
MAX_SOURCE = 64 * 1024  # macro source kept per document
MAX_ITEMS = 64
MAX_ZIP_MEMBERS = 2000
MAX_ZIP_PART = 4 * 1024 * 1024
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
         "parse_failed")


class Malformed(ValueError):
    """A structure that does not parse; triage records it as a flag and carries on."""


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
        fat_ids = list(struct.unpack_from("<109I", data, 0x4C))
        difat, count = struct.unpack_from("<II", data, 0x44)
        per = self.sector // 4 - 1
        for _ in range(min(count, 4096)):
            if difat in (FREE, END):
                break
            entries = struct.unpack_from("<%dI" % (per + 1), self.read_sector(difat))
            fat_ids += entries[:per]
            difat = entries[per]
        self.fat = []
        for sid in fat_ids:
            if sid in (FREE, END):
                continue
            self.fat += struct.unpack_from("<%dI" % (self.sector // 4), self.read_sector(sid))
            if len(self.fat) > 64 * 1024 * 1024:
                raise Malformed("ole_fat")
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
                raise Malformed("ole_stream_too_large")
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

    def stream(self, path):
        index = self.paths.get(path.lower())
        if index is None or self.entries[index]["type"] != 2:
            return None
        entry = self.entries[index]
        if entry["size"] > MAX_STREAM:
            raise Malformed("ole_stream_too_large")
        if entry["size"] < self.cutoff:
            return self.mini_chain(entry["start"], entry["size"])
        return self.chain(entry["start"], entry["size"])

    def streams(self):
        return [path for path, index in self.paths.items() if self.entries[index]["type"] == 2]


def decompress_vba(data):
    """MS-OVBA 2.4.1 decompression of a compressed container."""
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
                for _ in range(length):
                    out.append(out[-offset])
        if len(out) > MAX_STREAM:
            raise Malformed("vba_too_large")
    return bytes(out)


def vba_modules(compound):
    """[(module stream path, source text)] for every VBA project in the compound file."""
    modules = []
    for path in compound.streams():
        if not path.endswith("/dir") and path != "dir":
            continue
        folder = path[:-3]
        try:
            records = decompress_vba(compound.stream(path) or b"")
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
                raw = compound.stream(folder + name)
                if raw is None:
                    continue
                try:
                    code = decompress_vba(raw[offset:])
                except Malformed:
                    continue
                try:
                    text = code.decode("cp%d" % codepage)
                except (LookupError, UnicodeDecodeError):
                    text = code.decode("latin-1")
                modules.append((folder + name, text))
                stream_name = None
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
    autoexec = keyword_counts(source, AUTOEXEC)
    suspicious = keyword_counts(source, SUSPICIOUS)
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
    macro_summary(vba_modules(compound), summary, content, flags)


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

    def read(member):
        if member.file_size > MAX_ZIP_PART or member.flag_bits & 0x1:
            return None
        try:
            return archive.read(member)
        except (zipfile.BadZipFile, RuntimeError, ValueError, OSError, NotImplementedError):
            return None

    links, dde = [], 0
    for member in members:
        lower = member.filename.lower()
        if lower.endswith(".rels"):
            text = (read(member) or b"").decode("utf-8", "replace")
            for match in re.finditer(r"<Relationship\b[^>]*>", text):
                tag = match.group(0)
                if 'TargetMode="External"' in tag:
                    target = re.search(r'Target="([^"]*)"', tag)
                    kind = re.search(r'Type="([^"]*)"', tag)
                    links.append({"part": member.filename, "target": target.group(1) if target else "",
                                  "type": (kind.group(1).rsplit("/", 1)[-1] if kind else "")})
                    if kind and kind.group(1).endswith("/attachedTemplate"):
                        flags.add("remote_template")
        elif lower.endswith("vbaproject.bin"):
            raw = read(member)
            if raw:
                try:
                    macro_summary(vba_modules(Compound(raw)), summary, content, flags)
                except Malformed:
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
    summary["external_relationships"] = len(links)
    summary["dde_fields"] = dde
    if links:
        flags.add("external_relationship")
    if dde:
        flags.add("dde_field")
    content["external_relationships"] = links[:MAX_ITEMS]


# ---- PDF ------------------------------------------------------------------------------------------------------

def pdf(data, summary, content, flags):
    names, obfuscated = {}, 0
    for match in re.finditer(rb"/([A-Za-z0-9#]{1,40})", data):
        raw = match.group(1)
        name = re.sub(rb"#([0-9A-Fa-f]{2})", lambda hit: bytes([int(hit.group(1), 16)]), raw)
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
    for match in re.finditer(rb"stream\r?\n", data):
        start = match.end()
        end = data.find(b"endstream", start)
        if end == -1:
            break
        before = data[max(0, match.start() - 512):match.start()]
        streams.append({"offset": start, "length": end - start, "flate": b"/FlateDecode" in before})
        if len(streams) >= MAX_ITEMS:
            break
    summary["streams"] = streams
    content["uris"] = [hit.decode("latin-1") for hit in re.findall(rb"/URI\s*\(([^)]{1,2048})\)", data)][:MAX_ITEMS]
    content["javascript"] = [hit.decode("latin-1") for hit in re.findall(rb"/JS\s*\(((?:\\.|[^)\\]){1,8192})\)", data)][
        :MAX_ITEMS]
    content["launch"] = [hit.decode("latin-1") for hit in re.findall(rb"/Launch[^>]{0,200}/F\s*\(([^)]{1,1024})\)", data)][
        :MAX_ITEMS]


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
        except (Malformed, struct.error, IndexError, ValueError, MemoryError):
            flags.add("parse_failed")
    summary["flags"] = sorted(flags)
    return summary, content


PARTS = ("macros", "links", "pdf", "rtf", "shortcut")
VIEW_CHARS = 6000  # characters of one part per document_view call: the excerpt budget holds them as JSON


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
    window = text[skip:skip + VIEW_CHARS]
    return {"part": part, "skip": skip, "returned": len(window), "total": len(text)}, {"part": part, "skip": skip,
                                                                                         "text": window}
