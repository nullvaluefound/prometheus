"""Read-only views of the git-reviewed text that steers the Forge's models: role files and skills. Host-only.

Files are read from the Forge's checkout on every request, so an edit there shows on the next load. Only regular
Markdown files under two fixed roots are served, by exact relative path, with no symlink anywhere on the way and
within a size cap. The listing a request is checked against is built from the disk at request time.
"""

import datetime as dt
import hashlib

from . import assistant, investigate, local_model, policy, runtime, skills

KINDS = {"agents": ("agents",), "skills": (".agents", "skills")}
PATH = r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,63}){0,3}"
MAX_FILE = 256 * 1024
MAX_FILES = 500
PLANNER_LOCAL = ("retire_lead", "propose_answer", "state_need")  # the planner's local tools (investigate.planner_tools)
USES = {
    "intake": "Case model role: triage and identity",
    "native": "Case model role: every analysis tool",
    "evidence": "Case model role: observations and proposed findings",
    "review": "Case model role: challenges proposed findings",
    "planner": "The investigation planner",
    "assistant": "The Forge assistant",
    "operator": "Human operators and external MCP clients",
}


def root(kind):
    return runtime.ROOT.joinpath(*KINDS[kind])


def contained(base, path):
    """True when nothing between base and path, path included, is a symlink."""
    current = path
    while current != base:
        if current.is_symlink() or current.parent == current:
            return False
        current = current.parent
    return not base.is_symlink()


def entries(kind):
    """{relative path: entry} for every servable file of the kind, read from the disk now."""
    base = root(kind)
    found = {}
    if not base.is_dir() or base.is_symlink():
        return found
    for path in sorted(base.rglob("*.md"))[:MAX_FILES]:
        rel = path.relative_to(base).as_posix()
        if not policy.match(rel, PATH) or not contained(base, path) or not path.is_file():
            continue
        stat = path.stat()
        if stat.st_size > MAX_FILE:
            continue
        found[rel] = {"path": rel, "size": stat.st_size,
                      "modified_utc": dt.datetime.fromtimestamp(stat.st_mtime, dt.timezone.utc).isoformat()}
    return found


def describe(kind, rel, text):
    """What the file is for: a role's tools and skills, or a skill's description and the roles that may load it."""
    folder, _, name = rel.partition("/")
    if kind == "agents" and name == "AGENTS.md":
        role = local_model.ROLES.get(folder)
        tools = (sorted(role) if role else sorted(assistant.TOOLS) if folder == "assistant" else
                 sorted(investigate.PLANNER_TOOLS | set(PLANNER_LOCAL)) if folder == "planner" else [])
        return {"role": folder, "use": USES.get(folder), "tools": tools,
                "skills": [skill for skill, _ in skills.visible(folder)] if role else []}
    if kind == "skills" and name == "SKILL.md":
        fields, _ = skills.parse(text)
        return {"skill": folder, "description": fields.get("description"),
                "roles": [role for role in local_model.ROLES if folder in skills.VISIBLE.get(role, ())],
                "pinned": [role for role, names in skills.PINNED.items() if folder in names]}
    return {}


def title(text):
    for line in text.splitlines():
        if line.startswith("# "):
            return line[2:].strip()[:120]
    return None


def text_of(kind, rel):
    data = (root(kind) / rel).read_bytes()
    if len(data) > MAX_FILE:
        raise KeyError(rel)
    # A Windows checkout can have CRLF line endings; the front matter parser and the viewer expect LF.
    return data, data.decode("utf-8", "replace").replace("\r\n", "\n")


def listing(kind):
    """The kind's files, each with its title and what it is for."""
    if kind not in KINDS:
        raise KeyError(kind)
    files = []
    for rel, entry in entries(kind).items():
        try:
            _, text = text_of(kind, rel)
        except (OSError, KeyError):
            continue
        files.append({**entry, "title": title(text), **describe(kind, rel, text)})
    return {"kind": kind, "root": "/".join(KINDS[kind]) + "/", "files": files}


def read(kind, rel):
    """One file of the listing, read now, or KeyError. The path must name a file the listing holds."""
    if kind not in KINDS or not policy.match(rel, PATH):
        raise KeyError(rel)
    entry = entries(kind).get(rel)
    if entry is None:
        raise KeyError(rel)
    try:
        data, text = text_of(kind, rel)
    except OSError as error:
        raise KeyError(rel) from error
    return {**entry, "kind": kind, "root": "/".join(KINDS[kind]) + "/", "title": title(text),
            **describe(kind, rel, text), "sha256": hashlib.sha256(data).hexdigest(), "text": text}
