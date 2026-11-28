import { useState } from "react";
import { api, type LibraryEntry, type LibraryFile, type LibraryKind } from "../api";
import { Markdown, type Resolve } from "../components/Markdown";
import { Badge, Empty, ErrorNote, Loading, Panel, RefreshButton, Time } from "../components/ui";
import { fmtBytes, isRecord, list, short, txt } from "../format";
import { useDocumentTitle, useResource } from "../hooks";
import { libraryHref } from "../router";

const COPY: Record<LibraryKind, { title: string; lede: string; root: string }> = {
  agents: {
    title: "Agents",
    root: "agents/",
    lede:
      "Each role's AGENTS.md is the instruction file the Forge puts at the top of that model's prompt, before its skill list and the Forge's own rules. " +
      "The case roles (intake, native, evidence, review) run case chats and investigation leads; planner plans investigations; assistant runs the Assistant page.",
  },
  skills: {
    title: "Skills",
    root: ".agents/skills/",
    lede:
      "Skills are procedures a model loads with load_skill when the task calls for one. Each role sees only the skills listed for it, " +
      "and a skill never changes tools, grants or policy.",
  },
};

/** A pseudo file system over the role files or the skills, read from the Forge's checkout on every load. */
export function LibraryPage({ kind, path }: { kind: LibraryKind; path: string | null }) {
  const copy = COPY[kind];
  useDocumentTitle(path ? `${path} · ${copy.title}` : copy.title);
  const listing = useResource((signal) => api.library(kind, { signal }), `library:${kind}`);
  const files = list<LibraryEntry>(listing.data?.files).filter(isRecord);
  const folders = new Map<string, LibraryEntry[]>();
  for (const file of files) {
    const folder = file.path.includes("/") ? file.path.slice(0, file.path.indexOf("/")) : "";
    folders.set(folder, [...(folders.get(folder) ?? []), file]);
  }

  return (
    <>
      <p className="crumb">
        <a href="#/">Forge</a> / {path ? <a href={libraryHref(kind) ?? "#/"}>{copy.title}</a> : copy.title}
        {path && <> / {path}</>}
      </p>
      <div className="page-head">
        <h1>{copy.title}</h1>
        <div className="page-actions">
          <RefreshButton onClick={listing.reload} busy={listing.loading && Boolean(listing.data)} />
        </div>
      </div>
      <p className="muted lede">
        {copy.lede} Files are read live from the Forge's checkout each time you open them, so a change there shows here on the next load.
      </p>
      {listing.error && !listing.data && <ErrorNote message={listing.error} onRetry={listing.reload} />}
      {!listing.data && !listing.error && <Loading label="Reading the files…" />}
      {listing.data && (
        <div className="library">
          <nav className="file-tree" aria-label={`${copy.title} files`}>
            <p className="tree-root">
              <code>{txt(listing.data.root) || copy.root}</code>
            </p>
            {files.length === 0 && <Empty>No files.</Empty>}
            <ul>
              {[...folders.entries()].map(([folder, entries]) => (
                <li key={folder || "."} className="tree-folder">
                  {folder && (
                    <span className="tree-folder-name">
                      <span aria-hidden="true">▸</span>
                      {folder}/
                    </span>
                  )}
                  <FolderMeta kind={kind} entry={entries.find((entry) => entry.path.endsWith(kind === "agents" ? "/AGENTS.md" : "/SKILL.md"))} />
                  <ul>
                    {entries.map((entry) => (
                      <li key={entry.path} className="tree-file">
                        <a href={libraryHref(kind, entry.path) ?? "#/"} aria-current={entry.path === path ? "page" : undefined}>
                          {folder ? entry.path.slice(folder.length + 1) : entry.path}
                        </a>
                      </li>
                    ))}
                  </ul>
                </li>
              ))}
            </ul>
          </nav>
          <section className="file-view" aria-live="polite">
            {path ? <FileView key={path} kind={kind} path={path} /> : <Overview kind={kind} files={files} />}
          </section>
        </div>
      )}
    </>
  );
}

function FolderMeta({ kind, entry }: { kind: LibraryKind; entry: LibraryEntry | undefined }) {
  if (!entry) return null;
  if (kind === "agents") {
    const tools = list(entry.tools).length;
    const skills = list(entry.skills).length;
    return (
      <p className="tree-meta">
        {txt(entry.use)}
        {(tools > 0 || skills > 0) && ` · ${tools} tools · ${skills} skills`}
      </p>
    );
  }
  const roles = list<string>(entry.roles);
  return <p className="tree-meta">{roles.length ? `Loaded by ${roles.join(", ")}` : "No role loads it"}</p>;
}

function Overview({ kind, files }: { kind: LibraryKind; files: LibraryEntry[] }) {
  const main = files.filter((file) => file.path.endsWith(kind === "agents" ? "/AGENTS.md" : "/SKILL.md"));
  return (
    <Panel title={kind === "agents" ? "Roles" : "Skills"}>
      <div className="table-wrap">
        <table className="data">
          <thead>
            {kind === "agents" ? (
              <tr>
                <th scope="col">Role</th>
                <th scope="col">Used by</th>
                <th scope="col">Tools</th>
                <th scope="col">Skills it can load</th>
              </tr>
            ) : (
              <tr>
                <th scope="col">Skill</th>
                <th scope="col">What it is for</th>
                <th scope="col">Roles that load it</th>
              </tr>
            )}
          </thead>
          <tbody>
            {main.map((file) => (
              <tr key={file.path}>
                <td>
                  <a href={libraryHref(kind, file.path) ?? "#/"}>
                    <code>{txt(kind === "agents" ? file.role : file.skill)}</code>
                  </a>
                </td>
                {kind === "agents" ? (
                  <>
                    <td>{txt(file.use) || txt(file.title)}</td>
                    <td>{list(file.tools).length || "—"}</td>
                    <td className="tool-roles">
                      {list<string>(file.skills).length
                        ? list<string>(file.skills).map((name) => (
                            <a key={name} href={libraryHref("skills", `${name}/SKILL.md`) ?? "#/skills"}>
                              <code>{name}</code>
                            </a>
                          ))
                        : "—"}
                    </td>
                  </>
                ) : (
                  <>
                    <td>{txt(file.description) || txt(file.title)}</td>
                    <td className="tool-roles">
                      {list<string>(file.roles).length
                        ? list<string>(file.roles).map((role) => (
                            <a key={role} href={libraryHref("agents", `${role}/AGENTS.md`) ?? "#/agents"}>
                              <code>{role}</code>
                            </a>
                          ))
                        : "none"}
                      {list(file.pinned).length > 0 && <Badge tone="info">pinned</Badge>}
                    </td>
                  </>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}

function FileView({ kind, path }: { kind: LibraryKind; path: string }) {
  const file = useResource((signal) => api.libraryFile(kind, path, { signal }), `library:${kind}:${path}`);
  const [raw, setRaw] = useState(false);
  const data: LibraryFile | undefined = file.data;
  if (file.error && !data) return <ErrorNote message={file.error} onRetry={file.reload} />;
  if (!data) return <Loading label="Reading the file…" />;
  return (
    <Panel>
      <div className="file-head">
        <code className="file-path">
          {txt(data.root)}
          {txt(data.path)}
        </code>
        <span>{fmtBytes(data.size)}</span>
        <span>
          changed <Time utc={data.modified_utc} relative />
        </span>
        <code title={data.sha256}>sha256 {short(data.sha256, 12)}</code>
        <div className="page-actions">
          <button type="button" className="btn-secondary btn-small" aria-pressed={raw} onClick={() => setRaw((value) => !value)}>
            {raw ? "Rendered" : "Raw"}
          </button>
          <RefreshButton onClick={file.reload} busy={file.loading} />
        </div>
      </div>
      {kind === "agents" && list(data.tools).length > 0 && (
        <p className="small tool-roles">
          <strong>Tools:</strong>{" "}
          {list<string>(data.tools).map((name) => (
            <code key={name}>{name}</code>
          ))}
        </p>
      )}
      {kind === "skills" && (
        <p className="small tool-roles">
          <strong>Loaded by:</strong> {list<string>(data.roles).length ? list<string>(data.roles).map((role) => <code key={role}>{role}</code>) : "no role"}
        </p>
      )}
      {raw ? <pre className="md-raw">{data.text}</pre> : <Markdown text={data.text} resolve={resolver(kind, path)} />}
    </Panel>
  );
}

/** Links between role files and skills open here; web links open in a new tab; anything else is shown as text. */
function resolver(kind: LibraryKind, path: string): Resolve {
  return (href) => {
    if (/^https?:\/\//i.test(href)) return href;
    if (href.startsWith("#") || /^[a-z][a-z0-9+.-]*:/i.test(href)) return null;
    const parts = ((kind === "agents" ? "agents/" : ".agents/skills/") + path).split("/").slice(0, -1);
    for (const segment of href.split("#")[0].split("/")) {
      if (segment === "..") parts.pop();
      else if (segment && segment !== ".") parts.push(segment);
    }
    const target = parts.join("/");
    if (target.startsWith("agents/")) return libraryHref("agents", target.slice("agents/".length));
    if (target.startsWith(".agents/skills/")) return libraryHref("skills", target.slice(".agents/skills/".length));
    return null;
  };
}
