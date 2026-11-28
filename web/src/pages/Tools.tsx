import { useState } from "react";
import { api, type Policy, type PolicyTool, type Task, type ToolCatalog, type ToolProvider } from "../api";
import { useToast } from "../components/toast";
import { Badge, Empty, ErrorNote, Loading, Panel, RefreshButton, Time } from "../components/ui";
import { isRecord, list, short, txt } from "../format";
import { errorMessage, useDocumentTitle, useResource, useTask } from "../hooks";
import { libraryHref } from "../router";

/** Every tool a model can be offered, which roles hold it, and what the assistant may propose. Read from the Forge. */
export function ToolsPage() {
  useDocumentTitle("Tools");
  const policy = useResource((signal) => api.policy({ signal }), "policy");
  const catalog = useResource((signal) => api.toolCatalog({ signal }), "tool-catalog", undefined, ["catalog"]);
  const data: Policy | undefined = policy.data;
  const roles = data && isRecord(data.roles) ? data.roles : {};
  const holders = (tool: string) => Object.keys(roles).filter((role) => list<string>(roles[role]).includes(tool));

  return (
    <>
      <p className="crumb">
        <a href="#/">Forge</a> / Tools
      </p>
      <div className="page-head">
        <h1>Tools</h1>
        <div className="page-actions">
          <RefreshButton onClick={policy.reload} busy={policy.loading && Boolean(data)} />
        </div>
      </div>
      <p className="muted lede">
        What each model can call. Sample tools run in an offline Apprentice through the broker; case-state tools read and write the investigation;
        the assistant's tools read the Forge and propose cards you confirm. A case's tool allowlist can narrow its role's tools but never widen them.
        The role-by-tool matrix and limits are on the <a href="#/rules">Rules</a> page.
      </p>
      {policy.error && !data && <ErrorNote message={policy.error} onRetry={policy.reload} />}
      {!data && !policy.error && <Loading label="Loading tools…" />}
      {data && (
        <>
          <Providers catalog={catalog.data} error={catalog.error} reload={catalog.reload} policy={data} holders={holders} />
          <Panel title={`Case-state tools (${list(data.state_tools).length})`}>
            <ToolTable
              rows={list<{ name: string; description: string; writes: boolean }>(data.state_tools)
                .filter(isRecord)
                .map((tool) => ({ name: tool.name, description: tool.description, roles: holders(tool.name), notes: [tool.writes ? "writes" : "reads"] }))}
            />
          </Panel>
          {data.skill_tool && (
            <Panel title="Skill loading">
              <ToolTable
                rows={[{ name: data.skill_tool.name, description: data.skill_tool.description, roles: Object.keys(roles), notes: [] }]}
              />
              <p className="muted small">
                Each role loads only its own skills. <a href={libraryHref("skills") ?? "#/skills"}>See which on the Skills page</a>.
              </p>
            </Panel>
          )}
          {data.assistant && (
            <>
              <Panel title={`Forge assistant tools (${list(data.assistant.tools).length})`}>
                <ToolTable
                  rows={list<{ name: string; description: string }>(data.assistant.tools)
                    .filter(isRecord)
                    .map((tool) => ({ name: tool.name, description: tool.description, roles: ["assistant"], notes: [] }))}
                />
              </Panel>
              <Panel title={`Cards the assistant can propose (${list(data.assistant.actions).length})`}>
                <div className="table-wrap">
                  <table className="data">
                    <thead>
                      <tr>
                        <th scope="col">Card</th>
                        <th scope="col">What Confirm does</th>
                        <th scope="col">Fields</th>
                      </tr>
                    </thead>
                    <tbody>
                      {list<{ kind: string; label: string; fields: string[]; optional: string[] }>(data.assistant.actions)
                        .filter(isRecord)
                        .map((action) => (
                          <tr key={action.kind}>
                            <td>
                              <code>{txt(action.kind)}</code>
                            </td>
                            <td>{txt(action.label)}</td>
                            <td className="tool-roles">
                              {list<string>(action.fields).map((field) => (
                                <code key={field}>{field}</code>
                              ))}
                              {list<string>(action.optional).map((field) => (
                                <code key={field}>[{field}]</code>
                              ))}
                            </td>
                          </tr>
                        ))}
                    </tbody>
                  </table>
                </div>
                <p className="muted small">Excerpt grants, grant requests, cloud permission, the model registry and closing a case are never proposable.</p>
              </Panel>
            </>
          )}
          <Panel title="Denied tools">
            {list(data.denied).length === 0 ? (
              <Empty>None.</Empty>
            ) : (
              <p className="tool-roles">
                {list<string>(data.denied).map((name) => (
                  <code key={name}>{name}</code>
                ))}{" "}
                <span className="muted small">The broker always refuses these, whatever the role, allowlist or grant.</span>
              </p>
            )}
          </Panel>
        </>
      )}
    </>
  );
}

function ToolTable({ rows }: { rows: { name: string; upstream?: string | null; description: string; roles: string[]; notes: string[] }[] }) {
  if (rows.length === 0) return <Empty>None.</Empty>;
  const upstream = rows.some((row) => row.upstream);
  return (
    <div className="table-wrap">
      <table className="data">
        <thead>
          <tr>
            <th scope="col">Tool</th>
            {upstream && <th scope="col">Calls</th>}
            <th scope="col">What it does</th>
            <th scope="col">Roles</th>
            <th scope="col">Notes</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.name}>
              <td>
                <code>{txt(row.name)}</code>
              </td>
              {upstream && <td>{row.upstream ? <code>{txt(row.upstream)}</code> : <span className="muted">—</span>}</td>}
              <td>{txt(row.description)}</td>
              <td className="tool-roles">
                {row.roles.length
                  ? row.roles.map((role) => (
                      <a key={role} href={libraryHref("agents", `${role}/AGENTS.md`) ?? "#/agents"}>
                        <code>{role}</code>
                      </a>
                    ))
                  : "—"}
              </td>
              <td>
                {row.notes.map((note) => (
                  <Badge key={note} tone={note === "writes" || note === "excerpt grant" ? "warn" : "muted"}>
                    {note}
                  </Badge>
                ))}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const KIND_LABEL: Record<string, string> = { mcp: "MCP server", cli: "CLI", library: "Library", builtin: "Built-in" };

function notes(tool: PolicyTool | undefined): string[] {
  if (!tool) return [];
  return [
    tool.excerpt_only ? "excerpt grant" : null,
    tool.paged ? "paged" : null,
    tool.addressed ? "address" : null,
    typeof tool.timeout_s === "number" ? `${tool.timeout_s}s` : null,
  ].filter((note): note is string => note !== null);
}

/** Sample tools grouped by the MCP server, CLI or library that serves them, with each server's own full tool list. */
function Providers({ catalog, error, reload, policy, holders }: {
  catalog: ToolCatalog | undefined;
  error: string | null;
  reload: () => void;
  policy: Policy;
  holders: (tool: string) => string[];
}) {
  const toast = useToast();
  const [task, setTask] = useState<Task | null>(null);
  const tracked = useTask(task?.id ?? null, {
    initial: task,
    onSettled: (done) => {
      toast(done.state === "failed" ? txt(done.error) || "Listing failed." : "Tool lists refreshed from the image.", done.state === "failed" ? "err" : "ok");
      reload();
    },
  });
  const running = Boolean(tracked.task && !["succeeded", "failed", "cancelled"].includes(tracked.task.state));
  const byName = new Map(list<PolicyTool>(policy.tools).filter(isRecord).map((tool) => [tool.name, tool]));
  const refresh = async () => {
    try {
      setTask((await api.refreshToolCatalog()).task);
    } catch (failure) {
      toast(errorMessage(failure), "err");
    }
  };
  if (error && !catalog) return <ErrorNote message={error} onRetry={reload} />;
  if (!catalog) return <Loading label="Loading the tool catalog…" />;
  return (
    <>
      <Panel
        title="Sample tools by provider"
        actions={
          <button type="button" className="btn-secondary btn-small" disabled={running || !catalog.image} onClick={() => void refresh()}>
            {running ? "Listing…" : "List each server's tools"}
          </button>
        }
      >
        <p className="muted small">
          Each sample tool a model can call, under the MCP server, CLI, library or Forge module that serves it in the Apprentice image
          {catalog.image ? (
            <>
              {" "}
              <code title={catalog.image}>{short(catalog.image, 19)}</code>
            </>
          ) : null}
          . "List each server's tools" starts every MCP server and CLI in the image offline, against its benign fixture, and records
          everything it offers, including what Prometheus does not expose to models.{" "}
          {catalog.refreshed_utc ? (
            <>
              Last listed <Time utc={catalog.refreshed_utc} relative />.
            </>
          ) : catalog.stale ? (
            "The last list was for another image."
          ) : (
            "Not listed yet."
          )}
        </p>
      </Panel>
      {list<ToolProvider>(catalog.providers)
        .filter(isRecord)
        .map((provider) => (
          <ProviderPanel key={provider.id} provider={provider} byName={byName} holders={holders} />
        ))}
      <Panel title={catalog.gateway.name}>
        <p className="small">
          <Badge tone="info">MCP server</Badge> {txt(catalog.gateway.where)}
        </p>
        <p className="muted small">{txt(catalog.gateway.note)}</p>
        <p className="tool-roles">
          {list<string>(catalog.gateway.tools).map((name) => (
            <code key={name}>{name}</code>
          ))}
        </p>
      </Panel>
    </>
  );
}

function ProviderPanel({ provider, byName, holders }: {
  provider: ToolProvider;
  byName: Map<string, PolicyTool>;
  holders: (tool: string) => string[];
}) {
  const offers = provider.offers;
  const hidden = offers ? offers.tools.filter((tool) => !tool.exposed_as).length : 0;
  return (
    <Panel title={`${txt(provider.name)} (${list(provider.exposed).length} exposed)`}>
      <p className="small">
        <Badge tone={provider.kind === "mcp" ? "info" : "muted"}>{KIND_LABEL[provider.kind] ?? txt(provider.kind)}</Badge>{" "}
        <span className="muted">
          {txt(provider.version)} · {txt(provider.where)}
        </span>
      </p>
      <ToolTable
        rows={list<ToolProvider["exposed"][number]>(provider.exposed).filter(isRecord).map((row) => ({
          name: row.tool,
          upstream: row.upstream,
          description: row.description,
          roles: holders(row.tool),
          notes: notes(byName.get(row.tool)),
        }))}
      />
      {provider.live && (
        <details className="offers">
          <summary>
            {offers
              ? offers.status === "listed"
                ? `Everything ${txt(provider.name)} offers: ${offers.tools.length}, of which ${hidden} not exposed to models`
                : `Listing failed (${txt(offers.reason) || "unknown"})`
              : `Everything ${txt(provider.name)} offers: not listed yet`}
          </summary>
          {offers && offers.tools.length > 0 && (
            <div className="table-wrap">
              <table className="data">
                <thead>
                  <tr>
                    <th scope="col">{provider.kind === "cli" ? "Command" : "Tool"}</th>
                    <th scope="col">What it does (from the server)</th>
                    <th scope="col">In Prometheus</th>
                  </tr>
                </thead>
                <tbody>
                  {offers.tools.map((tool) => (
                    <tr key={tool.name}>
                      <td>
                        <code>{txt(tool.name)}</code>
                        {tool.read_only === true && <Badge tone="muted">read-only</Badge>}
                      </td>
                      <td>
                        {txt(tool.description)}
                        {tool.inputs.length > 0 && <div className="muted small">inputs: {tool.inputs.map(txt).join(", ")}</div>}
                      </td>
                      <td>{tool.exposed_as ? <code>{txt(tool.exposed_as)}</code> : <span className="muted">not exposed</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </details>
      )}
    </Panel>
  );
}
