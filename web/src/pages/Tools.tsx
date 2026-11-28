import { api, type Policy, type PolicyTool } from "../api";
import { Badge, Empty, ErrorNote, Loading, Panel, RefreshButton } from "../components/ui";
import { isRecord, list, txt } from "../format";
import { useDocumentTitle, useResource } from "../hooks";
import { libraryHref } from "../router";

/** Every tool a model can be offered, which roles hold it, and what the assistant may propose. Read from the Forge. */
export function ToolsPage() {
  useDocumentTitle("Tools");
  const policy = useResource((signal) => api.policy({ signal }), "policy");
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
          <Panel title={`Sample tools (${list(data.tools).length})`}>
            <ToolTable
              rows={list<PolicyTool>(data.tools).filter(isRecord).map((tool) => ({
                name: tool.name,
                description: tool.description,
                roles: holders(tool.name),
                notes: [
                  tool.excerpt_only ? "excerpt grant" : null,
                  tool.paged ? "paged" : null,
                  tool.addressed ? "address" : null,
                  typeof tool.timeout_s === "number" ? `${tool.timeout_s}s` : null,
                ].filter((note): note is string => note !== null),
              }))}
            />
          </Panel>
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

function ToolTable({ rows }: { rows: { name: string; description: string; roles: string[]; notes: string[] }[] }) {
  if (rows.length === 0) return <Empty>None.</Empty>;
  return (
    <div className="table-wrap">
      <table className="data">
        <thead>
          <tr>
            <th scope="col">Tool</th>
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
