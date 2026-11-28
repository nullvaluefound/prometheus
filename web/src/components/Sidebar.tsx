import { useSyncExternalStore } from "react";
import { api, type CaseRow, type CaseStatus, type Me } from "../api";
import { fmtTime, isRecord, list, txt } from "../format";
import { useResource } from "../hooks";
import { CASE_TABS, caseHref, type CaseTab, type Route } from "../router";

const TOP: { href: string; label: string; match: Route["name"][] }[] = [
  { href: "#/", label: "Dashboard", match: ["dashboard"] },
  { href: "#/assistant", label: "Assistant", match: ["assistant"] },
];
const BOTTOM: { href: string; label: string; match: Route["name"][] }[] = [
  { href: "#/tasks", label: "Tasks", match: ["tasks"] },
  { href: "#/models", label: "Models", match: ["models"] },
  { href: "#/rules", label: "Rules", match: ["rules"] },
];
// The text and tools that steer the models, read live from the Forge's checkout.
const LIBRARY: { href: string; label: string; current: (route: Route) => boolean }[] = [
  { href: "#/agents", label: "Agents", current: (route) => route.name === "library" && route.kind === "agents" },
  { href: "#/skills", label: "Skills", current: (route) => route.name === "library" && route.kind === "skills" },
  { href: "#/tools", label: "Tools", current: (route) => route.name === "tools" },
];
const DOT: Record<CaseStatus, string> = { Ready: "ok", Paused: "warn", Closed: "muted", Pending: "info" };
const MAX_CASES = 40;

// The open case publishes its section counts here, so the menu can show them next to the sections.
type Counts = { id: string; values: Partial<Record<CaseTab, number>> };
let counts: Counts = { id: "", values: {} };
const listeners = new Set<() => void>();

export function publishCaseCounts(id: string, values: Partial<Record<CaseTab, number>>) {
  if (counts.id === id && JSON.stringify(counts.values) === JSON.stringify(values)) return;
  counts = { id, values };
  listeners.forEach((listener) => listener());
}

function useCaseCounts(): Counts {
  return useSyncExternalStore(
    (listener) => {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    () => counts,
  );
}

function Item({ href, label, current }: { href: string; label: string; current: boolean }) {
  return (
    <li>
      <a href={href} aria-current={current ? "page" : undefined}>
        {label}
      </a>
    </li>
  );
}

/** The left pane: every place in the Forge, with the cases and the open case's sections nested under Cases. */
export function Sidebar({ route, me, open }: { route: Route; me: Me | undefined; open: boolean }) {
  const cases = useResource((signal) => api.cases({ signal }), "cases", () => 20000, ["tasks", "waiting"]);
  const sections = useCaseCounts();
  const rows = list<CaseRow>(cases.data?.cases).filter(isRecord);
  const activeId = route.name === "case" ? route.id : null;
  const shown = rows.slice(0, MAX_CASES);
  if (activeId && !shown.some((row) => row.id === activeId)) {
    shown.unshift({ id: activeId, title: null, status: "Ready" } as CaseRow);
  }
  const user = txt(me?.user);
  const expires = me ? fmtTime(me.session_expires_utc) : "";

  return (
    <aside id="forge-menu" className={`sidebar${open ? " open" : ""}`} aria-label="Forge menu">
      <a className="identity" href="#/">
        <span className="mark" aria-hidden="true">
          P
        </span>
        <span className="identity-text">
          <strong>Prometheus</strong>
          <span>Static malware analysis</span>
        </span>
      </a>
      <nav className="side-nav" aria-label="Primary">
        <ul>
          {TOP.map((item) => (
            <Item key={item.href} href={item.href} label={item.label} current={item.match.includes(route.name)} />
          ))}
          <li>
            <a href="#/cases" aria-current={route.name === "cases" ? "page" : undefined}>
              Cases
              {rows.length > 0 && <span className="tab-count">{rows.length}</span>}
            </a>
            {shown.length > 0 && (
              <ul className="side-cases" aria-label="Cases">
                {shown.map((row) => {
                  const active = row.id === activeId;
                  const href = caseHref(row.id) ?? "#/cases";
                  return (
                    <li key={row.id}>
                      <a
                        href={href}
                        className={`side-case${active ? " active" : ""}`}
                        title={row.title ? `${txt(row.title)} · ${txt(row.status)}` : txt(row.status)}
                        aria-current={active && route.name === "case" && route.tab === "overview" ? "page" : undefined}
                      >
                        <span className={`dot dot-${DOT[row.status] ?? "muted"}`} aria-hidden="true" />
                        <span className="side-case-id">{row.id}</span>
                      </a>
                      {active && route.name === "case" && (
                        <ul className="side-sections" aria-label={`Sections of ${row.id}`}>
                          {CASE_TABS.map((tab) => {
                            const count = sections.id === row.id ? sections.values[tab.id] : undefined;
                            return (
                              <li key={tab.id}>
                                <a href={caseHref(row.id, tab.id) ?? "#/cases"} aria-current={route.tab === tab.id ? "page" : undefined}>
                                  {tab.label}
                                  {count !== undefined && count > 0 && <span className="tab-count">{count}</span>}
                                </a>
                              </li>
                            );
                          })}
                        </ul>
                      )}
                    </li>
                  );
                })}
                {rows.length > MAX_CASES && (
                  <li>
                    <a href="#/cases" className="side-more">
                      All {rows.length} cases
                    </a>
                  </li>
                )}
              </ul>
            )}
          </li>
          {BOTTOM.map((item) => (
            <Item key={item.href} href={item.href} label={item.label} current={item.match.includes(route.name)} />
          ))}
        </ul>
        <p className="side-label">Library</p>
        <ul>
          {LIBRARY.map((item) => (
            <Item key={item.href} href={item.href} label={item.label} current={item.current(route)} />
          ))}
        </ul>
      </nav>
      <div className="side-foot">
        <a href="account" title={expires ? `Account. Session expires ${expires}` : "Account"}>
          {user || "Account"}
        </a>
        <form method="post" action="logout">
          <button type="submit" className="btn-link">
            Sign out
          </button>
        </form>
      </div>
    </aside>
  );
}
