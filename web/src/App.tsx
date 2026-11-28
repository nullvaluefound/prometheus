import { useEffect, useRef, useState } from "react";
import { api } from "./api";
import { Sidebar } from "./components/Sidebar";
import { ToastProvider } from "./components/toast";
import { useResource } from "./hooks";
import { CaseView } from "./pages/CaseView";
import { CasesPage } from "./pages/Cases";
import { Dashboard } from "./pages/Dashboard";
import { ModelsPage } from "./pages/Models";
import { AssistantPage } from "./pages/Assistant";
import { LibraryPage } from "./pages/Library";
import { ToolsPage } from "./pages/Tools";
import { NotFound } from "./pages/NotFound";
import { RulesPage } from "./pages/Rules";
import { TasksPage } from "./pages/Tasks";
import { useRoute, type Route } from "./router";

function page(route: Route) {
  switch (route.name) {
    case "dashboard":
      return <Dashboard />;
    case "cases":
      return <CasesPage />;
    case "case":
      return <CaseView key={route.id} id={route.id} tab={route.tab} />;
    case "tasks":
      return <TasksPage key={route.caseFilter ?? ""} initialFilter={route.caseFilter} />;
    case "models":
      return <ModelsPage />;
    case "assistant":
      return <AssistantPage />;
    case "library":
      return <LibraryPage key={route.kind} kind={route.kind} path={route.path} />;
    case "tools":
      return <ToolsPage />;
    case "rules":
      return <RulesPage />;
    default:
      return <NotFound />;
  }
}

export function App() {
  const route = useRoute();
  const me = useResource((signal) => api.me({ signal }), "me");
  const mainRef = useRef<HTMLElement>(null);
  const firstRender = useRef(true);
  // Tabs inside a case change the hash but not the page, so they keep focus and scroll position.
  const pageKey = route.name === "case" ? `case:${route.id}` : route.name === "library" ? `library:${route.kind}` : route.name;
  // On narrow screens the menu is a drawer. Any navigation closes it, and so does Escape.
  const [menuOpen, setMenuOpen] = useState(false);
  const routeKey =
    route.name === "case" ? `case:${route.id}:${route.tab}` : route.name === "library" ? `library:${route.kind}:${route.path}` : route.name;

  useEffect(() => setMenuOpen(false), [routeKey]);
  useEffect(() => {
    if (!menuOpen) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setMenuOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [menuOpen]);

  useEffect(() => {
    if (firstRender.current) {
      firstRender.current = false;
      return;
    }
    window.scrollTo(0, 0);
    mainRef.current?.focus({ preventScroll: true });
  }, [pageKey]);

  return (
    <ToastProvider>
      <a
        className="skip-link"
        href="#main"
        onClick={(event) => {
          event.preventDefault();
          mainRef.current?.focus();
        }}
      >
        Skip to content
      </a>
      <div className="shell">
        <header className="topbar">
          <button
            type="button"
            className="btn-secondary btn-small menu-button"
            aria-expanded={menuOpen}
            aria-controls="forge-menu"
            onClick={() => setMenuOpen((value) => !value)}
          >
            Menu
          </button>
          <a className="identity" href="#/">
            <span className="mark" aria-hidden="true">
              P
            </span>
            <strong>Prometheus</strong>
          </a>
        </header>
        <Sidebar route={route} me={me.data} open={menuOpen} />
        {menuOpen && <div className="scrim" aria-hidden="true" onClick={() => setMenuOpen(false)} />}
        <main id="main" ref={mainRef} tabIndex={-1}>
          {page(route)}
        </main>
      </div>
    </ToastProvider>
  );
}
