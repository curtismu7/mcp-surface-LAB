import { Component, useCallback, useEffect, useState } from "react";
import ShelfLink from "./components/ShelfLink";
import VerifyMark from "./components/VerifyMark.jsx";
import AggregateTab from "./components/AggregateTab";
import DiscoveryTab from "./components/DiscoveryTab";
import OpenapiTab from "./components/OpenapiTab";
import CredentialsTab from "./components/CredentialsTab";
import CatalogTab from "./components/CatalogTab";
import AuthorizationTab from "./components/AuthorizationTab";
import CreationTab from "./components/CreationTab";
import DiagramTab from "./components/DiagramTab";
import TalkTrack from "./components/TalkTrack";
import LastAction from "./components/LastAction";
import GatewayTracePanel from "./components/GatewayTracePanel";
import RunRecordPanel from "./components/RunRecordPanel";
import { ClaimTag } from "./components/Bits";
import useLab from "./hooks/useLab";
import TopMenu, { applyFontSize } from "./top-menu/TopMenu.jsx";
import TalkTrackDialog from "./talk-track/TalkTrackDialog.jsx";
import { getJson, resetWorkspace, setMode } from "./api";
import ModeModal from "./mode-modal/ModeModal.jsx";

import fs from "node:fs";
const LAB_VERSION = (() => { try { return JSON.parse(fs.readFileSync(new URL("../../package.json", import.meta.url), "utf8")).version || null; } catch { return null; } })();

export const TABS = [
  { id: "aggregate", label: "Aggregate" },
  { id: "discovery", label: "Discovery and policy" },
  { id: "openapi", label: "OpenAPI to MCP" },
  { id: "credentials", label: "Credentials and pass-through" },
  { id: "catalog", label: "Catalog" },
  { id: "authorization", label: "Authorization (OAuth/CIMD)" },
  { id: "creation", label: "Creation and hosting" },
  { id: "diagram", label: "Diagram" },
  { id: "talk", label: "Talk track" },
];
// The Real-or-mock modal's line per mode (the old banner's facts). Live is the lab's own local engine, so its REAL line says it is still simulated;
// the claim label is also on every tab as a claim tag. The modal shows nothing (mode null) until /api/info has answered, and stays off if it fails.
export const MODE_LINES = {
  mock: "SIMULATED: tables from the lab's own gateway engine, read-only (the OpenAPI parser also runs on what you paste). Every product claim is a Ping release claim, UNVERIFIED on our tenant (release 2026-11-02); no tenant, gateway or network is touched.",
  real: "LIVE, but still SIMULATED: the lab's own in-process gateway engine acts on your calls, edits and proposals; it is not a Ping gateway. Loopback only, zero outbound. Every product claim is a Ping release claim, UNVERIFIED on our tenant.",
};
const MODE_KEY = "msf.mode";
const THEME_KEY = "msf.theme";
function initialTheme() {
  try { const t = localStorage.getItem(THEME_KEY); if (t === "light" || t === "dark") return t; } catch { /* storage blocked */ }
  return "auto";
}
const ACTION_TABS = ["aggregate", "discovery", "openapi", "credentials", "catalog", "authorization", "creation"];

const tabFromHash = () => { const h = window.location.hash.replace("#", ""); return TABS.some((t) => t.id === h) ? h : "aggregate"; };
const savedMode = () => { try { const m = window.localStorage.getItem(MODE_KEY); return m === "live" || m === "mock" ? m : null; } catch { return null; } };

export default function App() {
  const [vertical, setVertical] = useState("airlines");
  const [story, setStory] = useState(null);
  const [mode, setModeState] = useState(null);
  const [infoOk, setInfoOk] = useState(false); // /api/info answered: only then does the modal claim a mode
  const [scenarioId, setScenarioId] = useState(null);
  const [error, setError] = useState(null);
  const [tab, setTab] = useState(tabFromHash());
  const [presenter, setPresenter] = useState(false);
  const [talkOpen, setTalkOpen] = useState(false);
  const [resetSignal, setResetSignal] = useState(0);
  const [resetMsg, setResetMsg] = useState("");
  const [actorChoice, setActor] = useState("");
  const [adminChoice, setAdmin] = useState("");
  const [theme, setTheme] = useState(initialTheme);
  const [fontStep, setFontStep] = useState(() => { try { const f = localStorage.getItem("msf.font"); return ["S", "M", "L"].includes(f) ? f : "M"; } catch { return "M"; } });
  const lab = useLab({ mode, vertical, scenario: scenarioId });

  useEffect(() => { if (theme === "auto") delete document.documentElement.dataset.theme; else document.documentElement.dataset.theme = theme; }, [theme]);
  useEffect(() => { applyFontSize(fontStep); try { localStorage.setItem("msf.font", fontStep); } catch { /* not remembered */ } }, [fontStep]);

  useEffect(() => { getJson("/api/info").then((i) => { setModeState((m) => m || savedMode() || i.mode); setInfoOk(true); }, () => setModeState((m) => m || savedMode() || "mock")); }, []);
  useEffect(() => {
    let live = true; // a late story for a vertical the visitor has already left is dropped
    getJson(`/api/story?vertical=${encodeURIComponent(vertical)}`).then((j) => { if (live) { setStory(j); setError(null); } }, (e) => { if (live) setError(e.message); });
    return () => { live = false; };
  }, [vertical]);
  useEffect(() => {
    const on = () => setTab(tabFromHash());
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  const applyMode = (m) => { setModeState(m); try { window.localStorage.setItem(MODE_KEY, m); } catch { /* storage blocked */ } };
  // Rule 19: the Mock/Real toggle POSTs the source to the server's runtime mode, then reloads the page's data.
  // A refusal (the 409 body) is data, not an exception; it is shown where the reset note is shown.
  const switchSource = useCallback(async (source) => {
    const next = source === "real" ? "live" : "mock";
    if (next === mode) return;
    const r = await setMode(source);
    if (!r.ok) { setResetMsg(r.body?.detail || r.body?.message || `Could not switch to ${source}.`); return; }
    applyMode(next);
    setResetSignal((n) => n + 1);
    await lab.reload(next === "real" ? "live" : "mock");
  }, [mode, lab.reload]); // eslint-disable-line react-hooks/exhaustive-deps
  const pickTheme = (next) => {
    try { if (next === "auto") localStorage.removeItem(THEME_KEY); else localStorage.setItem(THEME_KEY, next); } catch { /* not remembered */ }
    setTheme(next);
  };
  const select = (id) => { setTab(id); try { window.history.replaceState(null, "", `#${id}`); } catch { /* ignore */ } };

  useEffect(() => {
    const on = (e) => {
      if (e.target && /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)) return;
      if (e.key === "p" || e.key === "P") setPresenter((v) => !v);
      else if (e.key === "Escape") setPresenter(false);
    };
    window.addEventListener("keydown", on);
    return () => window.removeEventListener("keydown", on);
  }, []);

  // Reset: the server clears this workspace's engines (applications, policies, aggregate, deployments, OAuth state, proposals, audit, the lab clock); the diagram goes back in place.
  const reset = useCallback(async () => {
    const ok = await resetWorkspace().catch(() => false);
    if (ok) lab.clearLast(); // the last action's run went with the workspace
    setResetSignal((n) => n + 1);
    await lab.reload();
    setResetMsg(ok ? "Reset: your workspace's applications, policies, aggregate, deployments, OAuth state, proposals, audit trail and clock are back to the start, and the diagram is back in place." : "Reset failed on the server; the view was reloaded.");
  }, [lab.reload, lab.clearLast]); // eslint-disable-line react-hooks/exhaustive-deps

  const users = lab.state?.users || [];
  const people = users.filter((p) => p.role === "user"); const admins = users.filter((p) => p.role === "admin");
  // The calling user and the configuring administrator: the visitor's pick if it is still on the roster, else the first of each.
  const actor = users.some((p) => p.id === actorChoice) ? actorChoice : (people[0]?.id || "");
  const admin = users.some((p) => p.id === adminChoice) ? adminChoice : (admins[0]?.id || "");
  // The story (names) and the state (applications) must be for the SAME vertical before a tab is drawn: during a switch they briefly differ.
  const ready = story && mode && story.vertical === vertical;
  const stateReady = !!lab.state && lab.data?.vertical === vertical;
  const props = { story, mode, vertical, lab, actor, admin, scenarioId, setScenarioId };
  const Tab = { aggregate: AggregateTab, discovery: DiscoveryTab, openapi: OpenapiTab, credentials: CredentialsTab, catalog: CatalogTab, authorization: AuthorizationTab, creation: CreationTab }[tab];
  return (
    <div className={`app${presenter ? " app--presenter" : ""}`}>
      <header className="shell-bar">
        <span className="shell-brand">
          <span className="shell-logo" aria-hidden="true">MCP</span>
          <h1>MCP Surface LAB</h1>
          <span className={`shell-badge${mode === "live" ? " shell-badge--real" : ""}`} data-testid="mode" title={mode === "live" ? "Local engine, loopback" : mode === "mock" ? "Tables" : undefined}><span className="sr-only">Mode: </span>{mode || "..."}</span>
        </span>
        <nav className="shell-nav" aria-label="Lab sections">
          {TABS.map((t) => (
            <a key={t.id} href={`#${t.id}`} aria-current={tab === t.id ? "page" : undefined}
              onClick={(e) => { e.preventDefault(); select(t.id); }}>{t.label}</a>
          ))}
        </nav>
        <TopMenu
          mode={{ value: mode === "live" ? "real" : (mode || "mock"), onChange: switchSource }}
          vertical={{ value: vertical, onChange: setVertical, options: story ? story.verticals : ["airlines"] }}
          theme={{ value: theme, onChange: pickTheme }}
          fontSize={{ value: fontStep, onChange: setFontStep }}
          present={{ active: presenter, onToggle: () => setPresenter((v) => !v), label: "Presenter (P)" }}
          talkTrack={{ active: talkOpen, onToggle: () => setTalkOpen((v) => !v) }}
          help={{ href: "https://github.com/curtismu7/mcp-surface-LAB#readme" }}
          version={LAB_VERSION}
          onReset={reset}
        >
          <ShelfLink />
          <VerifyMark id="mcp-surface-lab" />
        </TopMenu>
      </header>
      <main className="page">
        {(error || lab.error) && <p className="app-error" role="alert">Could not load the lab ({error || lab.error}). Is the server running?</p>}
        <p className="sr-only" role="status" aria-live="polite">{resetMsg}</p>
        {!presenter && (story || (mode === "live" && users.length > 0)) && (
          <div className="page-head">
            {story && <p className="head__intro">{story.intro}</p>}
            {mode === "live" && users.length > 0 && (
              <div className="page-head__as">
                <label className="inline">Call as{" "}
                  <select value={actor} onChange={(e) => setActor(e.target.value)} data-testid="actor">
                    {users.map((p) => <option key={p.id} value={p.id}>{p.id} ({p.groups.join(", ")})</option>)}
                  </select>
                </label>
                <label className="inline">Configure as{" "}
                  <select value={admin} onChange={(e) => setAdmin(e.target.value)} data-testid="admin">
                    {users.map((p) => <option key={p.id} value={p.id}>{p.id} ({p.role})</option>)}
                  </select>
                </label>
              </div>
            )}
          </div>
        )}
        <div id={`panel-${tab}`}>
          {error || lab.error ? null : !ready ? <p className="muted">Loading...</p> : (
            <>
              {presenter && tab !== "talk" && (
                <aside className="presenter-say" data-testid="presenter-say" aria-label="Talk track">
                  <p><ClaimTag /></p>
                  {story.talkTrack.filter((t) => (story.presenterTalk[tab] || []).includes(t.id)).map((t) => <p key={t.id}><strong>{t.title}.</strong> {t.say}</p>)}
                </aside>
              )}
              {ACTION_TABS.includes(tab) && (!stateReady ? <p className="muted">Loading...</p> : <TabBoundary resetKey={`${tab}|${vertical}|${mode}`}><Tab {...props} /></TabBoundary>)}
              {tab === "diagram" && <DiagramTab vertical={vertical} resetSignal={resetSignal} />}
              {tab === "talk" && <TalkTrack talk={story.talkTrack} />}
              {mode === "live" && ACTION_TABS.includes(tab) && <LastAction last={lab.last} />}
              {mode === "live" && ACTION_TABS.includes(tab) && <GatewayTracePanel last={lab.last} />}
              {ACTION_TABS.includes(tab) && stateReady && (mode === "live" || lab.scenario) && <RunRecordPanel mode={mode} vertical={vertical} last={lab.last} scenarioId={lab.scenario?.id ?? null} />}
            </>
          )}
        </div>
      </main>

      <TalkTrackDialog isOpen={talkOpen} onClose={() => setTalkOpen(false)} talk={story?.talkTrack ?? []} />
      <ModeModal mode={!infoOk || !mode ? null : mode === "live" ? "real" : "mock"} lines={MODE_LINES} storageKey="msf-mode" />
    </div>
  );
}

// A tab that throws must not blank the whole page: the boundary shows the problem as text and a way back, and resets when the tab, the vertical or the mode changes.
export class TabBoundary extends Component {
  constructor(props) { super(props); this.state = { failed: false }; }
  static getDerivedStateFromError() { return { failed: true }; }
  componentDidUpdate(prev) { if (this.state.failed && prev.resetKey !== this.props.resetKey) this.setState({ failed: false }); }
  render() { return this.state.failed ? <p className="app-error" role="alert" data-testid="tab-error">This tab could not be drawn. Switch tab, vertical or mode, or press Reset.</p> : this.props.children; }
}
