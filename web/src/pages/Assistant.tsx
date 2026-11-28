import { useEffect, useId, useRef, useState, type FormEvent, type KeyboardEvent } from "react";
import {
  COMPLETENESS,
  api,
  type AssistantAction,
  type AssistantMessage,
  type AssistantSettings,
  type Completeness,
  type ModelConfig,
  type Task,
} from "../api";
import { useToast } from "../components/toast";
import { Badge, ConfirmButton, DecisionChip, ErrorNote, Loading, Note, Panel, Time } from "../components/ui";
import { MAX_CHAT_CHARS, SOURCE_LABEL, isRecord, list, short, txt } from "../format";
import { errorMessage, isTerminal, useDocumentTitle, useResource, useTask } from "../hooks";
import { caseHref } from "../router";

const FIELDS: [string, string][] = [
  ["case", "Case"],
  ["title", "Title"],
  ["model", "Model"],
  ["role", "Role"],
  ["text", "Question"],
  ["outcome", "Checkable outcome"],
  ["artifacts", "Artifacts"],
  ["question", "Question id"],
  ["state", "New state"],
  ["lead_role", "Lead role"],
  ["operation", "Operation"],
  ["message", "Message"],
  ["candidate", "Proposed finding"],
  ["cases", "Linked cases"],
  ["task", "Task"],
];
const MODEL_TEXT = new Set(["text", "outcome", "message", "title"]);
const STATE_TONE = { proposed: "info", running: "run", confirmed: "ok", dismissed: "muted", failed: "err" } as const;
const EXAMPLES = [
  "What is waiting on me?",
  "Create a case for the new dropper and tell me the next steps.",
  "Summarize the proposed findings in every case.",
];

/** The Forge assistant: one conversation per operator. Its cards change nothing until the operator confirms one. */
export function AssistantPage() {
  useDocumentTitle("Assistant");
  const toast = useToast();
  const activeRef = useRef(false);
  const state = useResource(
    (signal) => api.assistant({ signal }),
    "assistant",
    (data) => (data.busy || activeRef.current ? 2000 : null),
    ["assistant"],
  );
  const models = useResource((signal) => api.models({ signal }), "models");
  const [draft, setDraft] = useState("");
  const [pending, setPending] = useState<Task | null>(null);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const tracked = useTask(pending?.id ?? null, {
    initial: pending,
    onSettled: (task) => {
      if (task.state === "failed") setError(txt(task.error) || "The assistant run failed.");
      state.reload();
    },
  });
  const task = tracked.task ?? pending;
  const taskActive = task !== null && !isTerminal(task.state);
  activeRef.current = taskActive;
  const messages = list<AssistantMessage>(state.data?.messages).filter(isRecord);
  const thinking = Boolean(state.data?.busy) || taskActive;
  const settings = state.data?.settings;
  const registry = list<ModelConfig>(models.data?.models).filter(isRecord);
  const model = registry.find((item) => item.id === settings?.model);
  const blocked = !settings?.model || (Boolean(model?.cloud) && !settings?.allow_cloud);
  const logRef = useRef<HTMLOListElement>(null);
  const counterId = useId();

  useEffect(() => {
    const log = logRef.current;
    if (log) log.scrollTop = log.scrollHeight;
  }, [messages.length, thinking]);

  const send = async (event?: FormEvent, text?: string) => {
    event?.preventDefault();
    const message = (text ?? draft).trim();
    if (!message || message.length > MAX_CHAT_CHARS || blocked || thinking || sending) return;
    setSending(true);
    setError(null);
    try {
      const reply = await api.sendAssistant(message);
      setDraft("");
      setPending(reply.task);
      state.reload();
    } catch (failure) {
      setError(errorMessage(failure));
    } finally {
      setSending(false);
    }
  };
  const onKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
      event.preventDefault();
      void send();
    }
  };
  const clear = async () => {
    try {
      await api.clearAssistant();
      toast("Conversation cleared.", "ok");
      setPending(null);
      state.reload();
    } catch (failure) {
      toast(errorMessage(failure), "err");
    }
  };

  return (
    <>
      <p className="crumb">
        <a href="#/">Forge</a> / Assistant
      </p>
      <div className="page-head">
        <h1>Assistant</h1>
      </div>
      <p className="muted lede">
        Run the whole Forge from one conversation: cases, artifacts, questions, investigations, proposed findings, reports and tasks. The assistant
        reads what the Forge shows and proposes each change as a card. Nothing changes until you press Confirm, and grants stay on each case's Rules
        &amp; grants tab.
      </p>
      {state.error && !state.data && <ErrorNote message={state.error} onRetry={state.reload} />}
      {!state.data && !state.error && <Loading label="Loading the assistant…" />}
      {state.data && settings && (
        <SettingsPanel key={`${settings.model}:${settings.allow_cloud}`} settings={settings} registry={registry} onSaved={state.reload} />
      )}
      {state.data && (
        <Panel
          title="Conversation"
          actions={
            <ConfirmButton
              label="Clear conversation"
              prompt="Clear the whole conversation and its open cards?"
              confirmLabel="Clear"
              disabled={thinking || messages.length === 0}
              onConfirm={clear}
            />
          }
        >
          <div className="stack-sm">
            {blocked && <Note tone="warn">Pick the assistant's model above first.</Note>}
            <ol className="chat-log" ref={logRef} aria-label="Assistant conversation" tabIndex={0}>
              {messages.length === 0 && !thinking && (
                <li className="chat-empty muted">
                  No messages yet. Try one of these:
                  <span className="chat-examples">
                    {EXAMPLES.map((example) => (
                      <button key={example} type="button" className="btn-link" disabled={blocked} onClick={() => void send(undefined, example)}>
                        {example}
                      </button>
                    ))}
                  </span>
                </li>
              )}
              {messages.map((message) =>
                message.role === "action" ? (
                  <ActionCard key={txt(message.id)} card={message} onDecided={state.reload} />
                ) : (
                  <MessageRow key={txt(message.id)} message={message} />
                ),
              )}
              {thinking && (
                <li className="msg msg-assistant msg-thinking">
                  <span className="dots" aria-hidden="true">
                    <span />
                    <span />
                    <span />
                  </span>
                  {task?.state === "queued" ? "Queued behind other tasks…" : "thinking…"}
                </li>
              )}
            </ol>
            <p className="sr-only" role="status">
              {thinking ? "The assistant is working." : ""}
            </p>
            {error && (
              <p className="note note-err" role="alert">
                {error}
              </p>
            )}
            <form className="composer" onSubmit={send}>
              <label className="field">
                <span>Message</span>
                <textarea
                  name="message"
                  value={draft}
                  onChange={(event) => setDraft(event.target.value.slice(0, MAX_CHAT_CHARS))}
                  onKeyDown={onKeyDown}
                  maxLength={MAX_CHAT_CHARS}
                  rows={3}
                  disabled={blocked}
                  aria-describedby={counterId}
                  placeholder={blocked ? "" : "Ask about any case, or say what you want done next."}
                />
              </label>
              <div className="composer-foot">
                <span id={counterId} className={`muted small${draft.length >= MAX_CHAT_CHARS ? " over" : ""}`}>
                  {draft.length.toLocaleString("en-US")} / {MAX_CHAT_CHARS.toLocaleString("en-US")} · Ctrl+Enter sends
                </span>
                <button type="submit" disabled={blocked || thinking || sending || !draft.trim()}>
                  {sending ? "Sending…" : thinking ? "Working…" : "Send"}
                </button>
              </div>
            </form>
          </div>
        </Panel>
      )}
    </>
  );
}

function SettingsPanel({ settings, registry, onSaved }: { settings: AssistantSettings; registry: ModelConfig[]; onSaved: () => void }) {
  const toast = useToast();
  const [model, setModel] = useState(settings.model ?? "");
  const [allowCloud, setAllowCloud] = useState(settings.allow_cloud);
  const [saving, setSaving] = useState(false);
  const chosen = registry.find((item) => item.id === model);
  const changed = model !== (settings.model ?? "") || allowCloud !== settings.allow_cloud;
  const save = async (event: FormEvent) => {
    event.preventDefault();
    setSaving(true);
    try {
      await api.assistantSettings({ model: model || null, allow_cloud: allowCloud });
      toast("Assistant settings saved.", "ok");
      onSaved();
    } catch (failure) {
      toast(errorMessage(failure), "err");
    } finally {
      setSaving(false);
    }
  };
  return (
    <Panel title="Assistant model">
      <form className="form-grid" onSubmit={save}>
        <label className="field">
          <span>Model</span>
          <select value={model} onChange={(event) => setModel(event.target.value)}>
            <option value="">None</option>
            {registry.map((item) => (
              <option key={item.id} value={item.id}>
                {txt(item.name)} ({txt(item.model)}, {item.cloud ? "cloud" : "local"})
              </option>
            ))}
          </select>
        </label>
        <label className="check">
          <input type="checkbox" checked={allowCloud} onChange={(event) => setAllowCloud(event.target.checked)} />
          <span>Allow cloud models. A cloud assistant still cannot read a case that keeps its models local.</span>
        </label>
        <div className="form-actions">
          <button type="submit" disabled={saving || !changed || (Boolean(chosen?.cloud) && !allowCloud)}>
            {saving ? "Saving…" : "Save"}
          </button>
        </div>
      </form>
      {registry.length === 0 && (
        <p className="muted small">
          No models are registered. <a href="#/models">Add one on the Models page</a>.
        </p>
      )}
    </Panel>
  );
}

function MessageRow({ message }: { message: Exclude<AssistantMessage, AssistantAction> }) {
  const caseLink = message.case ? caseHref(message.case) : null;
  if (message.role === "user") {
    return (
      <li className="msg msg-user">
        <div className="msg-meta">
          <span className="msg-who">{txt(message.operator) || "Operator"}</span>
          <Time utc={message.utc} relative />
        </div>
        <p className="msg-text">{txt(message.text)}</p>
      </li>
    );
  }
  if (message.role === "tool") {
    const decision = txt(message.decision);
    const tone = decision === "intercepted" || decision === "refused" ? " msg-intercepted" : decision === "failed" ? " msg-failed" : "";
    return (
      <li className={`msg msg-tool${tone}`}>
        <div className="msg-meta">
          <span className="msg-who">{message.tool === "propose_action" ? "Card" : "Forge read"}</span>
          {message.tool && <code>{txt(message.tool)}</code>}
          {decision && <DecisionChip decision={decision === "refused" ? "intercepted" : decision} />}
          {caseLink && (
            <a href={caseLink}>
              <code>{txt(message.case)}</code>
            </a>
          )}
          <Time utc={message.utc} relative />
        </div>
        <p className="msg-text">{txt(message.text)}</p>
      </li>
    );
  }
  const grants = list(message.grants).length;
  return (
    <li className="msg msg-assistant">
      <div className="msg-meta">
        <span className="msg-who">{message.wrapup ? "Assistant wrap-up" : "Assistant"}</span>
        {message.model && <code>{txt(message.model)}</code>}
        <Time utc={message.utc} relative />
        {grants > 0 && (
          <span className="muted small" title="This text may quote these excerpts. It is replayed to a model only while every one of these grants is active for that model's audience.">
            drew on {grants} excerpt grant{grants === 1 ? "" : "s"}
          </span>
        )}
      </div>
      {message.error ? (
        <p className="msg-reason">
          <strong>The assistant failed:</strong> {txt(message.error)}
        </p>
      ) : (
        <p className="msg-text">{txt(message.text)}</p>
      )}
    </li>
  );
}

function fieldValue(name: string, value: unknown) {
  if (Array.isArray(value)) {
    return value.map((item) => (
      <code key={txt(item)} title={txt(item)} className="spaced">
        {name === "artifacts" ? short(item, 16) : txt(item)}
      </code>
    ));
  }
  if (name === "case") {
    const href = caseHref(value);
    return href ? (
      <a href={href}>
        <code>{txt(value)}</code>
      </a>
    ) : (
      <code>{txt(value)}</code>
    );
  }
  return MODEL_TEXT.has(name) ? <span>{txt(value)}</span> : <code>{txt(value)}</code>;
}

function ActionCard({ card, onDecided }: { card: AssistantAction; onDecided: () => void }) {
  const toast = useToast();
  const [working, setWorking] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [source, setSource] = useState("");
  const [completeness, setCompleteness] = useState<Completeness>("complete");
  const open = card.state === "proposed";
  const admit = card.action === "admit_artifact";
  const params = isRecord(card.params) ? card.params : {};
  const grants = list(card.grants).length;
  const modelText = Object.keys(params).some((name) => MODEL_TEXT.has(name));

  const decide = async (decision: "confirm" | "dismiss") => {
    let task: string | undefined;
    setWorking(true);
    try {
      if (decision === "confirm" && admit) {
        const label = source.trim();
        if (!file) throw new Error("Choose the file to admit first.");
        const fresh = list<AssistantMessage>((await api.assistant()).messages).find((item) => item.role === "action" && item.id === card.id);
        if (!fresh || (fresh as AssistantAction).state !== "proposed") throw new Error("This card was already decided.");
        if (!SOURCE_LABEL.test(label)) {
          throw new Error("The source label must start with a letter or digit and use only letters, digits, spaces and _ . / ( ) , -.");
        }
        task = (await api.uploadArtifact(txt(card.case), file, label, completeness)).task.id;
      }
      const row = await api.decideAction(card.id, decision, task);
      toast(row.state === "failed" ? txt(row.error) || "The Forge refused the action." : `${txt(card.label) || card.action}: ${row.state}.`,
        row.state === "failed" ? "err" : "ok");
      onDecided();
    } catch (failure) {
      toast(errorMessage(failure), "err");
    } finally {
      setWorking(false);
    }
  };

  return (
    <li className="msg msg-action">
      <div className="msg-meta">
        <span className="msg-who">Proposed action</span>
        <code>{txt(card.action)}</code>
        <Badge tone={STATE_TONE[card.state] ?? "muted"}>{txt(card.state)}</Badge>
        <Time utc={card.utc} relative />
      </div>
      <p className="msg-text">
        <strong>{txt(card.label) || txt(card.action)}</strong>
      </p>
      <dl className="action-fields">
        {FIELDS.filter(([name]) => params[name] !== undefined && params[name] !== null).map(([name, label]) => (
          <div key={name}>
            <dt>{label}</dt>
            <dd>{fieldValue(name, params[name])}</dd>
          </div>
        ))}
      </dl>
      <Preview card={card} />
      <p className="small">
        <span className="muted">Model's reason (untrusted):</span> {txt(card.why)}
      </p>
      {open && modelText && (
        <p className="muted small">The model wrote this text. Confirming makes it your text in the case, so read it first.</p>
      )}
      {open && grants > 0 && (
        <Note tone="warn">
          This card may quote excerpts released under {grants} grant{grants === 1 ? "" : "s"}. Confirmed text becomes readable to every model in the case.
        </Note>
      )}
      {open && card.action === "record_candidate" && card.case && (
        <p className="muted small">
          Confirm records the proposal's stored claim. To edit it first, record it from the{" "}
          <a href={caseHref(card.case, "investigation") ?? "#/cases"}>case's Investigation tab</a> instead.
        </p>
      )}
      {open && admit && (
        <div className="form-grid">
          <label className="field">
            <span>File</span>
            <input type="file" onChange={(event) => setFile(event.target.files?.[0] ?? null)} />
          </label>
          <label className="field">
            <span>Source label</span>
            <input value={source} maxLength={160} onChange={(event) => setSource(event.target.value)} placeholder="Operator handoff" />
          </label>
          <label className="field">
            <span>Completeness</span>
            <select value={completeness} onChange={(event) => setCompleteness(event.target.value as Completeness)}>
              {COMPLETENESS.map((value) => (
                <option key={value}>{value}</option>
              ))}
            </select>
          </label>
        </div>
      )}
      {open && (
        <div className="form-actions">
          <button type="button" className="btn-small" disabled={working} onClick={() => void decide("confirm")}>
            {working ? "Working…" : admit ? "Upload and confirm" : "Confirm"}
          </button>
          <button type="button" className="btn-secondary btn-small" disabled={working} onClick={() => void decide("dismiss")}>
            Dismiss
          </button>
        </div>
      )}
      {card.state === "running" && <p className="muted small">Running. The card updates when the Forge finishes.</p>}
      {card.state === "failed" && (
        <p className="msg-reason">
          <strong>The Forge refused it:</strong> {txt(card.error)}
        </p>
      )}
      {card.state === "confirmed" && (
        <p className="small">
          Confirmed by {txt(card.decided_by)} <Time utc={card.decided_utc} relative />
          {card.task && (
            <>
              {" "}
              · task <a href="#/tasks"><code>{short(card.task, 12)}</code></a>
            </>
          )}
          {isRecord(card.result) && typeof card.result.id === "string" && (
            <>
              {" "}
              · <code>{txt(card.result.id)}</code>
            </>
          )}
        </p>
      )}
      {card.state === "dismissed" && (
        <p className="muted small">
          Dismissed by {txt(card.decided_by)} <Time utc={card.decided_utc} relative />
        </p>
      )}
    </li>
  );
}

/** What Confirm will do, as the Forge read it when the card was proposed. Confirm refuses if it has changed since. */
function Preview({ card }: { card: AssistantAction }) {
  const preview = isRecord(card.preview) ? card.preview : null;
  if (!preview) return null;
  if (card.action === "set_case_model") {
    const tools = list<string>(preview.tools);
    return (
      <p className="small">
        <strong>After Confirm:</strong> role <code>{txt(preview.role)}</code>, {tools.length} tool{tools.length === 1 ? "" : "s"}
        {tools.length > 0 && ": "}
        {tools.map((name) => (
          <code key={name} className="spaced">
            {name}
          </code>
        ))}
        . It keeps the case's cloud permission and only the current tools that role allows.
      </p>
    );
  }
  if (card.action === "link_cases") {
    return (
      <p className="small">
        <strong>Links now:</strong> {list<string>(preview.links_before).map(txt).join(", ") || "none"}.{" "}
        <strong>After Confirm:</strong> {list<string>(preview.links_after).map(txt).join(", ")}.
      </p>
    );
  }
  return (
    <div className="small stack-sm">
      <p>
        <strong>Proposed finding</strong> <span className="muted">(model text, untrusted)</span>: {txt(preview.claim)}
      </p>
      <p className="muted">
        {txt(preview.kind)} · {txt(preview.confidence)} confidence · reference check {txt(preview.check) || "not run"}
        {card.action === "record_candidate" && " · Confirm records exactly this claim."}
      </p>
    </div>
  );
}
