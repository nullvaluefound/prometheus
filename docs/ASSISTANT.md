# The Forge assistant

The Forge assistant is one conversation per operator, on the Forge's **Assistant** page, for running the whole lifecycle: cases, artifacts, questions, investigations, proposed findings, reports and tasks. It answers questions from what the Forge shows it, and it proposes changes as cards. Only the operator's **Confirm** runs a card.

It does not analyse samples. A case's own model does that, in the case chat or the case investigation, through the broker and that case's role and allowlist. The assistant can ask the case model a question (`ask_case_model`) and read the reply (`case_chat`).

## Settings

The assistant has its own model setting, on its page: one model from the Models registry, and whether cloud models are allowed. A cloud assistant cannot read or act on a case that keeps its models local, because that case's **Allow cloud models** is off. `forge_status` lists such a case by id and status only, marked `cloud_blocked`.

## What it reads

Every read is audited in the assistant's audit log (`<state>/forge/assistant/audit.jsonl`), and a read of a case is also audited in that case's audit log as `assistant_read`.

| Tool | Shows |
| --- | --- |
| `forge_status` | Visible cases with status, model and counts; everything waiting on the operator; the task queue |
| `case_detail` | Title, status, model settings, admitted artifacts (SHA-256, size, provenance), recorded findings, active grants, pending grant requests (without their model-written reasons) |
| `case_investigation` | Run state, open and proposed questions, plan, leads and proposed findings with their check results |
| `lead_detail` | One lead and its observations |
| `case_outcome` | The case's outcome card |
| `case_chat` | The last messages of the case chat |
| `list_tasks` | Recent tasks with kind, case, state and error, but not their results |
| `read_report` | A finished report task's Markdown, paged |
| `read_doc` | This repository's README, AGENTS files, docs, role files and skills, paged |
| `list_models` | The model registry, without keys |

The excerpt rule applies to every read exactly as in a case session. Text a model wrote under excerpt grants is shown only while every one of those grants is active for the assistant's audience (`local` or `mcp`), and the assistant's answers and cards are stamped with the grants of what they may quote. A replayed answer whose grants lapsed is withheld from the model. Case results reach the model inside the untrusted-output envelope.

## What it proposes

`propose_action` stores a card; it runs nothing. Each card names one action, its fields and the model's one-sentence reason. The operator presses **Confirm** or **Dismiss**. Confirm runs the card through the Forge API's own route as that operator, so the route's validation, locks, task queue and audit apply exactly as from the browser. The card then shows the route's result or its refusal, and the model gets a Forge note about it on its next turn.

| Action | Route it runs |
| --- | --- |
| `create_case` | `POST cases` |
| `admit_artifact` | The operator picks the file on the card; it uploads through `POST cases/{id}/artifacts` |
| `set_case_model` | `PUT cases/{id}/settings`, keeping the case's cloud permission |
| `add_question`, `set_question_state` | `POST cases/{id}/questions`, `POST cases/{id}/questions/{q}/state` |
| `start_investigation`, `control_investigation`, `message_investigation` | `POST cases/{id}/investigation/{start,pause,resume,cancel,acknowledge,message}` |
| `pause_case`, `resume_case` | `POST cases/{id}/pause`, `POST cases/{id}/resume` |
| `review_candidate`, `record_candidate`, `reject_candidate` | `POST cases/{id}/candidates/{c}/{review,record,reject}`; record uses the stored claim |
| `generate_report` | `POST cases/{id}/report` |
| `link_cases` | `PUT cases/{id}/links` |
| `ask_case_model` | `POST cases/{id}/chat` |
| `cancel_task` | `POST tasks/{id}/cancel` |

Never proposable: excerpt grants and revocations, grant-request decisions, a case's cloud permission, the model registry, and closing a case. These stay on the case's Rules & grants tab, the Models page and the operator CLI.

A card's text was written by a model. Confirming a question, message or chat card makes that text the operator's in the case, so read it first. A card that may quote excerpts says how many grants it drew on.

## Limits

A turn has at most 8 model steps of up to 4 tool calls each, then one wrap-up step without tools, like a case chat turn. A turn can propose at most 6 cards. The conversation keeps its last 400 rows and replays the last 40 to the model. Assistant turns run on the Forge's task queue as `assistant` tasks.

The assistant's role file is [agents/assistant/AGENTS.md](../agents/assistant/AGENTS.md). Its API is in [FORGE_API.md](FORGE_API.md#assistant).
