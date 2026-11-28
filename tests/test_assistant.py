import datetime as dt
import json
import os
import unittest
from unittest.mock import patch

from re_harness import accounts, assistant, forge, investigation, models, runtime
from re_harness.case import atomic_json
from tests.forge_support import ForgeServer, ScriptedAdapter
from tests.test_forge_api import ledger

GRANT = "f" * 32


def call(tool, **arguments):
    return {"id": None, "name": tool, "arguments": arguments}


def data(text):
    """The JSON inside one enveloped tool result."""
    return json.loads(text.split("\n")[1])


@unittest.skipUnless(os.name == "posix", "Forge uses Linux Unix sockets")
class AssistantTests(ForgeServer, unittest.TestCase):
    def setUp(self):
        self.start_forge()
        self.api("POST", "models", {"id": "lab", "name": "Lab", "provider": "ollama",
                                    "base_url": "http://127.0.0.1:11434", "model": "qwen3:32b"})
        for patcher in (patch.dict(models.ADAPTERS, {"ollama": ScriptedAdapter, "openai": ScriptedAdapter}),
                        patch.object(forge, "case_ledger", return_value=ledger(self.digest))):
            patcher.start()
            self.addCleanup(patcher.stop)

    def turn(self, script, message="What is waiting on me?", headers=None):
        ScriptedAdapter.script = script
        status, accepted = self.api("POST", "assistant", {"message": message}, headers=headers)
        self.assertEqual(status, 202, accepted)
        self.assertEqual(self.wait(accepted["task"])["state"], "succeeded")
        return self.api("GET", "assistant", headers=headers)[1]["messages"]

    def ready(self):
        self.assertEqual(self.api("PUT", "assistant/settings", {"model": "lab", "allow_cloud": False})[0], 200)

    def case_audit(self, case="review"):
        path = runtime.case_path(self.state, case) / "audit.jsonl"
        return [json.loads(line) for line in path.read_text(encoding="ascii").splitlines()] if path.exists() else []

    def propose(self, **arguments):
        messages = self.turn([("", [call("propose_action", **arguments)]), ("Card is up.", [])])
        return next(row for row in reversed(messages) if row["role"] == "action")

    def test_settings_pick_a_registered_model(self):
        self.assertEqual(self.api("POST", "assistant", {"message": "hi"})[1]["error"], "no_model")
        self.assertEqual(self.api("PUT", "assistant/settings", {"model": "ghost", "allow_cloud": False})[0], 400)
        self.assertEqual(self.api("PUT", "assistant/settings", {"model": "lab", "allow_cloud": "no"})[0], 400)
        self.ready()
        self.assertEqual(self.api("GET", "assistant")[1]["settings"], {"model": "lab", "allow_cloud": False})
        self.assertEqual(self.api("DELETE", "models/lab")[1]["error"], "model_in_use")

    def test_a_turn_reads_the_forge_and_proposes_without_running_anything(self):
        self.ready()
        messages = self.turn([
            ("", [call("forge_status"), call("case_investigation", case="review")]),
            ("", [call("propose_action", action="add_question", case="review", text="Does it persist?",
                       outcome="A Run key write shown by capa", why="The operator asked about persistence.")]),
            ("I proposed a question.", []),
        ])
        self.assertEqual([row["role"] for row in messages], ["user", "tool", "tool", "tool", "action", "assistant"])
        card = messages[4]
        self.assertEqual((card["action"], card["case"], card["state"]), ("add_question", "review", "proposed"))
        self.assertEqual(card["params"]["text"], "Does it persist?")
        self.assertEqual(investigation.load(self.state, "review")["questions"], [])
        status_reply = ScriptedAdapter.last.seen[1][1][0]
        self.assertIn("UNTRUSTED_TOOL_OUTPUT", status_reply)
        self.assertIn('"review"', status_reply)
        self.assertNotIn("offscope", status_reply)  # outside the Forge's visible cases
        self.assertIn("assistant_read", [event["decision"] for event in self.case_audit()])
        self.assertIn("forge_status", ScriptedAdapter.last.system + json.dumps([t[0] for t in ScriptedAdapter.last.tools]))

    def test_confirm_runs_the_card_through_its_route_as_the_operator(self):
        self.ready()
        card = self.propose(action="add_question", case="review", text="Does it persist?", outcome="A Run key write",
                            why="Persistence question.")
        status, row = self.api("POST", f"assistant/actions/{card['id']}", {"decision": "confirm"})
        self.assertEqual(status, 200)
        self.assertEqual((row["state"], row["decided_by"], row["result"]["id"]), ("confirmed", "analyst", "Q1"))
        question = investigation.load(self.state, "review")["questions"][0]
        self.assertEqual((question["text"], question["created_by"]), ("Does it persist?", "analyst"))
        self.assertEqual(self.api("POST", f"assistant/actions/{card['id']}", {"decision": "confirm"})[1]["error"],
                         "action_already_decided")
        decisions = [event["decision"] for event in self.case_audit()]
        self.assertIn("assistant_action_confirmed", decisions)
        # The model hears about its card on the next turn, from the Forge and not as the operator.
        self.turn([("Noted.", [])], message="Thanks")
        notes = [text for kind, text in ScriptedAdapter.last.seen if kind == "user" and assistant.NOTE in text]
        self.assertTrue(notes and "confirmed" in notes[0] and card["id"] in notes[0])

    def test_a_refused_route_fails_the_card_and_a_dismissed_card_never_runs(self):
        self.ready()
        card = self.propose(action="add_question", case="review", text="Is it packed?", outcome="High entropy",
                            artifacts=["b" * 64], why="Packing question.")
        row = self.api("POST", f"assistant/actions/{card['id']}", {"decision": "confirm"})[1]
        self.assertEqual(row["state"], "failed")
        self.assertIn("admitted", row["error"])
        card = self.propose(action="pause_case", case="review", why="Stop work for now.")
        self.assertEqual(self.api("POST", f"assistant/actions/{card['id']}", {"decision": "dismiss"})[1]["state"],
                         "dismissed")
        self.assertFalse(runtime.load_case(self.state, "review")[1]["paused"])
        self.assertEqual(self.api("POST", f"assistant/actions/{card['id']}", {"decision": "confirm"})[0], 409)
        self.assertEqual(self.api("POST", f"assistant/actions/{'0' * 32}", {"decision": "confirm"})[0], 404)
        self.assertEqual(self.api("POST", f"assistant/actions/{card['id']}", {"decision": "maybe"})[0], 400)

    def test_an_admit_card_needs_the_operator_s_own_upload(self):
        self.ready()
        card = self.propose(action="admit_artifact", case="review", why="The operator has the dropper.")
        self.assertEqual(self.api("POST", f"assistant/actions/{card['id']}", {"decision": "confirm"})[1]["error"],
                         "unknown_task")
        self.assertEqual(assistant.find_action(self.state, "analyst", card["id"])["state"], "proposed")
        upload = self.app.tasks.submit("ingest", "review", "Ingest upload into review", "analyst", lambda: {})
        row = self.api("POST", f"assistant/actions/{card['id']}", {"decision": "confirm", "task": upload["id"]})[1]
        self.assertEqual((row["state"], row["task"]), ("confirmed", upload["id"]))

    def test_cards_belong_to_the_operator_who_got_them(self):
        self.ready()
        card = self.propose(action="pause_case", case="review", why="Pause it.")
        code = accounts.issue_setup(self.state, "second")
        epoch = accounts.complete_setup(self.state, "second", code, "another horse battery")
        token = accounts.issue_session(self.state, "second", epoch)
        other = {"Cookie": "prometheus_session=" + token, "Origin": self.origin}
        self.assertEqual(self.api("POST", f"assistant/actions/{card['id']}", {"decision": "confirm"}, headers=other)[0],
                         404)
        self.assertEqual(self.api("GET", "assistant", headers={"Cookie": other["Cookie"]})[1]["messages"], [])

    def test_proposals_are_checked_before_a_card_is_shown(self):
        self.ready()
        refused = {
            "missing_fields:text,outcome": {"action": "add_question", "case": "review", "why": "x"},
            "unknown_case": {"action": "pause_case", "case": "offscope", "why": "x"},
            "case_exists": {"action": "create_case", "case": "review", "title": "Again", "why": "x"},
            "unknown_model": {"action": "set_case_model", "case": "review", "model": "ghost", "why": "x"},
            "invalid_action": {"action": "grant_excerpt", "case": "review", "why": "x"},
            "invalid_field:artifacts": {"action": "add_question", "case": "review", "text": "q", "outcome": "o",
                                        "artifacts": ["nope"], "why": "x"},
            "missing_why": {"action": "pause_case", "case": "review"},
        }
        for reason, arguments in refused.items():
            with self.subTest(reason=reason):
                messages = self.turn([("", [call("propose_action", **arguments)]), ("ok", [])])
                self.assertEqual(messages[-2]["reason"], reason)
                self.assertNotIn("action", [row["role"] for row in messages[-3:]])
                self.assertIn("guidance", ScriptedAdapter.last.seen[-1][1][0])
        self.assertNotIn("grant", " ".join(assistant.ACTIONS))

    def test_case_text_follows_the_excerpt_rule(self):
        self.ready()
        data = investigation.empty()
        data["candidates"].append({"id": "C1", "state": "proposed", "claim": "Decodes key 0x41 at 0x401000",
                                   "kind": "observed", "artifacts": [self.digest], "check": {"result": "passed"},
                                   "author": "model", "audience": "local", "grants": [GRANT]})
        investigation.save(self.state, "review", data)
        self.turn([("", [call("case_investigation", case="review")]), ("ok", [])])
        self.assertIn(investigation.WITHHELD, ScriptedAdapter.last.seen[-1][1][0])
        folder = runtime.case_path(self.state, "review")
        record = json.loads((folder / "scope.json").read_text(encoding="ascii"))
        expires = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=30)).isoformat()
        record["grants"] = [{"id": GRANT, "tool": "artifact_strings", "audience": "local", "expires_utc": expires,
                             "arguments": {"artifact": self.digest}}]
        atomic_json(folder / "scope.json", record)
        messages = self.turn([("", [call("case_investigation", case="review")]), ("It decodes a key.", [])])
        self.assertIn("Decodes key 0x41", ScriptedAdapter.last.seen[-1][1][0])
        self.assertEqual(messages[-1]["grants"], [GRANT])

    def test_a_cloud_assistant_cannot_read_a_case_that_keeps_models_local(self):
        self.api("POST", "models", {"id": "cloud", "name": "Cloud", "provider": "openai",
                                    "base_url": "https://api.example.com/v1", "model": "big"})
        self.assertEqual(self.api("PUT", "assistant/settings", {"model": "cloud", "allow_cloud": False})[0], 409)
        self.assertEqual(self.api("PUT", "assistant/settings", {"model": "cloud", "allow_cloud": True})[0], 200)
        messages = self.turn([("", [call("forge_status"), call("case_detail", case="review")]), ("ok", [])])
        cases = data(ScriptedAdapter.last.seen[-1][1][0])["cases"]
        self.assertEqual({row["id"] for row in cases}, {"review", "frozen"})
        self.assertTrue(all(row.get("cloud_blocked") and "title" not in row for row in cases))
        self.assertEqual(messages[-2]["reason"], "case_disallows_cloud")

    def test_docs_and_models_are_readable_and_keys_never_shown(self):
        self.ready()
        self.api("PUT", "models/lab", {"name": "Lab", "provider": "ollama", "base_url": "http://127.0.0.1:11434",
                                       "model": "qwen3:32b", "api_key": "sk-local-test"})
        self.turn([("", [call("read_doc"), call("read_doc", name="docs/ASSISTANT.md"), call("list_models")]),
                   ("ok", [])])
        listing, document, registry = ScriptedAdapter.last.seen[-1][1]
        self.assertIn("agents/assistant/AGENTS.md", listing)
        self.assertIn("Forge assistant", document)
        self.assertNotIn("sk-local-test", registry)
        self.assertIn('"lab"', registry)

    def test_every_card_maps_to_an_api_route(self):
        api = self.app.api
        settings = {"role": "evidence", "tools": ["artifact_summary"], "allow_cloud": False}
        values = {"case": "review", "title": "T", "model": "lab", "text": "t", "outcome": "o", "question": "Q1",
                  "state": "closed", "operation": "pause", "message": "m", "candidate": "C1", "cases": ["frozen"],
                  "task": "a" * 32}
        for kind, (required, optional, _) in assistant.ACTIONS.items():
            if kind == "admit_artifact":
                continue
            with self.subTest(kind=kind):
                method, path, _ = assistant.route({"action": kind, "params": {name: values[name]
                                                                              for name in required}}, settings)
                parts = [part for part in path.split("/") if part]
                key = (method, tuple("{}" if i in api.variable_positions(parts) else part
                                     for i, part in enumerate(parts)))
                self.assertIn(key, api.routes())


if __name__ == "__main__":
    unittest.main()
