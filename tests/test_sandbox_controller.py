"""The detonation sandbox controller (deploy/sandbox/prometheus-sandbox.py) against a fake Proxmox host."""

import base64
import hashlib
import importlib.util
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("prometheus_sandbox", ROOT / "deploy" / "sandbox" / "prometheus-sandbox.py")
controller = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(controller)

SNAPSHOT = {
    "agent": "1", "boot": "order=ide0", "cores": "4", "ide0": "example-storage:vm-9001-disk-1,size=256G",
    "ide2": "none,media=cdrom", "memory": "16384", "name": "example-sandbox", "onboot": "0",
    "efidisk0": "example-storage:vm-9001-disk-0,efitype=4m,size=4M", "tpmstate0": "example-storage:vm-9001-disk-2,size=4M,version=v2.0",
    "net0": "e1000=02:00:00:00:00:01,bridge=vmbr4090,firewall=0", "snaptime": "1764000000", "vmgenid": "aaaa",
}
EVTX = b"ElfFile\x00" + bytes(range(256)) * 40
DROPPED = b"prometheus-dryrun\r\n"
PPM = b"P6\n2 1\n255\n" + bytes([255, 0, 0, 0, 0, 255])


def text(values):
    return "".join(f"{key}: {value}\n" for key, value in values.items())


class FakeHost:
    def __init__(self):
        self.status = "stopped"
        self.snapshot = dict(SNAPSHOT)
        self.current = self.clean_current()
        self.calls = []
        self.rollback_breaks = False
        self.stop_fails_without_skiplock = False
        self.read_limit = None
        self.units_active = set()
        self.guest_files = {0: EVTX, 1: DROPPED}

    def clean_current(self):
        values = {key: value for key, value in self.snapshot.items() if key != "snaptime"}
        values.update(parent="clean-test", vmgenid="bbbb")
        return values

    def __call__(self, command, input=None, timeout=120):
        self.calls.append(command)
        ok = lambda out=b"": subprocess.CompletedProcess(command, 0, out, b"")
        if command[0] == "ip":
            return ok(b'[{"ifname": "vmbr4090", "addr_info": []}]')
        if command[0] == "genisoimage":
            Path(command[command.index("-o") + 1]).write_bytes(b"iso")
            return ok()
        if command[0] == "systemctl":
            if command[1] == "is-active":
                return subprocess.CompletedProcess(command, 0 if command[-1] in self.units_active else 3, b"", b"")
            self.units_active.discard(command[-1])
            return ok()
        if command[0] == "systemd-run":
            return ok()
        assert command[0] == "qm", command
        verb = command[1]
        if verb == "status":
            qmp = {"paused": "paused"}.get(self.status, self.status)
            status = "running" if self.status == "paused" else self.status
            return ok(f"ballooninfo:\n\tactual: 1\nstatus: {status}\nqmpstatus: {qmp}\n".encode())
        if verb == "config":
            return ok(text(self.snapshot if "--snapshot" in command else self.current).encode())
        if verb == "stop":
            if self.stop_fails_without_skiplock and "--skiplock" not in command:
                return subprocess.CompletedProcess(command, 2, b"", b"VM is locked (backup)")
            self.status = "stopped"
            return ok()
        if verb == "suspend":
            self.status = "paused"
            return ok()
        if verb == "rollback":
            self.current = self.clean_current()
            if self.rollback_breaks:
                self.current["usb0"] = "host=1234:5678"
            return ok()
        if verb == "set":
            args = command[3:]
            for key, value in zip(args[::2], args[1::2]):
                if key != "--skiplock":
                    self.current[key.lstrip("-")] = value
            return ok()
        if verb == "start":
            self.status = "running"
            return ok()
        if verb == "monitor":
            words = input.decode().split()
            if words[0] == "screendump":
                Path(words[1]).write_bytes(PPM)
            return ok()
        if verb == "guest":
            return ok(json.dumps({"exited": 1, "exitcode": 0, "out-data": self.guest(command)}).encode())
        raise AssertionError(command)

    def guest(self, command):
        verb, numbers = command[command.index(controller.COLLECTOR) + 1], command[command.index(controller.COLLECTOR) + 2:]
        if verb == "ready":
            return json.dumps({"ok": True, "session": True, "sysmon": "Running"})
        if verb == "harvest":
            items = [{"n": n, "kind": kind, "size": len(self.guest_files[n]),
                      "sha256": hashlib.sha256(self.guest_files[n]).hexdigest(), "guest_path": path, "creator": "",
                      "in_tree": n == 1} for n, kind, path in ((0, "sysmon_evtx", "Microsoft-Windows-Sysmon/Operational"),
                                                               (1, "dropped_file", "C:\\Users\\morgan\\x.txt\x07"))]
            items.append(dict(items[1], kind="deleted_file"))
            items.append({"n": 999, "kind": "dropped_file", "size": 1, "sha256": "0" * 64})
            items.append({"n": 3, "kind": "executable", "size": 1, "sha256": "0" * 64})
            return json.dumps({"ok": True, "items": items, "counts": {"registry": 4, "dns": 2, "bogus": 9},
                               "tree_counts": {"registry": 1, "dns": 1, "file_creates": 1}, "truncated": False})
        if verb == "read":
            n, offset, count = (int(value) for value in numbers)
            count = min(count, self.read_limit or count)
            return base64.b64encode(self.guest_files[n][offset:offset + count]).decode()
        raise AssertionError(verb)

    def index(self, *prefix):
        for position, command in enumerate(self.calls):
            if tuple(command[:len(prefix)]) == prefix:
                return position
        return -1

    def count(self, *prefix):
        return sum(1 for command in self.calls if tuple(command[:len(prefix)]) == prefix)


class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.saved = {name: getattr(controller, name) for name in ("STATE", "LOG", "CONFIG", "SYS_NET", "PROC_NET",
                                                                    "PVE_NODES", "RUN", "CLOCK", "SLEEP")}
        self.addCleanup(lambda: [setattr(controller, name, value) for name, value in self.saved.items()])
        controller.STATE = str(self.dir / "state")
        controller.LOG = str(self.dir / "controller.log")
        controller.SYS_NET = str(self.dir / "sys")
        controller.PROC_NET = str(self.dir / "proc")
        controller.PVE_NODES = str(self.dir / "nodes")
        (self.dir / "sys" / "vmbr4090" / "bridge").mkdir(parents=True)
        (self.dir / "sys" / "vmbr4090" / "brif").mkdir()
        (self.dir / "proc" / "ipv6" / "conf" / "vmbr4090").mkdir(parents=True)
        (self.dir / "proc" / "ipv6" / "conf" / "vmbr4090" / "disable_ipv6").write_text("1\n")
        (self.dir / "nodes" / "example-node" / "qemu-server").mkdir(parents=True)
        (self.dir / "nodes" / "example-node" / "lxc").mkdir()
        (self.dir / "nodes" / "example-node" / "qemu-server" / "9002.conf").write_text("net0: virtio=AA,bridge=vmbr4091\n")
        (self.dir / "nodes" / "example-node" / "qemu-server" / "9001.conf").write_text("net0: e1000=BB,bridge=vmbr4090\n")
        self.host = FakeHost()
        controller.RUN = self.host
        self.now = [1_800_000_000.0]
        controller.CLOCK = lambda: self.now[0]
        controller.SLEEP = lambda seconds: None
        self.config = {"limits": dict(controller.LIMITS), "raw": {}, "sandboxes": {"example-win10": {
            "id": "example-win10", "vmid": 9001, "bridge": "vmbr4090", "cdrom": "ide2", "disk": "ide0",
            "snapshot": "clean-test", "config_digest": controller.config_digest(SNAPSHOT), "snaptime": "1764000000"}}}
        self.sandbox = self.config["sandboxes"]["example-win10"]

    def request(self, sample=b"@echo off\r\necho hi > %TEMP%\\x.txt\r\n", **fields):
        body = {"verb": "start", "run": "case1-D1", "sha256": hashlib.sha256(sample).hexdigest(), "size": len(sample),
                "name": "dryrun.cmd", "run_as": "script", "network": "none", "minutes": 2}
        body.update(fields)
        return body, json.dumps(body).encode() + b"\n" + sample

    def source(self, raw):
        return controller.Input(io.BytesIO(raw), 60)

    def start(self, **fields):
        body, raw = self.request(**fields)
        source = self.source(raw)
        controller.read_request(source)
        return controller.start(self.config, self.sandbox, body, source)

    def problems(self, **changes):
        return "; ".join(controller.config_problems(dict(SNAPSHOT, **changes), self.sandbox))

    def test_the_digest_ignores_what_a_rollback_or_snapshot_changes(self):
        moved = dict(SNAPSHOT, snaptime="1", vmgenid="new", parent="clean-test", description="note")
        self.assertEqual(controller.config_digest(SNAPSHOT), controller.config_digest(moved))
        self.assertNotEqual(controller.config_digest(SNAPSHOT), controller.config_digest(dict(SNAPSHOT, cores="8")))

    def test_config_lines_are_read_strictly(self):
        values = controller.parse_config("amd-sev: type=std\ndescription: one\ntwo\nname: x\n")
        self.assertEqual(values["amd-sev"], "type=std")
        self.assertEqual(values["description"], "one\ntwo")
        with self.assertRaises(controller.Refused):
            controller.parse_config("name: x\n\tnested: 1\n")

    def test_config_checks_are_an_allow_list(self):
        self.assertEqual(controller.config_problems(SNAPSHOT, self.sandbox), [])
        cases = {
            "expected exactly one NIC": {"net1": "virtio=AA,bridge=vmbr4091"},
            "usb0 is attached": {"usb0": "host=1:2"},
            "ide2 has media inserted": {"ide2": "local:iso/x.iso,media=cdrom"},
            "guest agent is not enabled": {"agent": "0"},
            "firewall=1": {"net0": "e1000=AA,bridge=vmbr4090,firewall=1"},
            "scsi1 is an extra disk": {"scsi1": "/dev/sdb"},
            "ide0 is not this VM's own disk": {"ide0": "example-storage:vm-9002-disk-0,size=48G"},
            "efidisk0 is not this VM's own volume": {"efidisk0": "example-storage:vm-103-disk-0,size=4M"},
            "not std, cirrus or vmware": {"vga": "virtio-gl"},
            "amd-sev is not an allowed setting": {"amd-sev": "type=std"},
            "rng0 is not an allowed setting": {"rng0": "source=/dev/urandom"},
        }
        for expected, change in cases.items():
            with self.subTest(expected=expected):
                self.assertIn(expected, self.problems(**change))
        renamed = {key: value for key, value in SNAPSHOT.items() if key != "net0"}
        renamed["net1"] = SNAPSHOT["net0"]
        self.assertIn("expected exactly one NIC, net0", "; ".join(controller.config_problems(renamed, self.sandbox)))
        live = dict(SNAPSHOT, ide2="/var/lib/prometheus-sandbox/runs/x/sample.iso,media=cdrom")
        self.assertEqual(controller.config_problems(live, self.sandbox, clean_state=False), [])

    def test_the_bridge_check_refuses_an_uplink_an_address_or_another_guest(self):
        self.assertEqual(controller.bridge_problems(self.sandbox), [])
        (self.dir / "sys" / "vmbr4090" / "brif" / "tap9001i0").mkdir()
        self.assertEqual(controller.bridge_problems(self.sandbox), [])
        (self.dir / "sys" / "vmbr4090" / "brif" / "eth-example").mkdir()
        (self.dir / "sys" / "vmbr4090" / "upper_vmbr4090.10").mkdir()
        (self.dir / "nodes" / "example-node" / "qemu-server" / "9003.conf").write_text("net1: virtio=CC,bridge=vmbr4090,firewall=0\n")
        (self.dir / "nodes" / "example-node" / "lxc" / "9004.conf").write_text("lxc.net.0.link = vmbr4090\n")
        (self.dir / "proc" / "ipv6" / "conf" / "vmbr4090" / "disable_ipv6").write_text("0\n")
        problems = "; ".join(controller.bridge_problems(self.sandbox))
        for expected in ("other ports: eth-example", "stacked on it: vmbr4090.10", "9003.conf also uses vmbr4090",
                         "lxc/9004.conf also uses vmbr4090", "IPv6 is enabled"):
            self.assertIn(expected, problems)
        original = controller.RUN
        controller.RUN = lambda command, **kw: subprocess.CompletedProcess(
            command, 0, b'[{"addr_info": [{"local": "192.0.2.1"}]}]', b"") if command[0] == "ip" else original(command, **kw)
        self.assertIn("host address", "; ".join(controller.bridge_problems(self.sandbox)))

    def test_start_requests_are_checked_field_by_field(self):
        limits = controller.LIMITS
        good, _ = self.request()
        self.assertEqual(controller.validate_start(good, limits)["run_as"], "script")
        cases = [
            ({"name": "dryrun.exe"}, "a script needs"),
            ({"export": "DllMain"}, "export is only for a dll"),
            ({"run_as": "dll", "name": "x.dll", "export": "Run;calc"}, "export"),
            ({"network": "simulated"}, "network"),
            ({"minutes": 16}, "minutes"),
            ({"minutes": True}, "minutes"),
            ({"size": 0}, "size"),
            ({"sha256": "A" * 64}, "sha256"),
            ({"name": "..\\evil.cmd"}, "name"),
            ({"run": "../x"}, "run"),
        ]
        for change, detail in cases:
            with self.subTest(change=change), self.assertRaises(controller.Refused) as raised:
                controller.validate_start(dict(good, **change), limits)
            self.assertIn(detail, raised.exception.detail + raised.exception.code)
        dll = controller.validate_start(dict(good, run_as="dll", name="x.dll", export="#1"), limits)
        self.assertEqual(dll["export"], "#1")

    def test_the_request_line_is_bounded_and_strict(self):
        for line in (b"[]\n", b'{"verb": "shell"}\n', b'{"verb": "status", "cmd": "id"}\n', b'{"verb": "clear"}\n',
                     b'{"verb": "status", "x": "' + b"a" * controller.MAX_REQUEST + b'"}\n'):
            with self.subTest(line=line[:30]), self.assertRaises(controller.Refused):
                controller.read_request(self.source(line))

    def test_start_takes_exactly_the_sample_and_builds_its_media(self):
        result = self.start()
        self.assertTrue(result["ok"])
        self.assertEqual(result["state"], "preparing")
        folder = Path(controller.run_dir("example-win10", "case1-D1"))
        job = json.loads((folder / "media" / "job.json").read_text())
        self.assertEqual(job["name"], "dryrun.cmd")
        self.assertEqual((folder / "sample.iso").read_bytes(), b"iso")
        self.assertEqual(controller.sandbox_state("example-win10")["current"], "case1-D1")
        self.assertGreater(self.host.index("systemd-run"), -1)
        with self.assertRaises(controller.Refused) as raised:
            self.start(run="case1-D2")
        self.assertEqual(raised.exception.code, "sandbox_busy")

    def test_start_refuses_extra_bytes_a_wrong_hash_a_dirty_box_or_a_repinned_snapshot(self):
        body, raw = self.request()
        source = self.source(raw + b"more")
        controller.read_request(source)
        with self.assertRaises(controller.Refused):
            controller.start(self.config, self.sandbox, body, source)
        with self.assertRaises(controller.Refused):
            self.start(run="r2", sha256="0" * 64)
        self.host.current["cores"] = "8"
        with self.assertRaises(controller.Refused) as raised:
            self.start(run="r3")
        self.assertEqual(raised.exception.code, "preflight_failed")
        self.assertIn("cores", raised.exception.detail)
        self.host.current = self.host.clean_current()
        self.host.snapshot["snaptime"] = "1764999999"
        with self.assertRaises(controller.Refused) as raised:
            self.start(run="r4")
        self.assertIn("not the one that was pinned", raised.exception.detail)

    def live_run(self, state="detonating"):
        self.start()
        record = controller.load_run("example-win10", "case1-D1")
        record.update(state=state, detonate_until=self.now[0] + 120)
        controller.save_run(record)
        self.host.status = "running"
        self.host.current["ide2"] = "/x/sample.iso,media=cdrom"

    def test_revert_harvests_then_stops_then_rolls_back_and_verifies(self):
        self.live_run()
        record = controller.revert(self.config, self.sandbox, "case1-D1")
        self.assertEqual(record["state"], "reverted")
        self.assertTrue(record["verified"])
        harvest = self.host.index("qm", "guest", "exec")
        self.assertLess(-1, harvest)
        self.assertLess(harvest, self.host.index("qm", "stop"))
        self.assertLess(self.host.index("qm", "stop"), self.host.index("qm", "rollback"))
        self.assertIsNone(controller.sandbox_state("example-win10")["current"])
        manifest = json.loads((Path(controller.run_dir("example-win10", "case1-D1")) / "harvest" / "guest-manifest.json").read_text())
        self.assertEqual([entry["kind"] for entry in manifest["files"]], ["sysmon_evtx", "dropped_file"])
        self.assertTrue(all(entry["consistent"] and entry["source"] == "guest_reported" for entry in manifest["files"]))
        self.assertEqual(manifest["files"][1]["guest_path"], "C:\\Users\\morgan\\x.txt?")
        self.assertEqual(manifest["counts"], {"registry": 4, "dns": 2})

    def test_a_guest_that_dribbles_bytes_cannot_stall_the_revert(self):
        self.live_run()
        self.host.read_limit = 1
        record = controller.revert(self.config, self.sandbox, "case1-D1")
        self.assertEqual(record["state"], "reverted")
        self.assertEqual(self.host.count("qm", "guest", "exec"), 3)
        self.assertTrue(record["harvest"]["partial"])

    def test_a_hold_cap_revert_skips_the_guest_harvest(self):
        self.live_run()
        record = controller.revert(self.config, self.sandbox, "case1-D1", reason="hold_cap")
        self.assertEqual(record["state"], "reverted")
        self.assertEqual(self.host.index("qm", "guest", "exec"), -1)

    def test_discard_skips_the_harvest_but_still_verifies(self):
        self.live_run()
        record = controller.revert(self.config, self.sandbox, "case1-D1", discard=True)
        self.assertEqual(record["state"], "reverted")
        self.assertEqual(self.host.index("qm", "guest", "exec"), -1)

    def test_reverting_another_run_touches_nothing(self):
        self.live_run()
        with self.assertRaises(controller.Refused):
            controller.revert(self.config, self.sandbox, "nope")
        old = dict(controller.load_run("example-win10", "case1-D1"), run="old-run", state="reverted")
        controller.save_run(old)
        self.assertEqual(controller.revert(self.config, self.sandbox, "old-run")["state"], "reverted")
        self.assertEqual(self.host.index("systemctl", "stop"), -1)
        self.assertEqual(controller.load_run("example-win10", "case1-D1")["state"], "detonating")

    def test_a_rollback_that_does_not_verify_quarantines_and_stays_off(self):
        self.live_run()
        self.host.rollback_breaks = True
        self.host.stop_fails_without_skiplock = True
        record = controller.revert(self.config, self.sandbox, "case1-D1")
        self.assertEqual(record["state"], "quarantined")
        self.assertFalse(record["verified"])
        self.assertIn("usb0", controller.sandbox_state("example-win10")["quarantine"]["reason"])
        self.assertIn("link_down=1", self.host.current["net0"])
        with self.assertRaises(controller.Refused) as raised:
            self.start(run="case1-D2")
        self.assertEqual(raised.exception.code, "sandbox_quarantined")
        self.host.status = "running"
        controller.watchdog(self.config)
        self.assertEqual(self.host.status, "stopped")
        self.host.rollback_breaks = False
        self.assertTrue(controller.clear(self.config, self.sandbox)["ok"])
        self.assertIsNone(controller.sandbox_state("example-win10")["quarantine"])

    def test_collect_streams_each_file_with_its_hash(self):
        self.live_run()
        out = io.StringIO()
        result = controller.collect(self.config, self.sandbox, "case1-D1", out)
        self.assertEqual(result["state"], "held")
        lines = [json.loads(line) for line in out.getvalue().splitlines()]
        files, data, ends = {}, {}, {}
        for line in lines:
            if line["type"] == "file":
                files[line["name"]] = line
            elif line["type"] == "data":
                data[line["name"]] = data.get(line["name"], b"") + base64.b64decode(line["b64"])
            elif line["type"] == "end":
                ends[line["name"]] = line["sha256"]
        self.assertEqual(sorted(files), ["g0000", "g0001", "screen.png"])
        self.assertEqual(files["screen.png"]["source"], "host_observed")
        for name, entry in files.items():
            self.assertEqual(hashlib.sha256(data.get(name, b"")).hexdigest(), entry["sha256"])
            self.assertEqual(ends[name], entry["sha256"])
        self.assertEqual(data["g0001"], DROPPED)
        self.assertTrue(result["manifest"]["complete"])
        self.assertEqual(self.host.status, "paused")

    def test_the_screenshot_is_a_png_of_the_screendump(self):
        png = controller.ppm_to_png(PPM)
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertEqual(png[16:24], (2).to_bytes(4, "big") + (1).to_bytes(4, "big"))
        for bad in (b"P3\n2 1\n255\n", PPM[:-1], b"P6\n99999 1\n255\n"):
            with self.subTest(bad=bad), self.assertRaises(controller.Refused):
                controller.ppm_to_png(bad)
        self.live_run()
        controller.revert(self.config, self.sandbox, "case1-D1")
        folder = Path(controller.run_dir("example-win10", "case1-D1"))
        self.assertTrue((folder / "screen.png").read_bytes().startswith(b"\x89PNG"))
        self.assertFalse((folder / "screen.ppm").exists())

    def test_the_watchdog_reverts_a_run_whose_heartbeat_stopped(self):
        self.live_run()
        self.host.units_active.add("prometheus-sandbox-launch-example-win10")
        controller.watchdog(self.config)
        self.assertEqual(controller.load_run("example-win10", "case1-D1")["state"], "detonating")
        controller.heartbeat(self.config, self.sandbox, "case1-D1")
        self.now[0] += controller.LIMITS["heartbeat_seconds"] + 1
        controller.watchdog(self.config)
        record = controller.load_run("example-win10", "case1-D1")
        self.assertEqual(record["state"], "reverted")
        self.assertEqual(record["revert_reason"], "lost_heartbeat")

    def test_the_watchdog_catches_a_launch_unit_that_died_while_detonating(self):
        self.live_run()
        controller.heartbeat(self.config, self.sandbox, "case1-D1")
        controller.watchdog(self.config)
        self.assertEqual(controller.load_run("example-win10", "case1-D1")["state"], "detonating")
        self.now[0] += 120 + 181
        controller.heartbeat(self.config, self.sandbox, "case1-D1")
        controller.watchdog(self.config)
        record = controller.load_run("example-win10", "case1-D1")
        self.assertEqual((record["state"], record["revert_reason"]), ("reverted", "launch_lost"))

    def test_a_heartbeat_never_extends_past_the_hold_cap(self):
        self.live_run()
        for _ in range(10):
            self.now[0] += controller.LIMITS["heartbeat_seconds"] - 1
            controller.heartbeat(self.config, self.sandbox, "case1-D1")
        record = controller.load_run("example-win10", "case1-D1")
        self.assertLessEqual(record["heartbeat_deadline"], record["hard_deadline"])


if __name__ == "__main__":
    unittest.main()
