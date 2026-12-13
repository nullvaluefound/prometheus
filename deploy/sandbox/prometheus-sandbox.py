#!/usr/bin/python3
"""Prometheus detonation sandbox controller. Install as /usr/local/sbin/prometheus-sandbox (0755 root:root).

Runs as root on the Proxmox host. The Forge reaches it only through a forced SSH command
(`sudo -n /usr/local/sbin/prometheus-sandbox`, no arguments). It sends one JSON request line on stdin and reads
JSON lines back; for `start`, exactly `size` sample bytes follow the request line. No request value reaches a shell
or a guest command line: the sample and its job file travel on a per-run ISO, and guest commands carry one fixed
collector verb plus integers.

Root on the host (the operator, systemd) can also call it with arguments; see usage().
"""

import base64
import datetime
import hashlib
import json
import os
import re
import select
import shutil
import struct
import subprocess
import sys
import time
import zlib

try:
    import fcntl
except ImportError:  # the unit tests import this module on Windows too
    fcntl = None

CONFIG = os.environ.get("PROMETHEUS_SANDBOX_CONFIG", "/etc/prometheus-sandbox/config.json")
STATE = os.environ.get("PROMETHEUS_SANDBOX_STATE", "/var/lib/prometheus-sandbox")
LOG = os.environ.get("PROMETHEUS_SANDBOX_LOG", "/var/log/prometheus-sandbox.log")
SELF = "/usr/local/sbin/prometheus-sandbox"
SYS_NET = "/sys/class/net"
PROC_NET = "/proc/sys/net"
PVE_NODES = "/etc/pve/nodes"
GUEST_POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
COLLECTOR = r"C:\ProgramData\Prometheus\collector.ps1"

LIMITS = {
    "max_sample_bytes": 64 * 1024 * 1024,
    "max_minutes": 15,
    "hold_minutes": 30,
    "heartbeat_seconds": 600,
    "boot_seconds": 300,
    "max_files": 200,
    "max_file_bytes": 64 * 1024 * 1024,
    "max_harvest_bytes": 256 * 1024 * 1024,
    "pcap_packets": 100000,
    "harvest_seconds": 600,
    "input_seconds": 300,
}
MAX_REQUEST = 64 * 1024
MAX_GUEST_REPLY = 8 * 1024 * 1024
READ_CHUNK = 3 * 1024 * 1024
STREAM_CHUNK = 768 * 1024

RUN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
SANDBOX_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,31}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}\.[A-Za-z0-9]{1,8}\Z")
EXPORT = re.compile(r"(?:[A-Za-z_?@$][A-Za-z0-9_?@$]{0,127}|#[0-9]{1,5})\Z")
EXTENSIONS = {
    "exe": {"exe", "com", "scr"},
    "dll": {"dll", "ocx"},
    "script": {"ps1", "js", "jse", "vbs", "vbe", "wsf", "bat", "cmd", "hta"},
    "document": {"doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pptm", "rtf", "pdf", "lnk", "one", "chm"},
}
NETWORKS = {"none"}
GUEST_KINDS = {"sysmon_evtx", "powershell_evtx", "system_evtx", "dropped_file", "deleted_file"}
COUNT_KEYS = {"processes", "network", "injections", "file_creates", "registry", "dns", "deletes"}
LIVE = ("preparing", "booting", "detonating", "held")
# vmgenid: Proxmox issues a new generation id on rollback so the guest can tell; it says nothing about isolation.
VOLATILE = {"parent", "snaptime", "vmstate", "runningcpu", "runningmachine", "digest", "description", "vmgenid"}
ATTACHMENTS = re.compile(r"(?:hostpci|usb|serial|parallel|virtiofs|ivshmem|audio)\d*\Z|args\Z|hookscript\Z")
DISKS = re.compile(r"(?:ide|sata|scsi|virtio)\d+\Z")
# Everything else in a sandbox config is refused: an allow-list, so a new kind of device cannot slip past.
ALLOWED_KEYS = {"acpi", "agent", "balloon", "bios", "boot", "cores", "cpu", "cpulimit", "cpuunits", "description",
                "efidisk0", "hotplug", "keyboard", "kvm", "localtime", "lock", "machine", "memory", "meta", "name",
                "numa", "onboot", "ostype", "protection", "scsihw", "smbios1", "sockets", "tablet", "tags",
                "tpmstate0", "vga", "vmgenid", "parent", "snaptime", "vmstate", "runningcpu", "runningmachine", "digest"}
VGA = re.compile(r"(?:std|cirrus|vmware)(?:,|\Z)")

FIELDS = {
    "preflight": {"verb", "sandbox"},
    "status": {"verb", "sandbox", "run"},
    "start": {"verb", "sandbox", "run", "sha256", "size", "name", "run_as", "export", "elevated", "network", "minutes"},
    "heartbeat": {"verb", "sandbox", "run"},
    "collect": {"verb", "sandbox", "run"},
    "revert": {"verb", "sandbox", "run", "discard"},
}


class Refused(Exception):
    def __init__(self, code, detail=""):
        super().__init__(code)
        self.code = code
        self.detail = str(detail)[:400]


def run_command(command, input=None, timeout=120):
    return subprocess.run(command, input=input, capture_output=True, timeout=timeout)


RUN = run_command
CLOCK = time.time
SLEEP = time.sleep


def utc(when=None):
    when = CLOCK() if when is None else when
    return datetime.datetime.fromtimestamp(when, datetime.timezone.utc).isoformat(timespec="seconds")


def clean(text, limit=512):
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    text = "".join(ch if ch.isprintable() else "?" for ch in str(text))
    return text[:limit]


def emit(record, out=None):
    out = out or sys.stdout
    out.write(json.dumps(record, separators=(",", ":"), sort_keys=True) + "\n")
    out.flush()


def log(event, **fields):
    record = {"utc": utc(), "event": event, **{key: value if isinstance(value, (str, int, float, bool, list, type(None)))
                                               else clean(value, 80) for key, value in fields.items()}}
    try:
        with open(LOG, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, sort_keys=True) + "\n")
    except OSError:
        pass
    run_id, sandbox = fields.get("run"), fields.get("sandbox")
    if isinstance(run_id, str) and RUN_ID.match(run_id) and isinstance(sandbox, str) and SANDBOX_ID.match(sandbox):
        folder = run_dir(sandbox, run_id)
        if os.path.isdir(folder):
            with open(os.path.join(folder, "controller.log"), "a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, sort_keys=True) + "\n")


# ---------------------------------------------------------------- configuration and state

def load_config():
    with open(CONFIG, encoding="utf-8") as handle:
        config = json.load(handle)
    limits = dict(LIMITS)
    limits.update({key: int(value) for key, value in config.get("limits", {}).items() if key in LIMITS})
    sandboxes = {}
    for key, entry in config.get("sandboxes", {}).items():
        if not SANDBOX_ID.match(key):
            raise Refused("bad_config", f"sandbox id {key!r}")
        sandboxes[key] = {
            "id": key,
            "vmid": int(entry["vmid"]),
            "bridge": str(entry["bridge"]),
            "cdrom": str(entry.get("cdrom", "ide2")),
            "disk": str(entry.get("disk", "ide0")),
            "snapshot": entry.get("snapshot"),
            "config_digest": entry.get("config_digest"),
            "snaptime": entry.get("snaptime"),
        }
    return {"limits": limits, "sandboxes": sandboxes, "raw": config}


def write_json(path, value, mode=0o600):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    temp = f"{path}.{os.getpid()}.tmp"
    with open(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "w", encoding="utf-8") as handle:
        json.dump(value, handle, indent=2, sort_keys=True)
    os.replace(temp, path)


def read_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return default


def sandbox_path(sandbox):
    return os.path.join(STATE, "sandboxes", f"{sandbox}.json")


def sandbox_state(sandbox):
    return read_json(sandbox_path(sandbox), {"current": None, "quarantine": None})


def save_sandbox(sandbox, value):
    write_json(sandbox_path(sandbox), value)


def run_dir(sandbox, run_id):
    return os.path.join(STATE, "runs", sandbox, run_id)


def load_run(sandbox, run_id):
    if not isinstance(run_id, str) or not RUN_ID.match(run_id):
        raise Refused("bad_request", "run")
    record = read_json(os.path.join(run_dir(sandbox, run_id), "run.json"))
    if record is None:
        raise Refused("unknown_run", run_id)
    return record


def save_run(record):
    record["updated_utc"] = utc()
    write_json(os.path.join(run_dir(record["sandbox"], record["run"]), "run.json"), record)


class Lock:
    def __init__(self, sandbox, wait=True):
        self.path = os.path.join(STATE, "locks", f"{sandbox}.lock")
        self.wait = wait
        self.handle = None

    def __enter__(self):
        if fcntl is None:
            return self
        os.makedirs(os.path.dirname(self.path), mode=0o700, exist_ok=True)
        self.handle = open(self.path, "a")
        flags = fcntl.LOCK_EX if self.wait else fcntl.LOCK_EX | fcntl.LOCK_NB
        try:
            fcntl.flock(self.handle, flags)
        except BlockingIOError:
            self.handle.close()
            raise Refused("sandbox_busy", "another controller step holds the sandbox")
        return self

    def __exit__(self, *exc):
        if self.handle:
            self.handle.close()


# ---------------------------------------------------------------- hypervisor

def qm(*args, timeout=120, input=None):
    proc = RUN(["qm", *[str(arg) for arg in args]], input=input, timeout=timeout)
    if proc.returncode != 0:
        raise Refused("hypervisor_error", f"qm {args[0]}: {clean(proc.stderr, 300)}")
    return proc.stdout.decode("utf-8", "replace")


def parse_config(text):
    values, last = {}, None
    for line in text.splitlines():
        key, sep, value = line.partition(": ")
        if sep and re.fullmatch(r"[a-z][a-z0-9_-]*", key):
            values[key] = value.strip()
            last = key
        elif last == "description":
            values["description"] += "\n" + line
        elif line.strip():
            raise Refused("hypervisor_error", "a VM config line could not be read")
    return values


def normalized(values):
    return {key: value for key, value in values.items() if key not in VOLATILE}


def config_digest(values):
    text = "\n".join(f"{key}: {value}" for key, value in sorted(normalized(values).items()))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def options(value):
    parts = {}
    for part in value.split(","):
        key, sep, item = part.partition("=")
        parts[key] = item if sep else ""
    return parts


def config_problems(values, sandbox, clean_state=True):
    problems = []
    vmid = sandbox["vmid"]
    nets = sorted(key for key in values if re.fullmatch(r"net\d+", key))
    if nets != ["net0"]:
        problems.append(f"expected exactly one NIC, net0; found {', '.join(nets) or 'none'}")
    for key in nets:
        opts = options(values[key])
        if opts.get("bridge") != sandbox["bridge"]:
            problems.append(f"{key} is not on {sandbox['bridge']}")
        if opts.get("firewall") == "1":
            problems.append(f"{key} has firewall=1, which puts a firewall bridge between the tap and {sandbox['bridge']}")
        if "tag" in opts or "trunks" in opts:
            problems.append(f"{key} carries a VLAN tag")
    own = re.compile(rf"[A-Za-z0-9_.-]+:vm-{vmid}-disk-\d+(?:,|\Z)")
    for key in sorted(values):
        value = values[key]
        if DISKS.match(key):
            if key == sandbox.get("disk", "ide0"):
                if not own.match(value) or "media=cdrom" in value:
                    problems.append(f"{key} is not this VM's own disk volume")
            elif key == sandbox["cdrom"]:
                if "media=cdrom" not in value:
                    problems.append(f"{key} is not a CD drive")
                elif clean_state and not value.startswith("none,"):
                    problems.append(f"{key} has media inserted")
            else:
                problems.append(f"{key} is an extra disk")
        elif key in ("efidisk0", "tpmstate0"):
            if not own.match(value):
                problems.append(f"{key} is not this VM's own volume")
        elif ATTACHMENTS.match(key):
            problems.append(f"{key} is attached")
        elif key not in ALLOWED_KEYS and not re.fullmatch(r"net\d+", key):
            problems.append(f"{key} is not an allowed setting")
    if not re.match(r"(?:1|enabled=1)(?:,|\Z)", values.get("agent", "")):
        problems.append("the guest agent is not enabled")
    if values.get("onboot") == "1":
        problems.append("onboot is set")
    if "vga" in values and not VGA.match(values["vga"]):
        problems.append(f"the display ({values['vga'].split(',')[0]}) is not std, cirrus or vmware")
    if clean_state and "lock" in values:
        problems.append(f"the VM is locked ({values['lock']})")
    return problems


def bridge_problems(sandbox):
    bridge = sandbox["bridge"]
    base = os.path.join(SYS_NET, bridge)
    if not os.path.isdir(os.path.join(base, "bridge")):
        return [f"{bridge} is not a bridge"]
    problems = []
    extra = sorted(set(os.listdir(os.path.join(base, "brif"))) - {f"tap{sandbox['vmid']}i0"})
    if extra:
        problems.append(f"{bridge} has other ports: {', '.join(extra)}")
    uppers = sorted(name[len("upper_"):] for name in os.listdir(base) if name.startswith("upper_"))
    if uppers:
        problems.append(f"{bridge} has devices stacked on it: {', '.join(uppers)}")
    proc = RUN(["ip", "-j", "addr", "show", "dev", bridge], timeout=20)
    try:
        if proc.returncode != 0 or any(entry.get("addr_info") for entry in json.loads(proc.stdout or b"[]")):
            problems.append(f"{bridge} has a host address")
    except ValueError:
        problems.append(f"cannot read {bridge}'s addresses")
    try:
        with open(os.path.join(PROC_NET, "ipv6", "conf", bridge, "disable_ipv6"), encoding="ascii") as handle:
            if handle.read().strip() != "1":
                problems.append(f"IPv6 is enabled on {bridge}")
    except OSError:
        problems.append(f"cannot read IPv6 state of {bridge}")
    pattern = re.compile(rf"\bbridge={re.escape(bridge)}(?:,|\s|$)|^lxc\.net\.\d+\.link\s*[=:]\s*{re.escape(bridge)}\s*$", re.M)
    for node in sorted(os.listdir(PVE_NODES)) if os.path.isdir(PVE_NODES) else []:
        for kind in ("qemu-server", "lxc"):
            folder = os.path.join(PVE_NODES, node, kind)
            for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
                if kind == "qemu-server" and name == f"{sandbox['vmid']}.conf":
                    continue
                with open(os.path.join(folder, name), encoding="utf-8", errors="replace") as handle:
                    if pattern.search(handle.read()):
                        problems.append(f"{kind}/{name} also uses {bridge}")
    return problems


def vm_status(sandbox):
    # `qm status --verbose` nests indented blocks (ballooninfo, blockstat); only the top-level keys matter here.
    values = {}
    for line in qm("status", sandbox["vmid"], "--verbose", timeout=30).splitlines():
        key, sep, value = line.partition(": ")
        if sep and key in ("status", "qmpstatus"):
            values[key] = value.strip()
    status = values.get("status", "unknown")
    if status == "running" and values.get("qmpstatus") in ("paused", "suspended", "prelaunch"):
        return "paused"
    return status


def snapshot_config(sandbox):
    if not sandbox.get("snapshot"):
        raise Refused("not_pinned", "no clean snapshot is pinned for this sandbox")
    return parse_config(qm("config", sandbox["vmid"], "--snapshot", sandbox["snapshot"], timeout=30))


def clean_problems(sandbox):
    """Problems that stop the sandbox counting as clean: it must be stopped at the pinned snapshot, unchanged."""
    problems = []
    snapshot = snapshot_config(sandbox)
    if config_digest(snapshot) != sandbox.get("config_digest"):
        problems.append("the clean snapshot's config digest differs from the pinned one")
    if not sandbox.get("snaptime") or snapshot.get("snaptime") != str(sandbox["snaptime"]):
        problems.append("the clean snapshot is not the one that was pinned (its time differs); pin it again")
    problems += config_problems(snapshot, sandbox)
    current = parse_config(qm("config", sandbox["vmid"], timeout=30))
    if current.get("parent") != sandbox["snapshot"]:
        problems.append("the current state does not descend from the clean snapshot")
    if "lock" in current:
        problems.append(f"the VM is locked ({current['lock']})")
    changed = sorted(set(normalized(current).items()) ^ set(normalized(snapshot).items()))
    if changed:
        problems.append("the current config differs from the clean snapshot: " + ", ".join(sorted({k for k, _ in changed})))
    status = vm_status(sandbox)
    if status != "stopped":
        problems.append(f"the VM is {status}")
    return problems


def stop_vm(sandbox):
    """Hard stop that ignores a config lock (a backup job, a stuck task): a live malware VM must not wait on one."""
    qm("stop", sandbox["vmid"], "--skiplock", "1", timeout=120)


def unit_name(kind, sandbox):
    return f"prometheus-sandbox-{kind}-{sandbox['id']}"


def stop_unit(kind, sandbox):
    try:
        RUN(["systemctl", "stop", unit_name(kind, sandbox)], timeout=60)
    except subprocess.TimeoutExpired:
        pass


def unit_active(kind, sandbox):
    return RUN(["systemctl", "is-active", "--quiet", unit_name(kind, sandbox)], timeout=20).returncode == 0


def guest(sandbox, verb, *numbers, timeout=60):
    command = ["guest", "exec", sandbox["vmid"], "--timeout", timeout, "--", GUEST_POWERSHELL, "-NoProfile",
               "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", COLLECTOR, verb, *[int(n) for n in numbers]]
    proc = RUN(["qm", *[str(part) for part in command]], timeout=timeout + 30)
    if proc.returncode != 0:
        raise Refused("guest_unavailable", clean(proc.stderr, 300))
    if len(proc.stdout) > MAX_GUEST_REPLY:
        raise Refused("guest_reply_too_large", verb)
    try:
        status = json.loads(proc.stdout)
    except ValueError:
        raise Refused("guest_unavailable", "unreadable guest-agent reply")
    if not isinstance(status, dict) or not status.get("exited"):
        raise Refused("guest_timeout", verb)
    out = status.get("out-data", "")
    if status.get("exitcode") != 0:
        detail = clean(status.get("err-data", ""), 300)
        try:
            reply = json.loads(out)
            detail = f"{clean(reply.get('error'), 40)}: {clean(reply.get('detail'), 200)}"
        except (ValueError, AttributeError):
            pass
        raise Refused("guest_error", f"{verb}: {detail}")
    return out if isinstance(out, str) else ""


def guest_json(sandbox, verb, timeout=60):
    try:
        reply = json.loads(guest(sandbox, verb, timeout=timeout))
    except ValueError:
        raise Refused("guest_error", f"{verb}: reply is not JSON")
    if not isinstance(reply, dict) or reply.get("ok") is not True:
        raise Refused("guest_error", f"{verb}: not ok")
    return reply


# ---------------------------------------------------------------- requests

class Input:
    """The SSH session's stdin, read with an overall deadline so a stalled client cannot hold a verb open."""

    def __init__(self, stream, seconds):
        self.stream = stream
        self.buffer = b""
        self.deadline = CLOCK() + seconds
        try:
            self.fd = stream.fileno()
        except (AttributeError, OSError, ValueError):
            self.fd = None

    def more(self, limit):
        if self.fd is None:
            return self.stream.read(limit)
        remaining = self.deadline - CLOCK()
        if remaining <= 0 or not select.select([self.fd], [], [], remaining)[0]:
            raise Refused("bad_request", "the request or the sample did not arrive in time")
        return os.read(self.fd, limit)

    def line(self, limit):
        while b"\n" not in self.buffer and len(self.buffer) <= limit:
            chunk = self.more(65536)
            if not chunk:
                break
            self.buffer += chunk
        line, _, self.buffer = self.buffer.partition(b"\n")
        if len(line) > limit:
            raise Refused("bad_request", "request line too long")
        return line

    def exact(self, size):
        data, self.buffer = self.buffer[:size], self.buffer[size:]
        parts, got = [data], len(data)
        while got < size:
            chunk = self.more(min(1024 * 1024, size - got))
            if not chunk:
                break
            parts.append(chunk)
            got += len(chunk)
        return b"".join(parts)

    def at_end(self):
        return not self.buffer and not self.more(1)


def read_request(source):
    line = source.line(MAX_REQUEST)
    try:
        request = json.loads(line)
    except ValueError:
        raise Refused("bad_request", "request is not JSON")
    if not isinstance(request, dict) or request.get("verb") not in FIELDS:
        raise Refused("bad_request", "unknown verb")
    unknown = set(request) - FIELDS[request["verb"]]
    if unknown:
        raise Refused("bad_request", "unknown fields: " + ", ".join(sorted(unknown)))
    return request


def pick_sandbox(config, request):
    sandboxes = config["sandboxes"]
    key = request.get("sandbox")
    if key is None and len(sandboxes) == 1:
        key = next(iter(sandboxes))
    if key not in sandboxes:
        raise Refused("unknown_sandbox", str(key)[:40])
    return sandboxes[key]


def validate_start(request, limits):
    run_id = request.get("run")
    if not isinstance(run_id, str) or not RUN_ID.match(run_id):
        raise Refused("bad_request", "run")
    if not isinstance(request.get("sha256"), str) or not SHA256.match(request["sha256"]):
        raise Refused("bad_request", "sha256")
    size = request.get("size")
    if type(size) is not int or not 0 < size <= limits["max_sample_bytes"]:
        raise Refused("bad_request", f"size must be 1..{limits['max_sample_bytes']}")
    run_as = request.get("run_as")
    if run_as not in EXTENSIONS:
        raise Refused("bad_request", "run_as")
    name = request.get("name")
    if not isinstance(name, str) or not NAME.match(name):
        raise Refused("bad_request", "name")
    if name.rsplit(".", 1)[1].lower() not in EXTENSIONS[run_as]:
        raise Refused("bad_request", f"a {run_as} needs one of: {', '.join(sorted(EXTENSIONS[run_as]))}")
    export = request.get("export")
    if export is not None and (run_as != "dll" or not isinstance(export, str) or not EXPORT.match(export)):
        raise Refused("bad_request", "export is only for a dll and must be an export name or #ordinal")
    elevated = request.get("elevated", False)
    if not isinstance(elevated, bool):
        raise Refused("bad_request", "elevated")
    network = request.get("network", "none")
    if network not in NETWORKS:
        raise Refused("network_unavailable", f"network {str(network)[:20]!r} is not available; use none")
    minutes = request.get("minutes")
    if type(minutes) is not int or not 1 <= minutes <= limits["max_minutes"]:
        raise Refused("bad_request", f"minutes must be 1..{limits['max_minutes']}")
    return {"run": run_id, "sha256": request["sha256"], "size": size, "name": name, "run_as": run_as,
            "export": export, "elevated": elevated, "network": network, "minutes": minutes}


def read_sample(source, job):
    """The sample follows the request line; the client must close its stdin after it."""
    data = source.exact(job["size"])
    if len(data) != job["size"]:
        raise Refused("bad_request", "the sample is shorter than size")
    if not source.at_end():
        raise Refused("bad_request", "bytes follow the sample")
    if hashlib.sha256(data).hexdigest() != job["sha256"]:
        raise Refused("bad_request", "the sample does not match sha256")
    return data


def public_run(record):
    keys = ("run", "sandbox", "state", "created_utc", "booted_utc", "launched_utc", "detonate_until_utc", "held_utc",
            "hard_deadline_utc", "heartbeat_deadline_utc", "reverted_utc", "verified", "clean_snapshot", "error",
            "problems", "network", "minutes", "run_as", "sha256", "harvest", "harvest_error", "uac_enabled",
            "revert_reason")
    return {key: record[key] for key in keys if key in record}


# ---------------------------------------------------------------- harvest

def validate_guest_manifest(reply, limits):
    items, seen = [], set()
    for item in reply.get("items") if isinstance(reply.get("items"), list) else []:
        if not isinstance(item, dict):
            continue
        n, size, digest = item.get("n"), item.get("size"), item.get("sha256")
        if type(n) is not int or not 0 <= n < limits["max_files"] or n in seen or item.get("kind") not in GUEST_KINDS:
            continue
        if type(size) is not int or not 0 <= size <= limits["max_file_bytes"]:
            continue
        if not isinstance(digest, str) or not SHA256.match(digest):
            continue
        seen.add(n)
        items.append({"n": n, "kind": item["kind"], "size": size, "guest_sha256": digest,
                      "guest_path": clean(item.get("guest_path", "")), "creator": clean(item.get("creator", "")),
                      "in_tree": item.get("in_tree") is True})
    def counts(value):
        value = value if isinstance(value, dict) else {}
        return {key: value[key] for key in COUNT_KEYS if type(value.get(key)) is int and value[key] >= 0}
    return {"items": sorted(items, key=lambda entry: entry["n"])[:limits["max_files"]],
            "counts": counts(reply.get("counts")), "tree_counts": counts(reply.get("tree_counts")),
            "events": reply.get("events") if type(reply.get("events")) is int else None,
            "events_truncated": reply.get("events_truncated") is True, "guest_truncated": reply.get("truncated") is True,
            "since_utc": clean(reply.get("since_utc", ""), 40), "harvested_utc": clean(reply.get("harvested_utc", ""), 40)}


def pull_item(sandbox, item, target, deadline):
    """Copies one staged guest file in chunks. A short or empty chunk ends the file; so does the harvest deadline."""
    digest = hashlib.sha256()
    written = 0
    with open(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as handle:
        while written < item["size"]:
            remaining = deadline - CLOCK()
            if remaining < 10:
                break
            count = min(READ_CHUNK, item["size"] - written)
            text = guest(sandbox, "read", item["n"], written, count, timeout=int(min(120, remaining)))
            try:
                chunk = base64.b64decode(text, validate=True)
            except ValueError:
                raise Refused("guest_error", "read: reply is not base64")
            if len(chunk) > count:
                break
            handle.write(chunk)
            digest.update(chunk)
            written += len(chunk)
            if len(chunk) < count:
                break
    return written, digest.hexdigest()


def harvest_guest(sandbox, record, limits, seconds=None):
    """Pulls the collector's harvest within a wall-clock budget, so a hostile guest cannot stall the revert."""
    deadline = CLOCK() + (limits["harvest_seconds"] if seconds is None else seconds)
    folder = os.path.join(run_dir(sandbox["id"], record["run"]), "harvest")
    os.makedirs(folder, mode=0o700, exist_ok=True)
    manifest = validate_guest_manifest(guest_json(sandbox, "harvest", timeout=int(max(30, min(600, deadline - CLOCK())))),
                                       limits)
    total, files = 0, []
    for item in manifest["items"]:
        if total + item["size"] > limits["max_harvest_bytes"] or CLOCK() > deadline - 10:
            manifest["host_truncated"] = True
            break
        name = f"g{item['n']:04d}"
        size, digest = pull_item(sandbox, item, os.path.join(folder, name + ".bin"), deadline)
        total += size
        files.append({"name": name, "kind": item["kind"], "source": "guest_reported", "size": size, "sha256": digest,
                      "consistent": size == item["size"] and digest == item["guest_sha256"],
                      "guest_path": item["guest_path"], "creator": item["creator"], "in_tree": item["in_tree"]})
        if size != item["size"]:
            manifest["host_truncated"] = True
    manifest["files"] = files
    del manifest["items"]
    write_json(os.path.join(folder, "guest-manifest.json"), manifest)
    record["guest_harvested"] = True
    record["harvest"] = {"guest_files": len(files), "guest_bytes": total, "counts": manifest["counts"],
                         "tree_counts": manifest["tree_counts"],
                         "partial": bool(manifest.get("host_truncated") or manifest["guest_truncated"])}
    return manifest


def ppm_to_png(data):
    """QEMU's screendump writes binary PPM; the Forge gets a PNG. Only the pixels come from the guest."""
    match = re.match(rb"P6\s+(\d{1,5})\s+(\d{1,5})\s+255\s", data)
    if not match:
        raise Refused("host_error", "unexpected screendump format")
    width, height = int(match.group(1)), int(match.group(2))
    pixels = data[match.end():]
    if not (0 < width <= 8192 and 0 < height <= 8192) or len(pixels) < width * height * 3:
        raise Refused("host_error", "unexpected screendump size")
    stride = width * 3
    rows = b"".join(b"\x00" + pixels[row * stride:(row + 1) * stride] for row in range(height))

    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body) & 0xFFFFFFFF)

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows, 6)) + chunk(b"IEND", b""))


def screenshot(sandbox, record):
    folder = run_dir(sandbox["id"], record["run"])
    raw = os.path.join(folder, "screen.ppm")
    RUN(["qm", "monitor", str(sandbox["vmid"])], input=f"screendump {raw}\n".encode(), timeout=30)
    for _ in range(10):
        if os.path.exists(raw):
            break
        SLEEP(0.5)
    if not os.path.exists(raw) or os.path.getsize(raw) > 8192 * 8192 * 3 + 64:
        raise Refused("host_error", "no screendump")
    with open(raw, "rb") as handle:
        png = ppm_to_png(handle.read())
    os.remove(raw)
    with open(os.open(os.path.join(folder, "screen.png"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as handle:
        handle.write(png)
    return True


def host_files(sandbox, record):
    folder = run_dir(sandbox["id"], record["run"])
    files = []
    for name, kind in (("screen.png", "screenshot"), ("net.pcap", "pcap")):
        path = os.path.join(folder, name)
        if kind == "pcap" and not record.get("pcap_closed"):
            continue
        if os.path.isfile(path):
            files.append((path, {"name": name, "kind": kind, "source": "host_observed"}))
    return files


def list_files(sandbox, record):
    """What a collect will send: names, kinds, sources, sizes and hashes, taken under the lock."""
    folder = run_dir(sandbox["id"], record["run"])
    manifest = read_json(os.path.join(folder, "harvest", "guest-manifest.json"), {"files": []})
    entries = [(os.path.join(folder, "harvest", entry["name"] + ".bin"), entry) for entry in manifest["files"]]
    entries += host_files(sandbox, record)
    listed = []
    for path, entry in entries:
        if not os.path.isfile(path):
            continue
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        listed.append((path, dict(entry, size=os.path.getsize(path), sha256=digest.hexdigest())))
    summary = {"files": [{key: entry[key] for key in ("name", "kind", "source", "size", "sha256")} for _, entry in listed],
               "counts": manifest.get("counts", {}), "tree_counts": manifest.get("tree_counts", {}),
               "complete": not record.get("harvest", {}).get("partial", False) and bool(record.get("guest_harvested"))}
    return listed, summary


def stream_files(listed, out):
    """Sends each file as file, data and end lines; the end line carries the hash of the bytes actually sent."""
    for path, entry in listed:
        emit({"type": "file", **entry}, out)
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(STREAM_CHUNK), b""):
                digest.update(chunk)
                emit({"type": "data", "name": entry["name"], "b64": base64.b64encode(chunk).decode("ascii")}, out)
        emit({"type": "end", "name": entry["name"], "sha256": digest.hexdigest()}, out)


# ---------------------------------------------------------------- verbs

def preflight(config, sandbox):
    checks = []

    def check(name, problems):
        checks.append({"check": name, "ok": not problems, "problems": problems})

    check("bridge", bridge_problems(sandbox))
    try:
        snapshot = snapshot_config(sandbox)
        pinned = []
        if config_digest(snapshot) != sandbox.get("config_digest"):
            pinned.append("config digest differs from the pinned one")
        if not sandbox.get("snaptime") or snapshot.get("snaptime") != str(sandbox["snaptime"]):
            pinned.append("snapshot time differs from the pinned one")
        check("snapshot", config_problems(snapshot, sandbox) + pinned)
    except Refused as error:
        check("snapshot", [error.detail or error.code])
    current = parse_config(qm("config", sandbox["vmid"], timeout=30))
    check("vm_config", config_problems(current, sandbox, clean_state=False))
    state = sandbox_state(sandbox["id"])
    isolated = all(entry["ok"] for entry in checks)
    ready = False
    if isolated and not state.get("current") and not state.get("quarantine"):
        try:
            ready = not clean_problems(sandbox)
        except Refused:
            ready = False
    return {"type": "result", "ok": isolated, "isolated": isolated, "ready": ready, "checks": checks,
            "sandbox": sandbox["id"], "vm_status": vm_status(sandbox), "busy": state.get("current"),
            "quarantine": state.get("quarantine"), "clean_snapshot": sandbox.get("snapshot")}


def start(config, sandbox, request, source):
    limits = config["limits"]
    job = validate_start(request, limits)
    data = read_sample(source, job)
    with Lock(sandbox["id"]):
        state = sandbox_state(sandbox["id"])
        if state.get("quarantine"):
            raise Refused("sandbox_quarantined", state["quarantine"].get("reason", ""))
        if state.get("current"):
            raise Refused("sandbox_busy", f"run {state['current']} is live")
        if os.path.exists(run_dir(sandbox["id"], job["run"])):
            raise Refused("bad_request", "that run id was used before")
        problems = bridge_problems(sandbox) + clean_problems(sandbox)
        if problems:
            raise Refused("preflight_failed", "; ".join(problems))
        folder = run_dir(sandbox["id"], job["run"])
        media = os.path.join(folder, "media")
        os.makedirs(media, mode=0o700)
        with open(os.open(os.path.join(media, "sample.bin"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as handle:
            handle.write(data)
        write_json(os.path.join(media, "job.json"), {key: job[key] for key in ("run", "name", "sha256", "run_as", "export", "elevated")})
        proc = RUN(["genisoimage", "-quiet", "-V", "PROMSAMPLE", "-J", "-R", "-o", os.path.join(folder, "sample.iso"), media], timeout=120)
        if proc.returncode != 0:
            shutil.rmtree(folder, ignore_errors=True)
            raise Refused("host_error", "genisoimage: " + clean(proc.stderr, 200))
        now = CLOCK()
        hard = now + (job["minutes"] + limits["hold_minutes"]) * 60 + limits["boot_seconds"]
        record = {**job, "sandbox": sandbox["id"], "state": "preparing", "created_utc": utc(now),
                  "hard_deadline": hard, "hard_deadline_utc": utc(hard),
                  "heartbeat_deadline": min(hard, now + limits["heartbeat_seconds"]),
                  "clean_snapshot": sandbox["snapshot"]}
        record["heartbeat_deadline_utc"] = utc(record["heartbeat_deadline"])
        save_run(record)
        state["current"] = job["run"]
        save_sandbox(sandbox["id"], state)
        proc = RUN(["systemd-run", "--quiet", "--collect", "--unit", unit_name("launch", sandbox), SELF, "launch",
                    sandbox["id"], job["run"]], timeout=30)
        if proc.returncode != 0:
            record["error"] = "launch_unit: " + clean(proc.stderr, 200)
            save_run(record)
    log("start", sandbox=sandbox["id"], run=job["run"], sha256=job["sha256"], run_as=job["run_as"], minutes=job["minutes"],
        error=record.get("error"))
    if record.get("error"):
        return {"type": "result", "ok": False, "error": "launch_unit", "detail": record["error"], **public_run(record)}
    return {"type": "result", "ok": True, **public_run(record)}


def launch(config, sandbox, run_id):
    """The background half of start (a transient systemd unit): boot, run the sample, watch, harvest, hold."""
    limits = config["limits"]

    def current(expected):
        record = load_run(sandbox["id"], run_id)
        return record if record.get("state") == expected else None

    with Lock(sandbox["id"]):
        record = current("preparing")
        if not record:
            return
        iso = os.path.join(run_dir(sandbox["id"], run_id), "sample.iso")
        try:
            qm("set", sandbox["vmid"], f"--{sandbox['cdrom']}", f"{iso},media=cdrom", timeout=60)
            qm("start", sandbox["vmid"], timeout=120)
            proc = RUN(["systemd-run", "--quiet", "--collect", "--unit", unit_name("pcap", sandbox), "/usr/bin/tcpdump",
                        "-i", f"tap{sandbox['vmid']}i0", "-n", "-U", "-s", "1600", "-c", str(limits["pcap_packets"]),
                        "-Z", "root", "-w", os.path.join(run_dir(sandbox["id"], run_id), "net.pcap")], timeout=30)
            if proc.returncode != 0:
                raise Refused("host_error", "the host-side capture did not start: " + clean(proc.stderr, 200))
            record.update(state="booting", booted_utc=utc())
        except (Refused, subprocess.TimeoutExpired) as error:
            record["error"] = f"boot: {getattr(error, 'code', 'timeout')} {getattr(error, 'detail', '')}".strip()
        save_run(record)
    if record.get("state") != "booting":
        revert(config, sandbox, run_id, reason="boot_failed", from_launch=True)
        return
    log("booting", sandbox=sandbox["id"], run=run_id)

    deadline = CLOCK() + limits["boot_seconds"]
    ready = {}
    while True:
        if not current("booting"):
            return
        try:
            ready = guest_json(sandbox, "ready", timeout=30)
            if ready.get("session") is True and ready.get("sysmon") == "Running":
                break
        except (Refused, subprocess.TimeoutExpired):
            pass
        if CLOCK() > deadline:
            with Lock(sandbox["id"]):
                record = current("booting")
                if record:
                    record["error"] = ("Sysmon is not running in the guest" if ready.get("session") is True
                                       else "the guest agent or the sample account's session did not come up")
                    save_run(record)
            revert(config, sandbox, run_id, reason="boot_timeout", from_launch=True)
            return
        SLEEP(5)

    with Lock(sandbox["id"]):
        record = current("booting")
        if not record:
            return
        record["uac_enabled"] = ready.get("uac") if type(ready.get("uac")) is bool else None
        try:
            reply = guest_json(sandbox, "launch", timeout=120)
        except (Refused, subprocess.TimeoutExpired) as error:
            record["error"] = f"launch: {getattr(error, 'code', 'timeout')} {getattr(error, 'detail', '')}".strip()
            save_run(record)
            reply = None
        if reply is not None:
            if reply.get("sha256") != record["sha256"]:
                record["error"] = "the staged sample's hash differs"
            until = CLOCK() + record["minutes"] * 60
            record.update(state="detonating", launched_utc=utc(), detonate_until=until, detonate_until_utc=utc(until),
                          task_result=reply.get("task_result") if type(reply.get("task_result")) is int else None)
            save_run(record)
    if reply is None:
        revert(config, sandbox, run_id, reason="launch_failed", from_launch=True)
        return
    log("detonating", sandbox=sandbox["id"], run=run_id)

    while CLOCK() < record["detonate_until"]:
        if not current("detonating"):
            return
        SLEEP(5)
    with Lock(sandbox["id"]):
        record = current("detonating")
        if record:
            hold(config, sandbox, record)


def hold(config, sandbox, record):
    """End of the observation window: harvest guest-side, take a screenshot, pause the VM. Caller holds the lock."""
    best_effort(record, "harvest_error", harvest_guest, sandbox, record, config["limits"])
    best_effort(record, "screenshot_error", screenshot, sandbox, record)
    qm("suspend", sandbox["vmid"], timeout=60)
    record.update(state="held", held_utc=utc())
    save_run(record)
    log("held", sandbox=sandbox["id"], run=record["run"])


def best_effort(record, key, step, *args):
    """Harvest steps may fail on a hostile guest; none of them may stop the rollback that follows."""
    try:
        step(*args)
    except Refused as error:
        record[key] = f"{error.code}: {error.detail}"
    except Exception as error:  # noqa: BLE001 - recorded, and the revert continues
        record[key] = f"{type(error).__name__}: {clean(error, 200)}"


def revert(config, sandbox, run_id, discard=False, reason="requested", from_launch=False, still_due=None, wait=True):
    """Harvest (unless discarded), stop, roll back and verify. Acts only on the sandbox's live run."""
    if sandbox_state(sandbox["id"]).get("current") != run_id:
        return load_run(sandbox["id"], run_id)
    if not from_launch:
        stop_unit("launch", sandbox)  # before the lock: the unit's death releases any lock it holds
    with Lock(sandbox["id"], wait=wait):
        state = sandbox_state(sandbox["id"])
        record = load_run(sandbox["id"], run_id)
        if state.get("current") != run_id or record.get("state") not in LIVE + ("reverting",):
            return record
        if still_due is not None and not still_due(record):
            return record
        harvest = not discard and reason != "hold_cap"
        record.update(state="reverting", revert_reason=reason, discard=bool(discard))
        save_run(record)
        status = vm_status(sandbox)
        if harvest and status == "running" and not record.get("guest_harvested"):
            seconds = config["limits"]["harvest_seconds"] if reason in ("requested", "operator") else 300
            best_effort(record, "harvest_error", harvest_guest, sandbox, record, config["limits"], seconds)
        if not discard and status in ("running", "paused") and not os.path.exists(
                os.path.join(run_dir(sandbox["id"], run_id), "screen.png")):
            best_effort(record, "screenshot_error", screenshot, sandbox, record)
        problems = []
        if status != "stopped":
            try:
                stop_vm(sandbox)
            except (Refused, subprocess.TimeoutExpired) as error:
                problems.append(f"stop failed: {getattr(error, 'detail', 'timeout')}")
        stop_unit("pcap", sandbox)
        record["pcap_closed"] = True
        if not problems:
            try:
                qm("rollback", sandbox["vmid"], sandbox["snapshot"], timeout=600)
            except (Refused, subprocess.TimeoutExpired) as error:
                problems.append(f"rollback failed: {getattr(error, 'detail', 'timeout')}")
        if not problems:
            try:
                problems += clean_problems(sandbox)
            except (Refused, subprocess.TimeoutExpired) as error:
                problems.append(f"verification failed: {getattr(error, 'detail', 'timeout')}")
        state["current"] = None
        if problems:
            state["quarantine"] = {"reason": "; ".join(problems)[:400], "run": run_id, "utc": utc()}
            record.update(state="quarantined", verified=False, problems=problems)
            save_sandbox(sandbox["id"], state)
            save_run(record)
            isolate(sandbox)
        else:
            record.update(state="reverted", verified=True, reverted_utc=utc())
            save_sandbox(sandbox["id"], state)
            save_run(record)
    log("reverted" if not problems else "quarantined", sandbox=sandbox["id"], run=run_id, reason=reason, problems=problems)
    return record


def isolate(sandbox):
    """A quarantined sandbox must be off with its NIC link down. The watchdog repeats this on every tick."""
    problems = []
    try:
        if vm_status(sandbox) != "stopped":
            stop_vm(sandbox)
    except (Refused, subprocess.TimeoutExpired) as error:
        problems.append(f"stop: {getattr(error, 'detail', 'timeout')}")
    try:
        current = parse_config(qm("config", sandbox["vmid"], timeout=30))
        for key in (key for key in current if re.fullmatch(r"net\d+", key)):
            if "link_down=1" not in current[key]:
                qm("set", sandbox["vmid"], "--skiplock", "1", f"--{key}", current[key] + ",link_down=1", timeout=60)
    except (Refused, subprocess.TimeoutExpired) as error:
        problems.append(f"link down: {getattr(error, 'detail', 'timeout')}")
    if problems:
        log("isolate_failed", sandbox=sandbox["id"], problems=problems)
    return problems


def clear(config, sandbox):
    """Operator only (root on the host): roll back again and lift the quarantine only if that verifies."""
    with Lock(sandbox["id"]):
        state = sandbox_state(sandbox["id"])
        if state.get("current"):
            raise Refused("sandbox_busy", f"run {state['current']} is live; revert it first")
        if vm_status(sandbox) != "stopped":
            stop_vm(sandbox)
        qm("rollback", sandbox["vmid"], sandbox["snapshot"], timeout=600)
        problems = bridge_problems(sandbox) + clean_problems(sandbox)
        if problems:
            state["quarantine"] = {"reason": "; ".join(problems)[:400], "utc": utc()}
        else:
            state["quarantine"] = None
        save_sandbox(sandbox["id"], state)
    log("clear", sandbox=sandbox["id"], problems=problems)
    return {"type": "result", "ok": not problems, "problems": problems, "sandbox": sandbox["id"]}


def heartbeat(config, sandbox, run_id):
    with Lock(sandbox["id"]):
        record = load_run(sandbox["id"], run_id)
        if record.get("state") in LIVE and sandbox_state(sandbox["id"]).get("current") == run_id:
            record["heartbeat_deadline"] = min(record["hard_deadline"], CLOCK() + config["limits"]["heartbeat_seconds"])
            record["heartbeat_deadline_utc"] = utc(record["heartbeat_deadline"])
            save_run(record)
    return {"type": "result", "ok": True, **public_run(record)}


def collect(config, sandbox, run_id, out):
    """Harvests now if the sample is still running, then streams every file, outside the lock."""
    if sandbox_state(sandbox["id"]).get("current") == run_id and load_run(sandbox["id"], run_id).get("state") == "detonating":
        stop_unit("launch", sandbox)
    with Lock(sandbox["id"]):
        record = load_run(sandbox["id"], run_id)
        if record.get("state") == "detonating" and sandbox_state(sandbox["id"]).get("current") == run_id:
            hold(config, sandbox, record)
        elif record.get("state") in ("preparing", "booting"):
            raise Refused("not_ready", "the sample has not run yet")
        listed, summary = list_files(sandbox, record)
    stream_files(listed, out)
    log("collect", sandbox=sandbox["id"], run=run_id, files=len(listed))
    return {"type": "result", "ok": True, **public_run(record), "manifest": summary}


def watchdog_reason(sandbox, record, now):
    if record.get("state") not in LIVE:
        return None
    if now >= record.get("hard_deadline", 0):
        return "hold_cap"
    if now >= record.get("heartbeat_deadline", 0):
        return "lost_heartbeat"
    if record.get("state") in ("preparing", "booting") and not unit_active("launch", sandbox):
        return "launch_lost"
    if (record.get("state") == "detonating" and now >= record.get("detonate_until", 0) + 180
            and not unit_active("launch", sandbox)):
        return "launch_lost"
    return None


def watchdog(config):
    """Every 30 s: revert runs past their hold cap or heartbeat, and keep quarantined sandboxes off."""
    for sandbox in config["sandboxes"].values():
        try:
            state = sandbox_state(sandbox["id"])
            if state.get("quarantine"):
                isolate(sandbox)
            run_id = state.get("current")
            if not run_id:
                continue
            reason = watchdog_reason(sandbox, load_run(sandbox["id"], run_id), CLOCK())
            if reason:
                revert(config, sandbox, run_id, reason=reason, wait=False,
                       still_due=lambda record, reason=reason: watchdog_reason(sandbox, record, CLOCK()) == reason)
        except Refused as error:
            log("watchdog_error", sandbox=sandbox["id"], code=error.code, detail=error.detail)
        except Exception as error:  # noqa: BLE001 - one sandbox's failure must not stop the others' checks
            log("watchdog_error", sandbox=sandbox["id"], code=type(error).__name__, detail=clean(error, 200))


def status(config, request, out):
    for sandbox in config["sandboxes"].values():
        if request.get("sandbox") not in (None, sandbox["id"]):
            continue
        state = sandbox_state(sandbox["id"])
        emit({"type": "sandbox", "sandbox": sandbox["id"], "vm_status": vm_status(sandbox), "busy": state.get("current"),
              "quarantine": state.get("quarantine"), "clean_snapshot": sandbox.get("snapshot")}, out)
    if request.get("run") is not None:
        return {"type": "result", "ok": True, **public_run(load_run(pick_sandbox(config, request)["id"], request["run"]))}
    return {"type": "result", "ok": True}


def pin(config, sandbox_id, snapshot):
    """Operator only: pin a snapshot as the sandbox's clean state after checking its config."""
    sandbox = dict(config["sandboxes"][sandbox_id], snapshot=snapshot)
    values = parse_config(qm("config", sandbox["vmid"], "--snapshot", snapshot, timeout=30))
    problems = config_problems(values, sandbox)
    if "vmstate" in values:
        problems.append("the snapshot holds RAM; take it with the VM stopped")
    if not values.get("snaptime"):
        problems.append("the snapshot has no time")
    if problems:
        raise Refused("not_clean", "; ".join(problems))
    raw = config["raw"]
    raw["sandboxes"][sandbox_id].update(snapshot=snapshot, config_digest=config_digest(values), snaptime=values["snaptime"])
    write_json(CONFIG, raw, mode=0o640)
    log("pin", sandbox=sandbox_id, snapshot=snapshot, digest=raw["sandboxes"][sandbox_id]["config_digest"])
    return {"type": "result", "ok": True, "sandbox": sandbox_id, "snapshot": snapshot, "snaptime": values["snaptime"],
            "config_digest": raw["sandboxes"][sandbox_id]["config_digest"]}


def serve(config, stream, out):
    source = Input(stream, config["limits"]["input_seconds"])
    request = read_request(source)
    verb = request["verb"]
    sandbox = pick_sandbox(config, request)
    log("request", verb=verb, sandbox=sandbox["id"], run=request.get("run"))
    if verb == "preflight":
        return preflight(config, sandbox)
    if verb == "status":
        return status(config, request, out)
    if verb == "start":
        return start(config, sandbox, request, source)
    if verb == "heartbeat":
        return heartbeat(config, sandbox, request.get("run"))
    if verb == "collect":
        return collect(config, sandbox, request.get("run"), out)
    if verb == "revert":
        discard = request.get("discard", False)
        if not isinstance(discard, bool):
            raise Refused("bad_request", "discard")
        record = revert(config, sandbox, request.get("run"), discard=discard)
        return {"type": "result", "ok": record.get("state") == "reverted", **public_run(record)}
    raise Refused("bad_request", "unknown verb")


def usage():
    return ("usage: prometheus-sandbox [preflight SANDBOX | status | pin SANDBOX SNAPSHOT | revert SANDBOX RUN [--discard]"
            " | clear SANDBOX | watchdog | launch SANDBOX RUN]\n"
            "With no arguments it reads one JSON request on stdin (the forced SSH command).")


def main(argv):
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    os.umask(0o077)
    out = sys.stdout
    try:
        config = load_config()
        if os.environ.get("SUDO_USER"):
            if len(argv) > 1:
                raise Refused("bad_request", "the forced command takes no arguments")
            emit(serve(config, sys.stdin.buffer, out), out)
            return 0
        if os.geteuid() != 0:
            raise Refused("not_root", "run as root")
        args = argv[1:]
        if args[:1] == ["launch"] and len(args) == 3:
            launch(config, config["sandboxes"][args[1]], args[2])
        elif args[:1] == ["watchdog"] and len(args) == 1:
            watchdog(config)
        elif args[:1] == ["preflight"] and len(args) == 2:
            emit(preflight(config, config["sandboxes"][args[1]]), out)
        elif args[:1] == ["status"] and len(args) == 1:
            emit(status(config, {}, out), out)
        elif args[:1] == ["pin"] and len(args) == 3:
            emit(pin(config, args[1], args[2]), out)
        elif args[:1] == ["revert"] and len(args) in (3, 4) and args[3:] in ([], ["--discard"]):
            emit(public_run(revert(config, config["sandboxes"][args[1]], args[2], discard=args[3:] == ["--discard"],
                                   reason="operator")), out)
        elif args[:1] == ["clear"] and len(args) == 2:
            emit(clear(config, config["sandboxes"][args[1]]), out)
        elif not args:
            emit(serve(config, sys.stdin.buffer, out), out)
        else:
            print(usage(), file=sys.stderr)
            return 2
        return 0
    except Refused as error:
        log("refused", code=error.code, detail=error.detail)
        emit({"type": "result", "ok": False, "error": error.code, "detail": error.detail}, out)
        return 1
    except subprocess.TimeoutExpired as error:
        log("timeout", command=str(error.cmd[:2]))
        emit({"type": "result", "ok": False, "error": "timeout", "detail": str(error.cmd[:2])}, out)
        return 1
    except Exception as error:  # noqa: BLE001 - the caller always gets a result line; the log keeps the type
        log("internal_error", type=type(error).__name__, detail=clean(error, 300))
        emit({"type": "result", "ok": False, "error": "internal_error", "detail": type(error).__name__}, out)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
