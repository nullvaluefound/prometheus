# Detonation sandbox

The sandbox is a revertible Windows VM on a Proxmox host, for running a sample and harvesting what it does. This
release includes the VM build and an operator-controlled host controller (phase 0). The Forge model tools
listed in `docs/TOOLS.md` perform static analysis.

## Layout

| Part | Where | Role |
| --- | --- | --- |
| Isolated bridge | Proxmox host, e.g. `vmbr4090` | No physical port, no host address, IPv6 off, no other guest on it |
| Sandbox VM | A full clone of a FLARE-VM baseline snapshot | One NIC on the bridge, the QEMU guest agent, no USB, serial, PCI or SPICE devices, never started at boot |
| Clean snapshot | Taken with the VM stopped (no RAM), pinned by name and config digest | Every run starts from it and every revert returns to it |
| Controller | `/usr/local/sbin/prometheus-sandbox` from `deploy/sandbox/prometheus-sandbox.py` | Fixed verbs over a forced SSH command; drives the VM through `qm` |
| Watchdog | `prometheus-sandbox-watchdog.timer` (every 30 s) | Reverts a run past its hold cap or whose heartbeat stopped |
| Collector | `C:\ProgramData\Prometheus\collector.ps1` in the guest | Runs as SYSTEM through the guest agent: launch, harvest, read |
| Sysmon | `deploy/sandbox/guest/sysmon.xml` | Process, file, registry, network, DNS and injection events; deleted files archived |

The Forge reaches only the controller. The controller reaches the VM only through the hypervisor. The sample's
only network is the isolated bridge.

## Controller protocol

The Forge host holds a dedicated key (mode 0600, outside the state tree). On the Proxmox host its
`authorized_keys` line is `from="FORGE_ADDRESS",restrict,command="sudo -n /usr/local/sbin/prometheus-sandbox"`,
and sudo allows that one command with no arguments. A command the client sends is ignored.

The client writes one JSON request line on stdin and reads JSON lines back. The last line is always
`{"type": "result", "ok": ...}`; a refusal carries `error` (a code) and `detail`. Unknown fields are refused. For
`start`, the sample follows the request line and the client then closes its stdin; the request and the sample must
arrive within `input_seconds` (300 s by default).

| Verb | Request fields | What it does |
| --- | --- | --- |
| `preflight` | `sandbox` | Checks the bridge, the pinned snapshot's config and digest, and the VM's current config. `isolated` is the isolation verdict; `ready` adds "stopped at the clean snapshot and not busy". |
| `start` | `run`, `sha256`, `size`, `name`, `run_as` (`exe`, `dll`, `script`, `document`), `export` (dll only), `elevated`, `network` (`none`), `minutes` | Exactly `size` sample bytes follow the request line. Refused unless preflight passes and the VM is clean. Builds a per-run ISO with the sample and its job file, then a transient unit boots the VM, starts a host-side pcap on the VM's tap, waits for the sample account's session and runs the sample as that account (a scheduled task; `elevated` gives it the full admin token). After `minutes` it harvests guest-side, takes a screenshot and pauses the VM (`held`). |
| `status` | `sandbox`, `run` | One line per sandbox, then the run's state, times and harvest counts. |
| `heartbeat` | `sandbox`, `run` | Pushes the dead-man deadline out by `heartbeat_seconds`, never past the hold cap. |
| `collect` | `sandbox`, `run` | Harvests now if the run is still detonating, then streams every file: a `file` line (name, kind, source, size, SHA-256), `data` lines (base64), and an `end` line with the SHA-256 of the bytes sent. |
| `revert` | `sandbox`, `run`, `discard` | Acts only on the sandbox's live run. Harvests first unless `discard` (within `harvest_seconds`, 600 s by default), then stops the VM, closes the pcap, rolls back to the pinned snapshot and verifies it. A failed verification quarantines the sandbox. |

Run states: `preparing`, `booting`, `detonating`, `held`, `reverting`, then `reverted` or `quarantined`.

Every harvested file is labelled `guest_reported` (Sysmon, PowerShell and System event logs, dropped files,
Sysmon-archived deleted files; the sample could have tampered with them) or `host_observed` (the pcap and the
screenshot). Guest paths and process names are sample-controlled text. Dropped files written by the sample's
process tree come first, then other new files outside known Windows noise. A guest that answers slowly or in
short reads only shortens its own harvest: the harvest has a wall-clock budget, a short read ends a file, and a run
that hits its hold cap is reverted without a guest-side harvest. Caps: 200 files, 64 MiB per file,
256 MiB per run.

Root on the host can also run `prometheus-sandbox preflight SANDBOX`, `status`, `pin SANDBOX SNAPSHOT`,
`revert SANDBOX RUN [--discard]` and `clear SANDBOX`. Clearing a quarantine is only possible there, never over
SSH. The controller logs every request and outcome to
`/var/log/prometheus-sandbox.log` and to each run's `controller.log` under `/var/lib/prometheus-sandbox/runs/`.

## Building a sandbox

1. **Bridge:** back up `/etc/network/interfaces`, add a bridge with `bridge-ports none`, no address and
   `post-up sysctl -w net.ipv6.conf.BRIDGE.disable_ipv6=1`, then `ifreload -a`.
2. **Seed ISO:** download a pinned virtio-win ISO, record its SHA-256, and run
   `deploy/sandbox/build-seed.sh VIRTIO_ISO SHA256 deploy/sandbox/guest /var/lib/vz/template/iso/sandbox-seed.iso`.
   It carries the VirtIO serial driver, the guest agent MSI, the guest scripts and a `SHA256SUMS` file.
3. **Clone:** `qm clone BASE NEW --snapname BASELINE --full --name example-sandbox --storage STORAGE`, from a
   snapshot that predates any case work.
4. **Isolate before first boot:** NIC on the new bridge with `firewall=0` and a new MAC, `agent: 1`,
   `onboot: 0`, `boot: order=ide0`, the seed ISO in the CD drive, no other devices.
5. **In-guest setup (operator):** open the VM's console, sign in, and double-click `install.cmd` on the seed CD;
   it asks Windows for administrator rights and ends with SETUP SUCCEEDED or SETUP FAILED. It checks the seed
   hashes, reports the virtio-win signatures, installs the serial driver and the guest agent (restart the VM if the
   agent does not answer until then), loads Sysmon, places the collector, creates the auto sign-in account samples run as (`morgan`, no
   password), turns off sleep, hibernation, Windows Update and the first sign-in animation, enables PowerShell
   script block logging, and writes a scrub report (names only).
6. **Scrub:** reboot so the sample account signs in once, then run the collector's `scrub-report` and `scrub`
   through the guest agent. It removes SSH and cloud credential folders, key files, browser profiles, credential
   vaults, recent items, shell history and saved sign-in passwords.
7. **Clean snapshot:** run the collector's `prepare-snapshot`, shut down, empty the CD drive, snapshot the VM
   stopped, and pin it with `prometheus-sandbox pin SANDBOX SNAPSHOT`.
8. **Controller:** `deploy/sandbox/install-host.sh FORGE_ADDRESS FORGE_PUBLIC_KEY_FILE`, then add the sandbox to
   `/etc/prometheus-sandbox/config.json` (see `config.example.json`).
9. **Dry run:** `preflight`, then `start` a benign script, `collect`, `revert`, and check that the next
   `preflight` reports `ready`.

## What verified means

A revert is `verified` when the VM is stopped, its current state descends from the pinned snapshot, the current
config equals the snapshot's (ignoring the generation id Proxmox renews on rollback), and the snapshot still has the
pinned config digest and creation time, so a snapshot deleted and re-taken under the same name does not pass. The
config check is an allow-list: one NIC (`net0`) on the sandbox bridge without the firewall flag or a VLAN tag, this
VM's own boot disk, EFI and TPM volumes, one CD drive, a `std`, `cirrus` or `vmware` display, and a fixed set of
plain settings. Anything else (another disk, a passthrough device, a serial port, an unknown option) fails it.
Preflight also refuses a bridge with another port, a device stacked on it (a VLAN or macvlan), a host address,
IPv6, or another VM or container that names it.

Keep the sandbox VM out of backup jobs: a backup locks the VM. The controller stops a quarantined VM even while it
is locked, and the watchdog keeps it stopped with its link down on every tick.

## Recovery and undo

- **Quarantined:** the controller stopped the VM and set its NIC link down. Find the reason in `status`, fix it,
  then `prometheus-sandbox clear SANDBOX`, which lifts the quarantine only after a verified rollback.
- **A run that will not end:** `prometheus-sandbox revert SANDBOX RUN` as root, or `--discard` to skip the harvest.
- **Remove everything:** disable the watchdog timer, delete `/usr/local/sbin/prometheus-sandbox`, the
  `sandbox` user, `/etc/sudoers.d/prometheus-sandbox` and `/etc/prometheus-sandbox`; `qm destroy` the VM; restore
  the backed-up `/etc/network/interfaces` and `ifreload -a`.

## Limits of this phase

- Network profile `none` only: the sample sees a link with no DHCP, gateway or DNS. Name lookups still show up in
  Sysmon and as LLMNR/mDNS frames in the pcap. A simulated internet is a later phase.
- FLARE-VM's tools are on the disk, so evasive samples may stay quiet; read "nothing happened" as inconclusive.
- The guest agent is a channel from a guest the sample controls to the hypervisor's QEMU process. The controller
  bounds every reply and never parses captures or event logs on the host; that happens in the offline Apprentice.
- Hypervisor escape is a residual risk: keep Proxmox patched and give the VM no passthrough or shared devices.
