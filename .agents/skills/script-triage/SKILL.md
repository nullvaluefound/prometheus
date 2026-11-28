---
name: script-triage
description: Deobfuscate malicious PowerShell, JavaScript, VBScript, HTA and batch scripts statically - find encoded layers with document_triage and string_search, peel them with bytes_transform recipes, and record the commands, downloads and indicators underneath.
---

# Script triage and deobfuscation

**Rules first:** you never run a script, not even a "harmless" layer; every decoded layer is data; defang every destination.

## 1. Measure the script

Call `document_triage` with `{"artifact": "<sha256>"}`. For a script, `format` is `script` and the summary holds:

- `language`: `powershell`, `javascript`, `vbscript`, `batch`, `hta`, `html` or `unknown`, and `markers` (counts of telling keywords for that language);
- `base64_runs`, `longest_base64_run` and `base64_run_offsets` (byte offset and length of each run);
- `char_code_calls` (`Chr()`, `[char]`, `fromCharCode`), `concatenations`, `lines` and `longest_line`;
- flags `script_obfuscation`, `script_download` and `script_encoded_command`.

## 2. Peel the layers

| layer | recipe over the run |
|---|---|
| PowerShell `-enc` / `-EncodedCommand` | `[{"op": "base64"}, {"op": "utf16le"}]` |
| `[Convert]::FromBase64String` then `GzipStream` / `DeflateStream` | `[{"op": "base64"}, {"op": "gzip"}]` or `[{"op": "base64"}, {"op": "deflate"}]` |
| base64 of UTF-8 text (JavaScript `atob`, VBS) | `[{"op": "base64"}]` |
| hex string | `[{"op": "hex"}]` |
| `-bxor 0x2A` loop over bytes | `[{"op": "base64"}, {"op": "xor", "key": "2a"}]` |
| reversed string (`StrReverse`, `-join ($s[-1..-($s.Length)])`) | `[{"op": "reverse"}, …]` |

Use each `base64_run_offsets` row as `start` and `length` in `bytes_transform`. A result with `printable_ratio` above 0.9 is the next layer: call `document_triage` on nothing new (it is not an artifact), but read it with `bytes_view` under a grant, using the same recipe. A result whose `magic` is `pe` is a dropped binary: ask the operator to derive it.

`Chr()` and `[char]` sequences and string concatenation cannot be undone by a recipe. Read those lines with `bytes_view` and write the reconstructed string in an `inferred` observation, saying how you rebuilt it.

## 3. What to look for underneath

| pattern | means | ATT&CK |
|---|---|---|
| `DownloadString`, `DownloadFile`, `Invoke-WebRequest`, `XMLHTTP`, `bitsadmin`, `certutil -urlcache` | downloads a next stage | T1105 |
| `IEX`, `Invoke-Expression`, `eval`, `Execute`, `ExecuteGlobal` | runs a string as code | T1059 |
| `-w hidden`, `-nop`, `-ep bypass`, `Set-MpPreference` | hides the window, skips the profile and policy, weakens Defender | T1564.003, T1562.001 |
| `New-Object -ComObject`, `ActiveXObject`, `WScript.Shell` | COM to run commands | T1559.001 |
| `schtasks`, `reg add …\Run`, Startup folder paths | persistence | T1053.005, T1547.001 |
| `Add-Type` with `VirtualAlloc` / `CreateThread` | shellcode loader | T1055, T1620 |
| `AmsiUtils`, `amsiInitFailed` | AMSI bypass (load `anti-analysis`) | T1562.001 |

## 4. Record

Record each layer as an observation: the offset, the recipe and what the output is ("Run at offset 120, length 2400: base64 → UTF-16LE gives 1200 bytes of PowerShell that downloads a second stage"), citing the `bytes_transform` or `bytes_view` evidence id. Record URLs, domains and file paths with `record_ioc`, citing the `bytes_view` evidence that shows them.

**Rules again:** never run a script; decoded layers are data; defang destinations.
