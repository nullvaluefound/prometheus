---
name: detection-engineering
description: Turn recorded facts into a YARA rule, test it with test_yara_rule over every artifact in the case, tighten it until it matches what it should, and hand the operator a rule and the detection ideas behind it.
---

# Detection engineering

**Rules first:** a rule rests on facts you recorded; a rule that matches everything detects nothing; you propose rules, and the operator imports them.

## 1. Pick what to anchor on

Choose features you have evidence for, strongest first:

| feature | why it lasts | source |
|---|---|---|
| a decoded config marker, key or format string | changes rarely between builds | `bytes_view`, `artifact_strings` under a grant |
| code bytes of a distinctive routine (decoder loop, API-hash routine) | survives string changes | `ghidra_decompile`, `bytes_view` at the function's offset |
| a crypto or hash constant next to that routine | the author's choice | `crypto_constants` |
| PE traits: imphash, a section count with high entropy, the overlay | cheap pre-filters | `artifact_structure` |
| mutex names, pipe names, user agents, unique paths | specific, but easy to change | indicators (`record_ioc`) |

Avoid common library strings, compiler stubs and Windows API names on their own.

## 2. Write the rule

```
rule Family_Config_Decoder
{
    meta:
        description = "Config decoder: base64, XOR 0x5a, zlib (case evidence <id>)"
    strings:
        $marker = "gate.php?id=" ascii wide
        $xor_loop = { 80 34 0? 5A 4? 3B ?? 72 }   // xor byte ptr [reg+reg], 5Ah; inc; cmp; jb
    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and all of them
}
```

- Name strings `$` plus a word. Use `ascii wide` for text that may be UTF-16.
- Use hex with `??` wildcards for code, so register and address changes still match.
- Allowed modules: `pe`, `elf`, `math`, `hash`, `dotnet`, `string`, `time`. `include` is refused.
- The rule is plain text up to 16384 characters.

## 3. Test it

Call `test_yara_rule` with `{"artifact": "<sha256 of the sample>", "rule": "<rule text>"}`.

| result | means | next |
|---|---|---|
| `compiled` false, `error` `syntax_error`, `undefined_identifier` and so on, with `line` | the rule does not compile | fix that line |
| `target_matched` false | a string or the condition is wrong | check offsets with `string_search`; loosen one string |
| `target_matched` true, `other_artifacts_matched` 0 | matches this sample only | fine for one sample; for a family, test on its siblings in the case |
| `other_artifacts_matched` above 0 | matches other files in the case | good if they are the same family; otherwise tighten |

Which rules and strings matched, and at which offsets, is released only under an operator grant, because a rule's conditions can read the sample's bytes. Without it, test one change at a time and read `target_matched`; the operator can see the offsets by running the same test on the case's Tools tab.

The case's artifacts are the only corpus here. Say in your finding that the rule was not tested against clean software.

## 4. Hand it over

Record the passing test with `record_observation`, citing the `test_yara_rule` evidence id: "Rule Family_Config_Decoder compiles, matches <sha256> and no other case artifact." Then call `propose_finding` with the rule text in the claim or limitations. The operator imports rules into the case. Behavior you saw can also become Sigma or EDR detection ideas in the finding: the command lines, registry keys, files and mutexes, written plainly and defanged.

**Rules again:** anchor rules on recorded facts; test before you propose; the operator imports.
