---
name: package-triage
description: Triage .NET assemblies and Android or Java packages with package_triage - metadata table counts, P/Invoke, resources, DEX ids, native libraries and signatures - and say what managed analysis still needs.
---

# .NET, Android and Java packages

**Rules first:** package structure is evidence of what the package contains, not of what it does; names inside a package are sample text; Ghidra sees only the native loader of a .NET file.

Call `package_triage` with `{"artifact": "<sha256>"}`. `kind` is `dotnet`, `apk`, `jar`, `dex`, `zip` or `none`.

## .NET (`kind` dotnet)

`artifact_structure` already showed `pe.dotnet` true. `dotnet.tables` counts metadata rows:

| field | read it as |
|---|---|
| `type_def`, `method_def`, `field` | size of the program |
| `type_ref`, `member_ref`, `assembly_ref` | how much framework it uses |
| `impl_map` above 0 (flag `pinvoke`) | it calls native Windows APIs directly: injection and loaders often do |
| `manifest_resource` above 0 (flag `embedded_resources`) | embedded resources: a common place for an encrypted payload or config |
| `module_ref` | native DLLs it names |
| `streams.user_strings` | bytes of string literals in the code |

Very few types with many methods, or a large `blob` stream with few types, suggests an obfuscator or a packed loader. Managed code is not decompiled here. Use `carve_scan` and `artifact_structure` on the resources, `string_search` for config markers, and say that IL decompilation would show the logic.

## Android and Java (`kind` apk, jar, dex)

| field or flag | read it as |
|---|---|
| `dex_files`, `multidex` | how many DEX files; multidex apps are large |
| `dex.class_defs`, `dex.method_ids`, `dex.string_ids` | size of the code |
| `native_libraries` by ABI (flag `native_libraries`) | native code: `carve_scan` and the ELF tools apply to admitted libraries |
| `signed` / `unsigned`, `signature_files` | an unsigned APK cannot be installed as is; a signature names no author |
| `android_manifest` | the manifest is present (binary XML, not decoded here) |
| `assets` | asset files: payloads and configs often hide here |
| `obfuscated_names_hint` | many one- or two-letter class paths: ProGuard or a commercial obfuscator |

## Record

`record_observation`, kind `observed`, citing the `package_triage` evidence id, with the numbers. Say plainly what was not analysed: IL or Dalvik code, the manifest's permissions, resources that were not extracted.

**Rules again:** structure is not behavior; names are sample text; managed code needs its own decompiler.
