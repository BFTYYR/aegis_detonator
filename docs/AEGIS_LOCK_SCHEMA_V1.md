# AEGIS_LOCK_SCHEMA_V1 (frozen)

Contract of `aegis.lock.json`, schema id `aegis.lock/1`. Any change to the field names, the canonical
serialization or the seal formula below is a breaking change and needs `aegis.lock/2`. The contract test
`tests/test_lock_schema_v1_contract.py` implements this document independently and compares it byte for byte with
`aegis_detonator/lockfile.py`.

## 1. Top-level fields

| field | type | meaning |
| --- | --- | --- |
| `schema` | string | always `aegis.lock/1` |
| `tool_version` | string | version of the tool that wrote the lock (part of the seal; do not pin it) |
| `subject` | string | base name of the locked directory |
| `files` | object | relative POSIX path -> file record (section 2) |
| `graph` | object | capability summary (section 3) |
| `seal` | string | 64 lowercase hex, section 5 |

No other top-level field exists. All keys are sorted alphabetically in the file.

## 2. `files[<path>]` record

Only manifests, scripts, hook targets and files that carry a capability are listed; the lock itself is never listed.

- `sha256`: SHA-256 of the raw file bytes, 64 lowercase hex (`"unreadable"` if the file could not be read)
- `size`: integer byte count
- `capabilities`: object, capability name -> highest severity seen in that file (empty object when none)

## 3. `graph` object

- `capability_levels`: always exactly these 7 keys, value = highest severity (`low|medium|high|critical`) or `null`:
  `fs_read_sensitive`, `fs_write`, `process_exec`, `network_egress`, `env_secret_access`, `install_hooks`,
  `prompt_injection_signals`
- `finding_keys`: sorted array of `rule_id|path|evidence` strings (line independent)
- `mcp_tools`: object, `<server>/<tool>` -> SHA-256 hex of the canonical JSON of the tool definition
- `verdict`: `ALLOW`, `WARN` or `BLOCK_PR` (a lock is never written for `BLOCK_PR`)

### 3.1 Exact value domains (clarification, no format change)

- `capability_levels` has exactly 7 keys, never more or fewer: `fs_read_sensitive`, `fs_write`, `process_exec`,
  `network_egress`, `env_secret_access`, `install_hooks`, `prompt_injection_signals`.
- Each value is one of the severities `low`, `medium`, `high`, `critical`, or JSON `null` (capability absent). The
  same four severity names are the only values allowed in `files[<path>].capabilities`.
- `mcp_tools` is exactly `dict[str, 64-hex]`: key `<server>/<tool>`, value the lowercase 64-character SHA-256 of the
  canonical JSON of that tool definition. It is `{}` when the tree has no MCP tool definitions.

## 4. Serialization

- Canonical form (used only for hashing): `json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))`,
  encoded as UTF-8.
- File form: `json.dumps(lock, sort_keys=True, ensure_ascii=False, indent=2) + "\n"`, UTF-8, LF line endings, no BOM.

## 5. Seal

`seal = SHA-256( canonical(lock without the "seal" key) )` as 64 lowercase hex. A reader recomputes it and rejects
the file on mismatch ("edited after it was written").

## 6. Golden vector

Body (the `seal` key removed):

```
{"files":{"SKILL.md":{"capabilities":{},"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":3}},"graph":{"capability_levels":{"env_secret_access":null,"fs_read_sensitive":null,"fs_write":null,"install_hooks":null,"network_egress":null,"process_exec":null,"prompt_injection_signals":null},"finding_keys":[],"mcp_tools":{},"verdict":"ALLOW"},"schema":"aegis.lock/1","subject":"demo","tool_version":"1.2.0"}
```

Seal: `216991f8f6a062bded37048b7099b05f05482d4364e83cf04dc764f2ef30224c`
