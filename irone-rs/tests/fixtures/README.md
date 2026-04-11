# OCSF Test Fixtures

Real(ish) OCSF events used for manual rule development and as a reference
catalog for new detection rules. These are **not** yet wired into the
`rule_test_cases` integration test — each rule's embedded `test_cases:`
block is still the source of truth for automated testing.

## Why separate fixtures?

Embedded test events in YAML are convenient for unit tests but they're
painful to evolve:

1. A flat `api.operation: CreateUser` pseudo-event is missing 95% of the
   real OCSF schema. You can't build a filter that depends on a field
   that doesn't exist in the test event.
2. Copy-paste between rule YAMLs drifts over time. A field rename in OCSF
   touches every rule's inline events.
3. Realistic events (with `cloud.region`, `src_endpoint.ip`, `metadata.*`)
   are the only way to catch filter bugs that assume nested fields exist.

Fixtures solve #1 and #2 by centralizing sanitized real events that can
be referenced by path. They don't (yet) solve #3 — that requires
extending `rule_test_cases.rs` to support `fixture:` references in
`events:`, which is tracked as future work.

## Layout

```
irone-rs/tests/fixtures/
├── README.md                # this file
├── ocsf/
│   ├── cloudtrail/          # AWS CloudTrail → OCSF 3002/6003
│   │   ├── root-console-login.json
│   │   ├── stop-logging.json
│   │   ├── get-caller-identity.json
│   │   └── create-access-key.json
│   ├── eks-audit/           # EKS audit logs → OCSF
│   │   └── privileged-pod-create.json
│   └── gcp-audit/           # Google Cloud audit → OCSF
│       └── sa-key-created.json
└── scenarios/               # multi-event attack replay
    └── credential-theft.jsonl
```

Each JSON file contains one OCSF event. The `.jsonl` scenario files
contain one event per line, in chronological order, representing a
multi-stage attack.

## Conventions

1. **Sanitize before committing.** Replace real account IDs with
   `123456789012`, real IPs with RFC 5737 test ranges (`198.51.100.x`,
   `203.0.113.x`, `192.0.2.x`), and real usernames with `e2e-test` or
   `analyst`. No live infrastructure identifiers.
2. **Keep events minimal but valid.** Include enough fields to match
   every filter any rule targeting that event type uses, but don't
   bloat the file with irrelevant OCSF optional fields.
3. **Timestamps are frozen.** Use `2026-01-01T00:00:00Z` style literal
   times so diffs are clean and replays are deterministic.
4. **One-attack-per-scenario.** Scenario files are kill-chain replays,
   not grab-bags. A `credential-theft.jsonl` should walk an attacker
   from initial access through exfiltration in chronological order.

## Using fixtures manually

Until the test runner supports `fixture:` references, use fixtures as:

- **Reference examples** when writing a new rule — copy relevant fields
  into the rule's `test_cases:` block.
- **Interactive debugging** — pipe a fixture through a prototype filter
  in a scratch test (`cargo test -- --nocapture`).
- **Documentation** — new detection engineers can read real OCSF
  structure instead of grepping the Security Lake schema.

## Future: `fixture:` references in test_cases

The intended end state is rule test cases like:

```yaml
test_cases:
  - name: triggers on real root console login
    events:
      - fixture: ocsf/cloudtrail/root-console-login.json
    expected:
      triggered: true
```

This requires extending `parse_events` in
`irone-rs/crates/irone-core/src/detections/test_case.rs` to detect the
`fixture:` key, load the referenced JSON, and flatten nested objects
into dot-path keys compatible with `FieldFilter::matches`.
