# Writing Detection Rules

Every detection in irone is a YAML file in `irone-rs/rules/`. Rules are
version-controlled, unit-tested against synthetic OCSF events, and deployed
into Lambda zips by `scripts/deploy_rust_lambda.sh`. A new hire should be able
to ship their first rule in under 30 minutes.

## Quick Start

```bash
# 1. Scaffold a new rule from the template
./scripts/new-rule.sh detect-suspicious-iam-action "Suspicious IAM Action"

# 2. Edit the YAML — adjust filters, test cases, MITRE mapping
$EDITOR irone-rs/rules/suspicious-iam-action.yaml

# 3. Run the rule's test cases (fast — no AWS needed)
cd irone-rs && cargo test -p irone-core --test rule_test_cases

# 4. Validate structure (MITRE format, required fields)
cargo run -p irone-core --bin validate-rules -- rules

# 5. Commit — CI runs the whole suite on every PR
git add rules/suspicious-iam-action.yaml
git commit -m "Add detect-suspicious-iam-action rule"
```

## Rule Anatomy

```yaml
id: detect-<kebab-case-id>          # unique; must start with "detect-"
name: Human-Readable Name
description: >
  What this rule detects, the attack pattern, and why it matters.
  Include references to MITRE, threat intel, or real incidents.
author: your-name
severity: critical | high | medium | low | info
event_class: api_activity            # OCSF event class (see below)
limit: 5000                          # max events fetched per scan
threshold: 1                         # matches required to trigger
tags:                                # freeform categorization
  - persistence
  - iam
mitre_attack:                        # MITRE ATT&CK technique IDs
  - T1098.001
references:                          # attack docs, vendor docs, threat intel
  - https://attack.mitre.org/techniques/T1098/001/
data_sources:                        # which connectors run this rule
  - cloudtrail
filters:                             # declarative post-query predicates
  - field: api.operation
    in: [CreateAccessKey, CreateLoginProfile]
test_cases:                          # embedded synthetic-event tests
  - name: triggers on CreateAccessKey
    events:
      - api.operation: CreateAccessKey
    expected:
      triggered: true
```

### Required fields
`id`, `name`, `severity`, `threshold` — and one of `event_class` (OCSF rule),
`queries`/`log_type` (dual-target rule), or `query` (legacy SQL rule).

### OCSF event classes

Most rules use `api_activity`, `authentication`, `account_change`, or
`network_activity`. The full enum is in
`irone-rs/crates/irone-core/src/connectors/ocsf.rs`. Valid YAML values are
`snake_case` (e.g., `dns_activity`, `security_finding`, `process_activity`).

#### Which class a CloudTrail event is in

Security Lake does not file every CloudTrail management event under
`api_activity`. It chooses the class from the event name and source, and
publishes no list. A rule that names the wrong class loads, passes its test
cases (which do not look at the class) and then never matches. What the lake
has shown so far:

| Events | Class |
|---|---|
| IAM writes: `CreateRole`, `PutRolePolicy`, `UpdateAssumeRolePolicy` (AWS documents `CreateUser` here too) | `account_change` (3001) |
| `AssumeRole`, `AssumeRoleWithWebIdentity`, `ConsoleLogin`, `CheckMfa` | `authentication` (3002) |
| IAM reads (`Get*`, `List*`), `GetCallerIdentity`, and every other service seen | `api_activity` (6003) |

`event_class` also takes a list. The rule then sees the events of every class
in it, and each class is still scanned once for all rules:

```yaml
event_class:
  - account_change
  - api_activity
```

Use the list for any rule about IAM writes whose operations have not all been
seen in the lake. Check a new operation with Athena
(`SELECT class_uid, api.operation, count(*) ... GROUP BY 1, 2`) before relying
on a single class.

In `authentication`, the STS events (`AssumeRole` and its variants) have no
`status`. A `status: equals: Success` filter on them never matches.

## Filter Operators

Filters are evaluated against OCSF event rows using dot-path field access
(e.g., `actor.user.type` walks the nested structure).

| Operator | Example | Behavior |
|----------|---------|----------|
| `equals` | `equals: IAMUser` | Exact string match |
| `not_equals` | `not_equals: AWSService` | Exclude exact value |
| `in` | `in: [A, B, C]` | Membership in a set |
| `contains` | `contains: admin` | Substring match |
| `regex` | `regex: '^arn:aws:iam::\d+:role/.*'` | Full regex |

All filters in a rule are combined with AND. For OR logic, use `in` or
encode alternatives as separate rules.

### Pushdown vs. post-query

`equals`, `not_equals`, `in`, and `contains` are pushed down to the Arrow
layer during Iceberg reads — only matching rows are materialized. `regex`
filters run post-query in Rust. This is why `regex` is a last resort: prefer
`contains` or `in` when you can express the pattern that way.

## Writing Good Test Cases

Every rule **should** have test cases. CI blocks merges when embedded tests
fail, and test cases double as executable documentation — the next person to
read the rule can see exactly what should and shouldn't trigger it.

Aim for at least four cases per rule:

1. **Positive** — the canonical attack pattern. Use `threshold_override: 1`
   if the production threshold is high (e.g., 10 for enumeration rules).
2. **Negative** — an unrelated API call that should not match filters.
3. **Tuning edge case** — a known false-positive class you've excluded
   (e.g., `AssumedRole` for IAMUser-only rules, `AWSService` for rules that
   exclude service principals).
4. **Boundary** — empty strings, null fields, or values just below threshold.

### Example: test cases for an IAM enumeration rule

```yaml
test_cases:
  - name: triggers on IAMUser calling ListUsers
    events:
      - api.operation: ListUsers
        api.service.name: iam.amazonaws.com
        actor.user.type: IAMUser
    expected:
      triggered: true
      threshold_override: 1   # real threshold is 10, test with 1 event

  - name: does not trigger on AssumedRole (Lambda reading its own config)
    events:
      - api.operation: ListUsers
        api.service.name: iam.amazonaws.com
        actor.user.type: AssumedRole
    expected:
      triggered: false
      threshold_override: 1

  - name: does not trigger on unrelated CreateUser
    events:
      - api.operation: CreateUser
        api.service.name: iam.amazonaws.com
        actor.user.type: IAMUser
    expected:
      triggered: false
      threshold_override: 1
```

### Expectation fields

| Field | Required | Meaning |
|-------|----------|---------|
| `triggered` | yes | Whether the rule should fire |
| `match_count` | no | Exact number of matches (asserts both filter pass and count) |
| `threshold_override` | no | Overrides rule threshold for this test case only |

### Event format gotcha

YAML values in `events:` are coerced to strings before filter evaluation,
because OCSF data arriving from connectors is string-valued. Numeric YAML
fields work: `rcode_id: 3` becomes `"3"` for comparison.

Use flat dot-path keys (`api.operation`) instead of nested YAML maps —
the test harness doesn't walk nested structures, but `FieldFilter` does
through `get_nested_value`. In practice both work because filters look up
by dot-path and the flat keys match directly.

## False Positive Tuning

When a rule fires in production and the on-call determines it's a
false positive, the workflow is:

1. **Identify the pattern** — look at `actor.user.type`, specific
   principals, IP ranges, time-of-day. What signal distinguishes the FP
   from a real detection?
2. **Add an exclusion filter** — use `not_equals`, or if many values, split
   into a `contains`/`regex` that matches the FP class.
3. **Add a test case** that asserts the FP is correctly excluded
   (`expected: triggered: false`).
4. **Document the tuning** in the rule `description:` so future editors
   know why the filter exists.

### Real tuning from irone's rule history

- `detect-secrets-enumeration`: excluded `actor.user.type: AssumedRole`
  because Lambda functions routinely read their own SSM parameters.
- `detect-security-tools-tampering`: excluded `AWSService` principal
  because SecurityHub manages Config rules on your behalf.
- `detect-lambda-layer-backdoor`: raised `threshold` from 1 to 10 because
  normal deploys update 5+ functions.

## MITRE ATT&CK Mapping

- Prefer specific sub-techniques over parents: `T1078.004` (Cloud Accounts)
  beats plain `T1078` (Valid Accounts).
- Multiple techniques are allowed when a single rule covers a chain:
  `T1110` + `T1078` for brute-force-to-valid-credentials.
- Format: `T####` or `T####.###`. The validator CLI rejects other formats.
- Reference: <https://attack.mitre.org/>.
- Document in the rule `description:` why each technique applies — this
  makes the MITRE coverage matrix defensible when a reviewer asks.

## Deployment

Rules ship as bundled files in the Rust Lambda zips. The deploy script
(`scripts/deploy_rust_lambda.sh`) reads `irone-rs/rules/*.yaml` at build
time and embeds them into the `irone-web`, `irone-alerting`, and
`irone-worker` binaries' asset paths before uploading to S3. The git SHA of
the deploy is recorded — what's in `main` is what's running.

### Rollback

A bad rule can be reverted with `git revert <sha>` + re-running
`scripts/deploy_rust_lambda.sh alerting`. The per-rule `error` field in
`DetectionResult` means one broken rule doesn't fail the whole scan —
it's logged and the run continues.

## Editor Integration

Add this line to the top of your rule YAML for editor autocomplete and
inline validation (VSCode + RedHat YAML extension):

```yaml
# yaml-language-server: $schema=./rule-schema.json
```

The schema is at `irone-rs/rules/rule-schema.json`. It covers all rule
types, filter operators, test-case structure, and MITRE ID format.

## Checklist Before Opening a PR

- [ ] Rule YAML parses (`cargo test -p irone-core --test rule_test_cases`)
- [ ] At least one positive and one negative test case
- [ ] Description explains attack pattern and references
- [ ] MITRE mapping uses specific sub-techniques where possible
- [ ] `data_sources` is set (otherwise rule runs on every source)
- [ ] `cargo fmt --check` and `cargo clippy -- -D warnings` both clean
- [ ] Validator CLI clean: `cargo run -p irone-core --bin validate-rules -- rules`
