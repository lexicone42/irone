#!/usr/bin/env bash
# Scaffold a new detection rule from a template.
#
# Usage:
#   ./scripts/new-rule.sh <rule-id> [<rule-name>]
#
# Examples:
#   ./scripts/new-rule.sh detect-suspicious-iam-action "Suspicious IAM Action"
#   ./scripts/new-rule.sh detect-rds-public-snapshot
#
# The script creates irone-rs/rules/<slug>.yaml with placeholder fields,
# MITRE-formatted hints, and two test-case templates (positive + negative).

set -euo pipefail

if [ $# -lt 1 ]; then
    cat >&2 <<'USAGE'
Usage: new-rule.sh <rule-id> [<rule-name>]

Examples:
  new-rule.sh detect-suspicious-iam-action "Suspicious IAM Action"
  new-rule.sh detect-rds-public-snapshot

<rule-id> must start with "detect-" and use kebab-case.
USAGE
    exit 1
fi

RULE_ID="$1"

if [[ ! "$RULE_ID" =~ ^detect-[a-z0-9-]+$ ]]; then
    echo "error: rule id '$RULE_ID' must match ^detect-[a-z0-9-]+$" >&2
    exit 1
fi

# Derive a default human-readable name by title-casing the slug
if [ $# -ge 2 ] && [ -n "$2" ]; then
    RULE_NAME="$2"
else
    RULE_NAME=$(echo "${RULE_ID#detect-}" | awk -F- '{
        for (i = 1; i <= NF; i++) {
            $i = toupper(substr($i, 1, 1)) substr($i, 2)
        }
        print
    }' OFS=' ')
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &>/dev/null && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
RULES_DIR="$REPO_ROOT/irone-rs/rules"

if [ ! -d "$RULES_DIR" ]; then
    echo "error: rules directory not found at $RULES_DIR" >&2
    exit 1
fi

SLUG="${RULE_ID#detect-}"
RULE_FILE="$RULES_DIR/${SLUG}.yaml"

if [ -e "$RULE_FILE" ]; then
    echo "error: $RULE_FILE already exists" >&2
    exit 1
fi

AUTHOR=$(git config --get user.name 2>/dev/null || echo "irone contributors")

cat >"$RULE_FILE" <<EOF
# yaml-language-server: \$schema=./rule-schema.json
id: $RULE_ID
name: $RULE_NAME
description: >
  TODO: Describe what this rule detects. Cover the attack pattern, why it
  matters, which stages of the kill chain it represents, and any references
  (MITRE, threat intel, vendor post-mortems, real-world incidents).
author: $AUTHOR
severity: medium  # critical | high | medium | low | info
event_class: api_activity  # authentication | api_activity | network_activity | ...
limit: 5000
threshold: 1
tags:
  - TODO-tag
mitre_attack:
  - T0000  # TODO: replace with a real MITRE technique id (e.g. T1078.004)
references:
  - https://attack.mitre.org/techniques/T0000/
data_sources:
  - cloudtrail
filters:
  # TODO: declarative predicates on OCSF fields (dot-path notation)
  - field: api.operation
    equals: TODO_OPERATION
  - field: api.service.name
    equals: TODO_SERVICE.amazonaws.com

test_cases:
  - name: triggers on the canonical attack pattern
    events:
      - api.operation: TODO_OPERATION
        api.service.name: TODO_SERVICE.amazonaws.com
    expected:
      triggered: true
      match_count: 1

  - name: does not trigger on unrelated activity
    events:
      - api.operation: UnrelatedOperation
        api.service.name: other.amazonaws.com
    expected:
      triggered: false
      match_count: 0
EOF

echo "Created $RULE_FILE"
echo ""
echo "Next steps:"
echo "  1. Edit the rule:       \$EDITOR $RULE_FILE"
echo "  2. Run tests:           (cd irone-rs && cargo test -p irone-core --test rule_test_cases)"
echo "  3. Validate structure:  (cd irone-rs && cargo run -p irone-core --bin validate-rules -- rules)"
echo "  4. Format + lint:       (cd irone-rs && cargo fmt && cargo clippy --workspace -- -D warnings)"
echo "  5. Commit:              git add $RULE_FILE && git commit"
