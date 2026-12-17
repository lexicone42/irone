# Detection-pipeline benchmarks

Reference snapshots of the `secdash_investigations` DynamoDB table's
`detection_run` records, used to measure and compare the detection
pipeline's performance characteristics over time. Each snapshot is a
flat JSON array of detection_run items with DynamoDB type wrappers
stripped for compactness.

Analyze any snapshot with:

```bash
node scripts/analyze_detection_runs.js scripts/benchmarks/<file>.json
```

## Captured snapshots

### `2026-04-11-pre-scan-cache.json`

24 hours of detection_run records from **2026-04-10 19:03 UTC → 2026-04-11 19:06 UTC**,
captured immediately before commit `961f8a2` redeployed the alerting Lambda
with the multi-source scan cache.

Headline numbers from this snapshot:

- 925 runs
- 37 distinct rules (cloudtrail only — the pre-fix state)
- 1 distinct source
- mean per-rule execution time: **18,004 ms** (p90 25,917 ms, p99 28,625 ms — at the 30s timeout edge)
- summed exec_ms per run_all: p50 244,334 ms

This is the "before" side of the before/after comparison. Compare
against a post-deploy snapshot captured ~24 hours after the 2026-04-11
alerting Lambda redeploy to see the measured impact of:

1. Shared scan cache (`DetectionRunner::run_all` groups rules by
   event_class and issues one query per group)
2. Multi-source iteration (alerting Lambda scans all 6 Security Lake
   sources instead of hardcoded cloudtrail)
3. Catalog name fixes (vpc-flow-logs, route53-resolver, eks-audit
   rules now run — they were previously dormant due to catalog drift)

## Capturing a new snapshot

Run this one-liner, adjusting `:cutoff` to your desired window start:

```bash
aws dynamodb query \
  --table-name secdash_investigations --region us-west-2 \
  --index-name type-created_at-index \
  --key-condition-expression "record_type = :rt AND created_at > :cutoff" \
  --expression-attribute-values \
    '{":rt":{"S":"detection_run"},":cutoff":{"S":"2026-04-12T00:00:00"}}' \
  --no-scan-index-forward \
  --output json > /tmp/raw-runs.json
```

If the result set exceeds DynamoDB's 1 MB response cap, paginate with
`--exclusive-start-key` from `LastEvaluatedKey` and merge the `Items`
arrays before analyzing.

To commit a post-deploy snapshot, compact it the same way the baseline
was compacted (strip DynamoDB type wrappers), save as
`scripts/benchmarks/YYYY-MM-DD-<label>.json`, and update this README.
