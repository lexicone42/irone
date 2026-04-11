#!/usr/bin/env node
//
// Analyze a window of detection_run records from the secdash_investigations
// DynamoDB table. Used to produce before/after comparisons when validating
// the scan-cache / multi-source alerting Lambda.
//
// Usage:
//   node scripts/analyze_detection_runs.js <input.json>
//
// To capture a JSON snapshot (paste-able one-liner — fill in the cutoff):
//
//   aws dynamodb query \
//     --table-name secdash_investigations \
//     --region us-west-2 \
//     --index-name type-created_at-index \
//     --key-condition-expression "record_type = :rt AND created_at > :cutoff" \
//     --expression-attribute-values \
//       '{":rt":{"S":"detection_run"},":cutoff":{"S":"2026-04-11T00:00:00"}}' \
//     --no-scan-index-forward \
//     --output json > /tmp/runs-24h.json
//   node scripts/analyze_detection_runs.js /tmp/runs-24h.json
//
// For paginated windows larger than DynamoDB's 1MB response cap, repeat the
// query with `--exclusive-start-key` from the previous `LastEvaluatedKey`
// and merge the `Items` arrays before passing to this script.

const fs = require('fs');

function unwrapDdb(item) {
  const out = {};
  for (const [k, v] of Object.entries(item)) {
    if ('S' in v) out[k] = v.S;
    else if ('N' in v) out[k] = Number(v.N);
    else if ('BOOL' in v) out[k] = v.BOOL;
    else if ('NULL' in v) out[k] = null;
    else out[k] = v;
  }
  return out;
}

function pct(vals, p) {
  if (!vals.length) return 0;
  const sorted = [...vals].sort((a, b) => a - b);
  return sorted[Math.min(Math.floor(sorted.length * p), sorted.length - 1)];
}

function mean(vals) {
  if (!vals.length) return 0;
  return vals.reduce((a, b) => a + b, 0) / vals.length;
}

// Accept three shapes:
//   1. Raw DynamoDB query output:       { Items: [ { field: { S: "v" } } ] }
//   2. Compacted checked-in benchmark:  { items: [ { field: "v" } ] }
//   3. A bare array of compacted items: [ { field: "v" } ]
//
// Compacted shape items skip the `unwrapDdb` step because they're already
// flat — we detect by checking if the first entry's first field is an
// object with a type-code key (S/N/BOOL/NULL).
function loadFromFile(path) {
  const raw = fs.readFileSync(path, 'utf8');
  const parsed = JSON.parse(raw);
  const items = Array.isArray(parsed) ? parsed : parsed.Items || parsed.items || [];
  if (items.length === 0) return { items: [], alreadyUnwrapped: true };
  const sample = Object.values(items[0])[0];
  const alreadyUnwrapped =
    sample === null ||
    typeof sample !== 'object' ||
    !('S' in sample || 'N' in sample || 'BOOL' in sample || 'NULL' in sample);
  return { items, alreadyUnwrapped };
}

function analyze(runs) {
  console.log('='.repeat(72));
  console.log(`  ${runs.length} detection runs loaded`);
  if (runs.length === 0) {
    console.log('  (nothing to analyze)');
    return;
  }
  const times = runs.map(r => r.created_at).sort();
  console.log(`  Time window: ${times[0]} → ${times[times.length - 1]}`);
  console.log('='.repeat(72));

  // Overall health
  const totalRuns = runs.length;
  const totalTriggered = runs.filter(r => r.triggered).length;
  const totalErrored = runs.filter(r => r.error || r.error_message).length;
  const allExecTimes = runs.map(r => r.execution_time_ms).filter(t => typeof t === 'number');
  const distinctRules = new Set(runs.map(r => r.rule_id)).size;
  const distinctSources = new Set(runs.map(r => r.source_name || '?')).size;

  console.log();
  console.log('## Overall health');
  console.log(`  Total runs:        ${totalRuns}`);
  console.log(`  Distinct rules:    ${distinctRules}`);
  console.log(`  Distinct sources:  ${distinctSources}`);
  console.log(`  Triggered:         ${totalTriggered}  (${(100 * totalTriggered / totalRuns).toFixed(1)}%)`);
  console.log(`  Errored:           ${totalErrored}  (${(100 * totalErrored / totalRuns).toFixed(1)}%)`);
  console.log();
  console.log('  Execution time (ms, all rules):');
  console.log(`    p50 = ${pct(allExecTimes, 0.5).toFixed(0)}`);
  console.log(`    p90 = ${pct(allExecTimes, 0.9).toFixed(0)}`);
  console.log(`    p99 = ${pct(allExecTimes, 0.99).toFixed(0)}`);
  console.log(`    max = ${Math.max(...allExecTimes).toFixed(0)}`);
  console.log(`    mean = ${mean(allExecTimes).toFixed(0)}`);

  // Per-source breakdown
  const bySource = new Map();
  for (const r of runs) {
    const src = r.source_name || '?';
    if (!bySource.has(src)) bySource.set(src, { runs: 0, triggered: 0, exec_times: [] });
    const agg = bySource.get(src);
    agg.runs += 1;
    if (r.triggered) agg.triggered += 1;
    if (typeof r.execution_time_ms === 'number') agg.exec_times.push(r.execution_time_ms);
  }

  console.log();
  console.log('## Per-source breakdown');
  [...bySource.entries()].sort().forEach(([src, agg]) => {
    const ms = agg.exec_times;
    const meanMs = mean(ms);
    console.log(`  ${src.padEnd(22)} runs=${String(agg.runs).padStart(5)}  triggered=${agg.triggered}  mean_exec_ms=${meanMs.toFixed(0)}`);
  });

  // Per-rule aggregates
  const byRule = new Map();
  for (const r of runs) {
    const k = r.rule_id;
    if (!byRule.has(k)) {
      byRule.set(k, {
        rule_id: k,
        rule_name: r.rule_name,
        severity: r.severity,
        source: r.source_name,
        runs: 0,
        triggered: 0,
        exec_times: [],
      });
    }
    const agg = byRule.get(k);
    agg.runs += 1;
    if (r.triggered) agg.triggered += 1;
    if (typeof r.execution_time_ms === 'number') agg.exec_times.push(r.execution_time_ms);
  }

  const ruleArr = [...byRule.values()].map(r => ({
    ...r,
    mean_exec: mean(r.exec_times),
    p90: pct(r.exec_times, 0.9),
    trigger_rate: r.runs ? r.triggered / r.runs : 0,
  }));

  console.log();
  console.log('## Rules that triggered at least once');
  const triggered = ruleArr.filter(r => r.triggered > 0).sort((a, b) => b.triggered - a.triggered);
  if (triggered.length === 0) {
    console.log('  (nothing triggered in window)');
  } else {
    triggered.forEach(r => {
      console.log(`  ${r.rule_id.padEnd(45)} triggered ${r.triggered}/${r.runs}  severity=${r.severity}  src=${r.source}`);
    });
  }

  console.log();
  console.log('## Slowest rules by p90');
  ruleArr.sort((a, b) => b.p90 - a.p90).slice(0, 10).forEach(r => {
    console.log(`  ${r.rule_id.padEnd(45)} p90=${r.p90.toFixed(0).padStart(6)}ms  runs=${String(r.runs).padStart(4)}  src=${r.source}`);
  });

  // Wall time per minute bucket (approximates per-run_all timing)
  const byMinute = new Map();
  for (const r of runs) {
    const t = r.executed_at || r.created_at;
    if (!t) continue;
    const bucket = t.slice(0, 16); // YYYY-MM-DDTHH:MM
    if (!byMinute.has(bucket)) byMinute.set(bucket, { rules: 0, total_exec: 0, max_exec: 0 });
    const agg = byMinute.get(bucket);
    agg.rules += 1;
    agg.total_exec += r.execution_time_ms || 0;
    agg.max_exec = Math.max(agg.max_exec, r.execution_time_ms || 0);
  }

  console.log();
  console.log('## Wall-time implication (per minute-bucket of run_all invocations)');
  const bucketList = [...byMinute.values()];
  console.log(`  Buckets observed: ${bucketList.length}`);
  if (bucketList.length > 0) {
    const totals = bucketList.map(v => v.total_exec);
    const maxes = bucketList.map(v => v.max_exec);
    const counts = bucketList.map(v => v.rules);
    console.log(`  Rules per invocation: mean=${mean(counts).toFixed(1)}  min=${Math.min(...counts)}  max=${Math.max(...counts)}`);
    console.log(`  Summed exec_ms per run: p50=${pct(totals, 0.5).toFixed(0)}  p90=${pct(totals, 0.9).toFixed(0)}`);
    console.log(`  Slowest rule per run:   p50=${pct(maxes, 0.5).toFixed(0)}  p90=${pct(maxes, 0.9).toFixed(0)}`);
  }

  console.log();
}

// ---- main ----
if (process.argv.length < 3) {
  console.error('Usage: node scripts/analyze_detection_runs.js <input.json>');
  console.error('');
  console.error('Capture the input with:');
  console.error('  aws dynamodb query \\');
  console.error('    --table-name secdash_investigations --region us-west-2 \\');
  console.error('    --index-name type-created_at-index \\');
  console.error('    --key-condition-expression "record_type = :rt AND created_at > :cutoff" \\');
  console.error('    --expression-attribute-values \\');
  console.error("      '{\":rt\":{\"S\":\"detection_run\"},\":cutoff\":{\"S\":\"2026-04-11T00:00:00\"}}' \\");
  console.error('    --no-scan-index-forward \\');
  console.error('    --output json > /tmp/runs-24h.json');
  process.exit(1);
}

const { items, alreadyUnwrapped } = loadFromFile(process.argv[2]);
const runs = alreadyUnwrapped ? items : items.map(unwrapDdb);
analyze(runs);
