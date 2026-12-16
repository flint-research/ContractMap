# ContractMap engineering audit

Reviewed the Python package, CLI, saved reports, viewer and test fixtures against
[the original checkout](https://github.com/flint-research/ContractMap/commit/1e6432390a1f044cbc55acb34a23cc74c896241c).
The measurements cover local processing. All provider tests used mocked responses.

[Second-pass timings and memory measurements](#second-pass-against-the-first-upgrade)
compare the current changes with the first revision of the pull request.

## What changed

| Finding | Impact | Fix and regression coverage |
| --- | --- | --- |
| Markdown counted each contract's functions by walking the whole project again. Local graph assembly and observations did similar work. | Large reports spent most of their time counting and regrouping records. | Index functions and roles once. Reuse entry points and stream formatted rows. [Performance tests](../tests/unit/test_performance.py) bound the number of passes. |
| Sorting for export copied the whole graph and wrote through shared contract objects. | Rendering could reorder the caller's data. Building a digest also serialized and parsed JSON unnecessarily. | Copy only the objects being reordered for read-only use. Preserve independent copies for API callers. Tests check nested data and canonical digest compatibility. |
| Stable IDs were counted as unchanged even when their fields changed. | A return type or mutability edit could pass a change gate. | Compare fields on shared IDs, account for changed records and keep set ordering out of the result. [Report tests](../tests/unit/test_reports.py) cover CLI gates and unchanged counts. |
| Partial and incompatible reports could give the same exit status as an ordinary comparison. | CI could accept an incomplete baseline. | Add explicit integrity checks and strict mode. Keep ordinary comparison available for older reports. |
| A single artifact was parsed twice. Empty Hardhat build-info directories hid usable files. Malformed files could be dropped silently. | Extra parsing and missing contracts with no warning. | Parse once, fall back to ordinary artifacts and report incomplete inputs. [Artifact tests](../tests/unit/test_artifacts.py) cover these cases. |
| Retries and queued reads could exceed the request budget. Response limits were checked after buffering or absent. | More provider traffic and memory use than configured. | Count each physical request inside the semaphore. Enforce limits during streaming. [Limit tests](../tests/unit/test_limits.py) cover retries, concurrency and both source providers. |
| Project settings and provider errors could affect unrelated process settings or diagnostics. | Unexpected runtime behavior and unnecessary exposure of provider data. | Restrict dotenv keys, remove provider error text and redact URL credentials. Reject invalid limits and malformed ABI offsets. |
| Large registers had a single “show all” option. Report strings could interfere with template interpolation. | Slow browsing and unreliable rendering of untrusted labels. | Paginate the register, precompute search strings, use one substitution pass and bind inline code to its hash. See [export tests](../tests/unit/test_export_safety.py) and the [browser check](../scripts/check_viewer.py). |

## First pass against the original checkout

Linux x86-64, CPython 3.12.16 and Pydantic 2.13.4. Each number is the median
of five calls in one process. Both revisions used the same environment and
the same generated combined JSON artifact. Each contract has five view and
five nonpayable functions. The graph budget fits every contract and function.
The scan measurement includes file loading, analysis, graph construction and
digest generation. The combined measurement also renders Markdown in memory.
Neither includes Python startup, disk output, compilation or network latency.

| Operation | 100 contracts before → after | 1,000 contracts before → after | Speedup at 1,000 |
| --- | ---: | ---: | ---: |
| Local scan | 193.80 → 83.42 ms | 5,008.28 → 1,773.35 ms | 2.82× |
| Digest | 66.53 → 21.15 ms | 1,404.06 → 431.56 ms | 3.25× |
| JSON export | 101.87 → 63.97 ms | 1,665.73 → 859.32 ms | 1.94× |
| HTML export | 72.39 → 17.33 ms | 1,733.60 → 539.92 ms | 3.21× |
| Markdown export | 15.78 → 0.68 ms | 2,916.55 → 13.62 ms | 214.17× |
| Scan and Markdown export | 238.40 → 76.34 ms | 7,566.34 → 2,321.53 ms | 3.26× |

Each row was timed separately. Scheduling and garbage collection can make a
combined median smaller than a component median. The semantic digest and
normalized JSON checksum matched the baseline at both sizes. HTML and Markdown
changed intentionally to handle escaping, pagination and diagnostics.

The checked-in Foundry fixture is much smaller. Across 31 calls, scan time was
8.15 ms before and 8.13 ms after. Both runs produced 6 contracts, 19 functions
and 33 edges. Their digests matched, and strict comparison found no changes.

## Reproduce the benchmark

From the repository root in an activated development environment on Linux or
macOS, use the same script for both revisions. The commands below run the large
fixture. Add `--contracts 100` to both commands for the smaller case.

```console
git worktree add --detach ../contractmap-base 1e6432390a1f044cbc55acb34a23cc74c896241c
PYTHONPATH=../contractmap-base/src python scripts/benchmark.py --repeat 5
PYTHONPATH=src python scripts/benchmark.py --repeat 5
git worktree remove ../contractmap-base
```

## Second pass against the first upgrade

The baseline for this section is [145b6bc](https://github.com/flint-research/ContractMap/commit/145b6bc43b4fd2c5b2ba364fe970138bbff96ad8), the previous head of this pull request.
The repeated signature workload keeps ten names across 1,000 contracts.
The distinct signature workload gives all 10,000 functions different names.
The second case measures how much of the gain survives without cache reuse.

### Results

Each cell shows **previous → upgraded** in milliseconds. Each time is the median
of five calls. The second run reverses the order of the two checkouts. Ratios
are the range of the two paired measurements, calculated before rounding.
Both runs use the Linux and Python environment above, with orjson 3.13.0.
These are in-process measurements. File output is measured separately below.

| Repeated signatures | Previous first | Upgraded first | Speedup |
| --- | ---: | ---: | ---: |
| Scan | 1,885.66 → 1,271.25 | 1,736.93 → 1,335.07 | 1.30–1.48× |
| Digest | 426.51 → 227.86 | 412.69 → 140.28 | 1.87–2.94× |
| JSON | 722.15 → 144.57 | 709.27 → 160.33 | 4.42–5.00× |
| HTML | 602.68 → 206.79 | 582.68 → 181.85 | 2.91–3.20× |
| Markdown | 9.75 → 11.30 | 12.30 → 11.72 | 0.86–1.05× |
| Scan + JSON | 2,317.32 → 1,626.73 | 2,510.88 → 1,594.10 | 1.42–1.58× |
| Scan + Markdown | 1,818.73 → 1,483.22 | 2,155.98 → 1,400.95 | 1.23–1.54× |

| Distinct signatures | Previous first | Upgraded first | Speedup |
| --- | ---: | ---: | ---: |
| Scan | 1,870.00 → 1,786.96 | 1,933.42 → 1,575.34 | 1.05–1.23× |
| Digest | 533.60 → 204.20 | 565.41 → 191.92 | 2.61–2.95× |
| JSON | 789.10 → 202.26 | 777.51 → 165.87 | 3.90–4.69× |
| HTML | 662.79 → 229.26 | 674.72 → 218.94 | 2.89–3.08× |
| Markdown | 28.19 → 15.46 | 26.71 → 16.46 | 1.62–1.82× |
| Scan + JSON | 2,525.01 → 2,180.00 | 2,684.80 → 1,880.07 | 1.16–1.43× |
| Scan + Markdown | 1,904.96 → 1,909.55 | 2,064.22 → 1,778.59 | 1.00–1.16× |

The semantic digest and SHA-256 checksums of the normalized JSON, Markdown and
HTML matched across all four executions for each input. The script normalizes
the temporary target path, generation time and duration before printing checksums.
It checks that the graph fits its budget. Tests independently compare the JSON
bytes with the original whole-document encoder, including non-ASCII text,
large integers and small floating-point values.

There is no consistent additional Markdown speedup on the repeated input.
The Markdown formatter itself was unchanged. For distinct signatures,
one scan plus Markdown run was 4.58 ms slower (0.24%). On the checked-in Foundry project,
31 calls gave a baseline median of 7.30 ms. The upgraded scan took 7.59 ms
in the first run and 6.84 ms after the final graph optimization. All scans
contained the same 6 contracts, 19 functions and 33 edges. Their digests matched and
strict comparison exited 0. No improvement is claimed for that small fixture.

### Work avoided

- Local analysis used to hash each ordinary signature twice. One digest now
  supplies both identifiers. A 2,048-entry cache is discarded after the scan.
  On the generated fixtures, the 20,000 signature hashes fall to 10 on the
  repeated input and 10,000 on the distinct input.
- The exporter and digest generator now serialize up to 256 top-level records
  at a time. The CLI writes JSON chunks to a temporary file before renaming it.
  The Python `to_json` convenience function still returns a complete string.
  Memory still depends on the graph, sorted lists and largest individual records.
- In three fresh Linux processes per checkout, median peak resident memory for
  fixture generation, a full scan and a default JSON file export fell from
  223,088 to 95,548 KiB (57.2% less). This includes Python startup and input
  loading. The output was 17,589,633 bytes on both sides.
- One invocation of `scan -o report.md -o map.html -o analysis.json` reuses the
  same analysis for every format. The CLI tests count scanner invocations
  and check output conflicts before scanning. `--compact` removes optional
  JSON whitespace and keeps every field. The normalized repeated input
  produced 17,589,589 bytes by default and 12,574,319 with `--compact` (28.5% less).

### Local graph scaling

The original call lookup walked all declarations for every internal call.
The new index groups implemented declarations by name in lineage order.
An isolated synthetic test pairs each caller with one distinct leaf and
checks the propagated result. It excludes parsing, graph export and startup.
With 10,000 declarations and 5,000 lookups the old loop visited 50 million
declarations. The index needs one pass over the declarations and one matching
candidate per lookup. Overloads can still have multiple candidates.

| Declarations | Calls | Previous (ms) | Upgraded (ms) | Speedup |
| ---: | ---: | ---: | ---: | ---: |
| 1,000 | 500 | 9.608 | 0.866 | 11.09× |
| 10,000 | 5,000 | 1,094.961 | 11.312 | 96.80× |
| 20,000 | 10,000 | 5,179.011 | 33.736 | 153.52× |
| 20,000, reversed order | 10,000 | 5,362.363 | 41.452 | 129.36× |

These are medians of five calls to `resolve_surface` on synthetic inputs.
The speedup above 100× applies only to the 20,000-declaration graph.
The first indexed implementation took 107.003 ms at that size. Reusing the
original write lists until replacement and avoiding unnecessary indexes for
contracts without bases reduced allocation further.

For correctness, [check_graphs.py](../scripts/check_graphs.py) builds 1,500
deterministic graphs with overlapping names, cycles, multiple bases and
unresolved references. All 1,500 output checksums matched the prior revision.
This checks compatibility with previous behavior. It cannot establish that the
previous behavior was correct for every Solidity program.

### Verify this comparison

Use the current benchmark script with both source directories. The commands
below assume a Linux development environment with the current dependencies.

```bash
git worktree add --detach ../contractmap-round1 145b6bc43b4fd2c5b2ba364fe970138bbff96ad8
for src in ../contractmap-round1/src src src ../contractmap-round1/src; do
  PYTHONPATH="$src" python scripts/benchmark.py --repeat 5
  PYTHONPATH="$src" python scripts/benchmark.py --repeat 5 --unique-signatures
done
for src in ../contractmap-round1/src src; do
  for n in 1000 10000 20000; do
    PYTHONPATH="$src" python scripts/benchmark.py --call-graph "$n" --repeat 5
  done
  for run in 1 2 3; do
    PYTHONPATH="$src" python scripts/benchmark.py --peak-rss
  done
done
# Bash process substitution compares a checksum per seed.
diff -u <(PYTHONPATH=../contractmap-round1/src python scripts/check_graphs.py) \
        <(PYTHONPATH=src python scripts/check_graphs.py)
git worktree remove ../contractmap-round1
```

The timing tables measure the local processing changes. Strict loading separately
checks for duplicate JSON keys before validating field types and the stored
digest. This adds a parsing pass for `validate`, `render --strict` and
`diff --strict`. It keeps malformed values from silently turning into valid
scores or a different completeness state.

## Remaining limits

- These fixtures measure many small contracts. A project dominated by compiler
  work, a few large contracts, or live RPC latency will behave differently.
- The report checksum excludes metadata, including completeness, and resolved
  paths. It provides no signature or origin check. Use trusted CI artifacts.
- The comparison can only assess recorded fields. Source locations, free-form
  explanations and line changes alone are outside the change gate.
- Solidity analysis remains heuristic. Internal call resolution uses names and a
  bounded traversal. Overloads, complex inheritance and library-mediated writes
  still require manual review. A missing guard in the report is inconclusive.
- `--allow-build` permits running external tools. Use a disposable build
  environment for unfamiliar projects. The CLI does not sandbox compilers.
