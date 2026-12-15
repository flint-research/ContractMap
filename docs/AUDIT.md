# ContractMap engineering audit

Reviewed the Python package, CLI, saved reports, viewer and test fixtures against
[the original checkout](https://github.com/flint-research/ContractMap/commit/1e6432390a1f044cbc55acb34a23cc74c896241c).
The measurements cover local processing. All provider tests used mocked responses.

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

## Measurements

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
