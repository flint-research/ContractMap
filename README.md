# ContractMap

ContractMap shows you the attack surface of a Solidity project or a deployed
contract: every function anyone can call, what guards it, what it calls, and the
proxies and admins behind it.

It reads only. It never signs, sends, or changes anything on chain.

[![ContractMap report listing the entry points of a sample project, with the unguarded Upgradable.destroy() selected and its evidence shown on the right](https://raw.githubusercontent.com/flint-research/ContractMap/main/docs/images/example-report.png)](https://github.com/flint-research/ContractMap/blob/main/docs/images/example-report.png)

This is the [example report](#try-a-saved-report) included in the repository. In
the `Upgradable` contract, `upgradeTo` and `transferOwnership` are limited to the
owner, but anyone can call `destroy()`, which reaches `selfdestruct`. ContractMap
lists it first and shows where in the source it looked for a guard.

## Install

Requires Python 3.12+.

```console
python -m pip install contractmap
```

To work from source instead, see [CONTRIBUTING.md](https://github.com/flint-research/ContractMap/blob/main/CONTRIBUTING.md).

## Try a saved report

The example works offline, without a compiler or RPC endpoint. Run these from a
checkout of this repository, which contains the `examples/` directory.

```console
contractmap validate examples/foundry-analysis.json
contractmap render examples/foundry-analysis.json -o map.html -o report.md -o graph.svg
```

The second command writes three files from the same analysis:

- `map.html`: the interactive report in the screenshot above. Open it in a
  browser and select a row to read its evidence.
- `report.md`: contracts, state-changing functions and observations as Markdown
  tables, for a pull request or audit notes.
- `graph.svg`: a diagram linking contracts to their functions, roles and external
  calls.

For your own project, save one scan with `contractmap scan -o analysis.json`,
then use that file with `render` as many times as needed.

See the [audit and benchmark results](https://github.com/flint-research/ContractMap/blob/main/docs/AUDIT.md) for what changed, how to
reproduce the measurements and where the tool still needs human review.

## Quick start

Map the Foundry or Hardhat project in the current directory:

```console
contractmap scan --allow-build
```

Write an interactive map you can open in a browser:

```console
contractmap scan --allow-build -o map.html
```

Look at a deployed contract. `--rpc` takes any Ethereum JSON-RPC URL (Alchemy,
Infura, your own node):

```console
contractmap scan 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2 --rpc $RPC_URL
```

`--allow-build` lets ContractMap run `forge` or `solc` to compile your code. It
asks because compiling runs a program from your PATH. Without it, ContractMap
only reads build output that already exists.

## What you get

For every contract you can deploy, ContractMap lists each function someone can
call, including the ones it inherits from OpenZeppelin, Solmate or your own
bases. For each one it says who may call it and which state it changes. This is
`contractmap scan -o report.md` on a small fixture in this repository:

| function | access | who can call | writes | declared in |
| --- | --- | --- | --- | --- |
| `Helper.claim(address)` | no guard found | anyone | owner | - |
| `Helper.sweep()` | restricted | owner | - | - |
| `Safe.upgradeTo(address)` | restricted | owner | implementation | Upgradeable |
| `Unsafe.upgradeTo(address)` | no guard found | anyone | implementation | Upgradeable |

`Safe` and `Unsafe` inherit the same `upgradeTo`. `Safe` overrides the
`_authorizeUpgrade` hook with `onlyOwner`; `Unsafe` overrides it with an empty
body. ContractMap follows the internal call into each contract's own hook, so it
gets both right. It does the same for helpers like `_onlyOwner()`.

It then points at what deserves a look first:

```text
Observations
 contract  finding                                                                resolution
 Helper    Entry point with no guard reaches call to an address the caller picks  inferred
           run(address,bytes)
 Unsafe    Anyone can change implementation                                       inferred
           upgradeTo(address)
 Helper    Anyone can change owner                                                inferred
           claim(address)
```

Findings say where to look, not that something is broken. The full list is in
[docs/USAGE.md](https://github.com/flint-research/ContractMap/blob/main/docs/USAGE.md#observations).

Each entry point gets one of four access grades:

| Terminal shows | In JSON | Meaning |
| --- | --- | --- |
| `restricted` | `confirmed` | A modifier or `require` in the source checks the caller. |
| `likely restricted` | `inferred` | A guard exists, but who passes it could not be worked out. |
| `no guard found` | `none_identified` | The source was read and nothing checks the caller. Look at these first. |
| `unresolved` | `unresolved` | There was no source to read. This does not mean unprotected. |

A `restricted` grade means a check exists, not that the check is correct.

## Common tasks

Run the compiler and scanner once to generate the offline viewer, a Markdown
summary and a JSON baseline from exactly the same analysis.

```console
contractmap scan ./my-project --allow-build -o map.html -o report.md -o before.json
```

Repeat `-o` for any combination of `.html`, `.md`, `.json`, `.dot` and `.svg`.
Add `--compact` for a smaller JSON file with the same data and digest.
Use `--format` with a single destination or stdout.

Compare a new scan with a baseline in CI. The first comparison writes a full
report and fails for any change. The second shows how to gate only the
categories your team cares about.

```console
contractmap scan --allow-build -o after.json -q
contractmap diff before.json after.json --strict --exit-code -o changes.md -q
contractmap diff before.json after.json --strict --fail-on function --fail-on role
```

`--strict` checks both reports before comparing them. Exit 4 means a scan
was partial. Exit 2 means the input failed validation or the targets are
incompatible. A change that matches the gate returns 1. Different block
heights on the same address are allowed.

Scan a deployed proxy and also read its verified source, so guards can be graded:

```console
contractmap scan 0x... --rpc $RPC_URL --allow-build
```

To stop typing `--rpc`, copy `.env.example` to `.env` in the directory you run
from and fill in `CONTRACTMAP_RPC_URL=`.

Include library, test and script contracts, which are hidden by default:

```console
contractmap scan --allow-build --all
```

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Done. |
| 1 | Changes matched `--exit-code` or `--fail-on`. |
| 2 | Bad input: wrong path, bad address, missing `--allow-build`, not a JSON analysis. |
| 3 | Something failed: RPC, compiler, forge. |
| 4 | Partial result. Check warnings for skipped artifacts or exhausted budgets. |

## When something looks wrong

- **Everything is `unresolved` on a local project.** Your build output has no
  AST (a plain `forge build` leaves it out). Add `--allow-build` and ContractMap
  rebuilds with `forge build --ast` in a temporary directory. Your `out/` and
  `cache/` are not touched.
- **Everything is `unresolved` on an address.** The contract is not verified, or
  you left out `--allow-build`. Without source, nobody can tell who may call a
  function.
- **`no Solidity compiler found`.** Install Foundry (`foundryup`) or solc, or
  pass `--solc /path/to/solc`.
- **Contracts you expected are missing.** Files under `lib/`, `node_modules/`,
  `test/` and `script/`, and `*.t.sol` / `*.s.sol`, are hidden. Add `--all`.

Run with `--verbose` to see every warning.

## More

- [docs/USAGE.md](https://github.com/flint-research/ContractMap/blob/main/docs/USAGE.md): every command, option, environment variable
  and output format.
- [examples/](https://github.com/flint-research/ContractMap/tree/main/examples): a real analysis of the test fixture, terminal and JSON.
- [CONTRIBUTING.md](https://github.com/flint-research/ContractMap/blob/main/CONTRIBUTING.md): running the tests and checks.

## License

This repository builds on ContractMap by [Flint Research](https://flintresear.ch). See the [MIT license](https://github.com/flint-research/ContractMap/blob/main/LICENSE).
