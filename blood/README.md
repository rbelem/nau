# nau — Blood port

A parallel Blood 0.0.19 rewrite of nau (the Rust CLI that builds Snap
packages from Lua declarations), living in `blood/` alongside the Rust
program. Package name `nau`, namespace `nau`, entry `nau.main`.
GPL-3.0-only, Linux-only. Rust is kept until a future parity gate;
this wave does not remove Rust and does not claim parity (see
"Verification honesty" below).

Living docs for the port: `blood/SCAFFOLD.md` (toolchain pin, working
commands, link-refusal honesty) and the per-module tests in
`blood/src/*.blood`.

## 1. Status per verb family

IMPLEMENTED means the verb is claimed by this wave; NOT YET means the
CLI prints a named not-yet-ported message and exits 2. Nothing below
the IMPLEMENTED line is faked or silently stubbed.

| Verb family | Status | Notes |
|---|---|---|
| `doctor` | IMPLEMENTED | full checks by default (floor + pod + image surface), `--pod` for pod scope; text and `--json` renders |
| `chart check`, `chart eval`, `chart lock`, `chart lint`, `chart deps` | IMPLEMENTED (.nchart only) | new `.nchart` DSL only; no Lua eval anywhere; CLI is single-chart v1 (deps resolves one chart, external requirements report as missing, exit 1); `--offline` accepted as a documented no-op (`.nchart` evaluation touches no network), `--output FILE` honored, else stdout |
| legacy top-level `check`, `eval`, `lock`, `lint`, `deps` | IMPLEMENTED (fold to chart) | old spellings fold to the `chart` verbs above |
| legacy `search`, legacy `index` | NOT YET | named not-yet only, exit 2 |
| legacy `audit`, `versions`, `serve`, `peers`, `export` | NOT YET (exit 2) | named not-yet only; `check`/`eval`/`lock`/`lint`/`deps` above are the only legacy folds |
| `build snap` | IMPLEMENTED (stage pack only) | `snap.yaml` render + `mksquashfs` pack of an existing stage dir; see NOT YET row for the full pipeline |
| `build cache info` | IMPLEMENTED | cache info only |
| `pod list` | IMPLEMENTED | lists packages from a `.nchart` pod doc (v1 CLI resolves no snap docs, so versions render as `!`) |
| `completion` | IMPLEMENTED | generated verb list (`bash`, `zsh`, `fish`) |
| `--help`, `--version` | IMPLEMENTED | also `-h`/`--help`/`help` and `-V`; help carries the full verb grammar, including legacy aliases |
| `chart versions`, `chart audit`, `chart search`, `chart index` | NOT YET (exit 2) | bodies not ported |
| `image build`, `image test`, `image verify` | NOT YET (exit 2) | image signing additionally blocked on RSA/OpenPGP (below) |
| `ship push`, `ship pull`, legacy `push`, legacy `pull` | NOT YET (exit 2) | |
| `peer serve`, `peer browse`, `peer export` | NOT YET (exit 2) | |
| `trust`, `key`, `ca` | NOT YET (exit 2) | explicitly not-ported: Blood has no RSA/OpenPGP (see "Crypto risk") |
| `pool`, `workers`, `build-request` | NOT YET (exit 2) | |
| `runtime` | NOT YET (exit 2) | |
| `pod add`, `pod sync`, `pod refresh`, `pod rollback`, `pod gc`, `pod secrets`, `pod run`, `pod shellenv`, `pod declare`, `pod remove`, `pod update`, `pod rebuild` | NOT YET (exit 2) | only `pod list` is implemented |
| `run` | NOT YET (exit 2) | |
| `test` | NOT YET (exit 2) | |
| `verify-image` | NOT YET (exit 2) | |
| worker verbs | NOT YET (exit 2) | |
| `cache clear`, `cache prune`, `build cache clear`, `build cache prune` | NOT YET (exit 2) | only `build cache info` is implemented |
| `deps fetch` | NOT YET (exit 2) | |
| full snap build pipeline (source fetch, plugins, sandbox) | NOT YET (exit 2) | only the stage-pack slice of `build snap` above is implemented |
| 249 Lua chart migrations | NOT YET (exit 2) | `pkgs/*.lua` are broken by design this wave; not migrated (see "Lua breakage") |
| RSA/OpenPGP anything | NOT YET (exit 2) | absent from Blood 0.0.19; gap named, not faked |

## 2. `.nchart` grammar (v1)

Charts are `.nchart` files (never `.blood` inside the package, so the
Blood compiler does not try to compile chart files as source). The
parser lives in `blood/src/chart.blood`; its inline tests are the
executable grammar spec — see `test "chart parses a hello snap"`,
`test "chart parses a pod doc"`, `test "chart parses nested apps
table"`, and the `chart ... reports its line` error tests in that file.

Grammar v1:

    file   = block EOF
    block  = ident '{' field* '}'
    field  = key '=' value
    value  = string | number | true | false | list | table
    list   = '[' (value (',' value)* ','?)? ']'
    table  = '{' field* '}'

- Exactly one top-level block per `.nchart` file, then EOF. Its kind
  is `snap`, `image`, or `pod`. Anything else — including a second
  block — is a parse error.
- Keys are identifiers or strings; keys are normalized `-` to `_`
  (so `build-packages` reads back as `build_packages`).
- Comments: `//` and `#`, to end of line.
- Strings: `"..."` with escapes `\"`, `\\`, `\n`, `\t` only.
- Numbers: int/decimal, including exponent, leading-dot and trailing-dot forms (see `test "chart parses exponent and leading-dot numbers"`), parsed to `Num(f64)`. CRLF input is accepted; an empty block (`snap {}`) parses.
- Lists allow a trailing comma and may be empty. A leading BOM and
  form-feed whitespace are skipped (see `test "chart skips BOM and
  form feed whitespace"`).
- Parse errors are `"line N: ..."` (unterminated string/block/list,
  unknown kind, missing `=`, unexpected character, invalid escape).

Accessors (`blood/src/chart.blood`): `snap_name`, `snap_version`,
`snap_source` (field `source`, else `url`, else `""`),
`chart_requires` (`requires` | `build_packages` | `build-packages`),
`chart_packages` (list of strings, or `{ name = ... }` tables).
Worked examples: `blood/examples/hello.nchart`,
`blood/examples/pod.nchart`.

## 3. Lua breakage: the 249 `pkgs/*.lua` charts are NOT migrated

The Blood-native chart DSL replaces Lua (human decision 2, below).
All 249 `pkgs/*.lua` charts are broken by design in this wave: the
Blood program has no Lua interpreter and no `luau`/`lua` eval anywhere,
so `.lua` charts do not load. Charts must be rewritten by hand to
`.nchart`; this wave ships migration notes and migrated examples only.
Full 249-chart migration is explicitly NOT claimed.

Concept, before (`pkgs/h/hello.lua`, trimmed):

```lua
return {
    default = snap {
        name = "hello",
        version = "2.10",
        summary = 'GNU Hello, the "hello world" snap',
        source = "http://ftp.gnu.org/gnu/hello/hello-2.10.tar.gz",
        apps = {
            hello = app {
                command = "bin/hello",
            },
        },
    },
}
```

After (`blood/examples/hello.nchart`, comments omitted):

```
snap {
  name = "hello"
  version = "2.10"
  summary = "Hello, world!"
  source = "https://ftp.gnu.org/gnu/hello/hello-2.10.tar.gz"
  build_packages = ["make"]
  apps = {
    hello = {
      command = "bin/hello"
    }
  }
}
```

The `.nchart` form carries the same concept (one snap block, named
fields, an `apps` table whose `hello` app runs `bin/hello`) in the new
grammar. It is a concept migration example, not a claim that every
field of all 249 Lua charts converts mechanically.

## 4. Crypto risk (recorded human decisions)

Human decision 2 (DSL), verbatim:

> DSL: Blood-native chart DSL replaces Lua (iii). 249 pkgs/*.lua charts are broken by
> design; migration tooling/notes + migrated examples only this wave (full 249 migration
> is explicitly NOT claimed). Charts use extension .nchart (never .blood inside the
> package, so the Blood compiler does not try to compile chart files as source).

Human decision 3 (crypto), verbatim:

> Crypto: unaudited Blood crypto accepted for trust/image (iii), risk recorded in contract
> + README + report. Do NOT substitute gpg/FFI without a NEEDS. Blood has no RSA/OpenPGP:
> trust verbs therefore stay explicitly not-ported this wave (gap named, not faked).

Recorded risk, in plain terms: the accepted crypto is unaudited,
pre-alpha Blood crypto. That risk is accepted for trust/image work by
decision 3, but this wave does not use it to fake the missing pieces:
Blood 0.0.19 has no RSA and no OpenPGP, so trust/image signing is
unported this wave: trust verbs and image signing/verifying stay
explicitly not-ported (NOT YET, exit 2 in the table above). No `gpg`/FFI substitute is wired in without a NEEDS.

## 5. Verification honesty

- This wave is verified Blood-only plus static axes: `blood test` and
  `blood check` with real execution (`executed > 0`, `refused = 0`),
  under `BLOOD_NO_VERDICT_CACHE=1` so cached-only verdicts do not
  count as passes. Executed/passed/refused counts are quoted verbatim
  in the wave report.
- `blood lint` is a separate axis from `blood check`: green check does
  not imply green lint. Its exit code and finding count are quoted
  verbatim in the wave report, never paraphrased as clean unless it
  exits 0 (see `blood/SCAFFOLD.md`).
- The Rust gate and any pool-worker heavy parity run are UNPROVEN for
  this wave: no cargo/workspace builds were run (heavy compiles are
  pool-only, and no pool window was available). That is reported as
  unproven, not as done.
- No parity with the Rust program is claimed. Rust removal happens
  only at a future parity gate, once a later wave proves equivalence;
  this wave explicitly does not remove Rust.

## 6. How to run

From the repo root (the `test:blood` / `check:blood` devbox scripts
encode the full SCAFFOLD env: lld glob `/nix/store/*-lld-*/bin`
prepended if present, else the recorded lld store path;
`BLOOD_CC=$(command -v clang)` with clang-wrapper glob and recorded
clang store-path fallbacks -- `command -v clang` (like
`BLOOD_CC=$(which clang)`) expands empty in this repo's devbox
profile, which carries no clang package, so the shorthand alone
refuses; and `BLOOD_NO_VERDICT_CACHE=1`):

    env -u LD_LIBRARY_PATH devbox run -- test:blood
    env -u LD_LIBRARY_PATH devbox run -- check:blood

`test:blood` runs `cd blood && blood test`; `check:blood` runs the
same plus `blood check`. The equivalent direct form (see `blood/SCAFFOLD.md`
for why each piece is needed on this host):

    env -u LD_LIBRARY_PATH devbox run -- bash -c 'export PATH="/nix/store/7sqyvzclcjwy7jrflx4v62pbqchb08i0-lld-21.1.8/bin:$HOME/.blood/bin:$PATH"; export BLOOD_CC=/nix/store/2lpivvfc9izw43sgwivn6kxjail5c560-clang-wrapper-21.1.8/bin/clang; export BLOOD_NO_VERDICT_CACHE=1; cd blood && blood test'

Plain `devbox run -- bash -c 'cd blood && blood test'` refuses at
emit on this host (exit 2, `executed=0`, every picked test refused
with `could not start clang`): no reachable clang and no `ld.lld`
in the plain devbox env. The `BLOOD_CC=$(which clang)` shorthand
refuses the same way (`executed=0`, all picked tests refused, exit
2) because it expands empty inside devbox. Do not report either
plain form as green, and never count a cached-only verdict
(`executed=0`) as a pass.