# Blood scaffold (u1)

Parallel Blood rewrite of nau (Rust kept until the final parity gate; this
wave does not remove Rust). The package skeleton came from `blood new`;
`src/main.blood` started as the template stub and was then replaced
wholesale by u8 with the real CLI dispatch. The other
`blood/src/*.blood` modules are owned by their own units (u2-u7).

## Layout

    blood/
      package.blood     Package { name: "nau", version: "0.1.0",
                                  entry: "nau.main" }
      SCAFFOLD.md       this file
      .gitignore        ignores the generated .blood/ store dir
      src/
        main.blood      CLI dispatch (u8; was the u1 template stub):
                        namespace nau, pub fn main() -> u8 needs
                        { std.sys.Fs, std.sys.Env, std.sys.Stdio,
                        std.sys.Process }; inline tests include the
                        retained scaffold smoke test "scaffold greets"

## Provenance and pin

- Blood 0.0.19, verified: `blood --version` ->
  `blood 0.0.19 (#5e13f0cd, store vintage #c0ae8ad1)`, binary at
  `~/.blood/bin/blood` (already installed; not reinstalled, not updated).
  Do not run `blood update` for this wave; the pin is 0.0.19.
- `package.blood` follows a fresh `blood new` template (probe in a
  scratch dir). The historical stub entry signature, from the template
  and `share/skill/examples/hello.blood`, was
  `pub fn main() needs { std.sys.Stdio } fails { std.sys.IoError }`;
  u8's replacement `main` returns `u8` and needs `std.sys.Fs`,
  `std.sys.Env`, `std.sys.Stdio` and `std.sys.Process` (see Layout).
  The template puts `main.blood` at the package root; here it lives at
  `src/main.blood` (Blood discovers `*.blood` recursively under the
  package; no `src` field in `package.blood` is needed).
- No `license` field: neither the `blood new` template nor
  `blood guide packages` (other fields: `trust`, `version`, `src`,
  `batches`, `unloaded`) lists one, and the omission is verified, not
  assumed: adding `license: "GPL-3.0-only"` to a scratch probe package
  makes `blood check` fail (exit 1) with `Package has no field
  'license'`. So none is invented. GPL-3.0-only is stated in the wave
  README (u9), not in the manifest.
- Single namespace `nau`: every `src/*.blood` file starts with
  `namespace nau`; there are no imports, sibling files share the
  namespace. Inline `test "..." { ... }` blocks live in the same file.

## Working commands (verified form on this host)

From the repo root, tests (real execution, no verdict cache):

    env -u LD_LIBRARY_PATH devbox run -- bash -c 'export PATH="/nix/store/7sqyvzclcjwy7jrflx4v62pbqchb08i0-lld-21.1.8/bin:$HOME/.blood/bin:$PATH"; export BLOOD_CC=$(which clang); if [ -z "$BLOOD_CC" ]; then export BLOOD_CC=/nix/store/2lpivvfc9izw43sgwivn6kxjail5c560-clang-wrapper-21.1.8/bin/clang; fi; export BLOOD_NO_VERDICT_CACHE=1; cd blood && blood test -k scaffold'

Typecheck/ownership:

    env -u LD_LIBRARY_PATH devbox run -- bash -c 'export PATH="/nix/store/7sqyvzclcjwy7jrflx4v62pbqchb08i0-lld-21.1.8/bin:$HOME/.blood/bin:$PATH"; export BLOOD_CC=$(which clang); if [ -z "$BLOOD_CC" ]; then export BLOOD_CC=/nix/store/2lpivvfc9izw43sgwivn6kxjail5c560-clang-wrapper-21.1.8/bin/clang; fi; export BLOOD_NO_VERDICT_CACHE=1; cd blood && blood check'

Lint (quote its exit and findings verbatim; see honesty note below):

    env -u LD_LIBRARY_PATH devbox run -- bash -c 'export PATH="/nix/store/7sqyvzclcjwy7jrflx4v62pbqchb08i0-lld-21.1.8/bin:$HOME/.blood/bin:$PATH"; export BLOOD_CC=$(which clang); if [ -z "$BLOOD_CC" ]; then export BLOOD_CC=/nix/store/2lpivvfc9izw43sgwivn6kxjail5c560-clang-wrapper-21.1.8/bin/clang; fi; export BLOOD_NO_VERDICT_CACHE=1; cd blood && blood lint'

Canonical full-suite forms now encoded in `devbox.json` (u9):
`env -u LD_LIBRARY_PATH devbox run -- test:blood` and
`env -u LD_LIBRARY_PATH devbox run -- check:blood` resolve clang the
same way (`command -v clang`, else a `/nix/store/*-clang-wrapper*/`
glob, else the pinned path below) plus the lld store path. The explicit
commands above are the filtered/scaffold forms of the same resolution.

Why each piece is needed on this host:

- `env -u LD_LIBRARY_PATH`: the pod/host env leaks `LD_LIBRARY_PATH`
  into devbox (see AGENTS.md); strip it for every devbox invocation here.
- `~/.blood/bin` on PATH: `blood` 0.0.19 lives only there.
- `BLOOD_CC=$(which clang)` with a store-path fallback inside devbox:
  neither the host PATH nor this repo's devbox profile provides a
  `clang` (`command -v clang` and `type clang` inside `devbox run`
  find nothing; devbox exports `CC=gcc` instead, and `devbox.json`
  carries no clang package). So `BLOOD_CC=$(which clang)` alone
  expands to an empty string here, and `blood test` then refuses
  exactly like the plain form (verbatim: `listed=0 picked=1
  executed=0 passed=0 failed=0 skipped=0 refused=1`, exit 2, "could
  not start clang"); `blood check` alone still prints `ok: check`
  because it does not emit. Blood needs Clang 16+, so when the
  expansion is empty the commands fall back to the pinned store
  clang-wrapper binary (21.1.8) at
  `/nix/store/2lpivvfc9izw43sgwivn6kxjail5c560-clang-wrapper-21.1.8/bin/clang`.
  If that path stops existing, re-resolve with
  `ls /nix/store/*clang-wrapper*/bin/clang` and update this file
  (the `test:blood`/`check:blood` devbox scripts already glob it).
- lld store path on PATH: `ld.lld` 21.1.8 at
  `/nix/store/7sqyvzclcjwy7jrflx4v62pbqchb08i0-lld-21.1.8/bin` is
  prepended so Blood links with lld instead of the devbox `ld.bfd`
  (see plain-command refusal below).
- `BLOOD_NO_VERDICT_CACHE=1`: without it, cached verdicts can report
  passes that did not execute this run (`executed=0`, cached counts).
  Quote executed/passed/refused counts verbatim; a cached-only verdict
  is not a pass.

## Plain-command link refusal (quoted, reproduced on this host)

The plain prescribed form without the env above,

    env -u LD_LIBRARY_PATH devbox run -- bash -c 'export PATH="$HOME/.blood/bin:$PATH"; cd blood && blood test -k scaffold'

fails on this host at emit, before native link (exit 2,
`executed=0 refused=1`). Verbatim from this wave's run of the plain
form above (Blood 0.0.19, this repo's devbox profile):

    query-v2 test scope=workspace
    nau.scaffold greets (depth 0, Direct) native
    refused nau.scaffold greets: [lower] rejected emit: could not start clang; hint: check that the compiler exists and is executable. Blood requires Clang 16+: install via `sudo apt install clang lld` (Debian/Ubuntu; if your distro ships Clang older than 16, install a newer release from https://apt.llvm.org), `sudo dnf install clang lld` (Fedora), or `sudo pacman -S clang lld` (Arch), put `clang` on PATH, or set `BLOOD_CC=/path/to/clang`. To run tests without Clang, try `blood test --engine vm`. (compiler identity)
    listed=0 picked=1 executed=0 passed=0 failed=0 skipped=0 refused=1
    Error: error running script "bash" in Devbox: exit status 2

Cause: without `BLOOD_CC`, Blood looks for a reachable `clang` and
finds none in the plain devbox env, so the test is refused at emit,
before any link. Prior swarms reported a further link-stage refusal
(`ld.bfd: cannot find Scrt1.o`) on other devbox profiles; that
refusal was NOT hit on this host in this wave and is not claimed as
reproduced here: with `BLOOD_CC` resolved to the store clang-wrapper
but no lld store path prepended, `blood test -k scaffold` passes
(exit 0, `listed=0 picked=1 executed=1 passed=1 failed=0 skipped=0
refused=0`) because the nix clang-wrapper resolves its own linker.
The lld store path is kept in the working commands above and in the
`test:blood`/`check:blood` devbox scripts per the contract. Do not
report the plain form as green.

Fallback smoke without native linking: `blood test --engine vm`
executes on the VM when no clang/lld is available. Native is the gate.

## Lint honesty

`blood lint` is a separate axis from `blood check`: run it with the
same env, quote its exit code and finding count verbatim, and never
paraphrase it as clean unless it exits 0 with 0 findings. Prior Blood
ports on this host may exit 1 on pre-existing advice/warnings (e.g.
`unwired_export` for a `pub` fn nothing reaches yet, clone advice)
across hundreds of findings in files this scaffold does not own; that
is port state to report, not a pass to claim. `blood check` green
does not imply lint green. Current state must be re-quoted, never
carried forward: at the wave-2 landing-fix rerun (redirect-to-file
measurement, full `blood/src/` tree in place, concrete-clang env with
the lld store path on PATH and `BLOOD_NO_VERDICT_CACHE=1`)
`blood lint` exits 0 with 63 findings and 0 errors (`grep -c 'lint\['`
= 63; 12 warning: 1 `clone_in_loop`, 5 `needless_clone`, 6
`unwired_export`; 51 advice all `needless_clone`; 50 of them in
`src/main.blood`, 7 in `src/chart.blood`, 6 `unwired_export` with no
file:line). First finding verbatim:

    src/chart.blood:521:70: warning lint[needless_clone] (nau.chart table_get hyphen keys): copy of a `str` literal | fix: remove the copy: a literal already owns its value

Exit 0 is not clean: 63 findings exist and are not claimed clean.
That is port state owned by the respective `src/*.blood` units, not a
lint pass with zero findings; an earlier stub-only `ok: 0 lint findings`
result is stale and withdrawn.

## Store dir

`blood/.blood/` (store-main, k2-objects) is generated by every blood
run. Never edit it as source and never commit it; deleting it is safe
(regenerates). `blood/.gitignore` ignores it. The prebuilt std-store
beside the binary (`~/.blood/toolchains/v0.0.19/std-store`) is
read-only input; do not edit.