# Testing

## Test Runner (nextest)

The default test runner works fine, but it is notably slower and less fully featured than [nextest].

Fortunately, [nextest] ships with the nix-shell, so assuming you have already followed the
instructions in the [README.md], you should be able to run

```shell
cargo nextest run
```

even if you have not installed [nextest] on your system.

> [!WARNING]
> [nextest profiles] are not the same thing as [cargo profiles].
> If you want to select a cargo profile when running [nextest], use, for example

```shell
cargo nextest run --cargo-profile=release
```

## Build variables: `profile`, `sanitize`, `instrument`

Every `just` recipe that builds something reads three independent variables.
They are set in front of the recipe name, not after it:

```shell
just profile=checked sanitize=thread instrument=coverage test
```

| Variable | Values | Default | What it selects |
| --- | --- | --- | --- |
| `profile` | `debug`, `release`, `checked` | `debug` | the cargo profile: optimization and whether debug assertions survive |
| `sanitize` | `address`, `cfi`, `leak`, `safe-stack`, `shadow-stack`, `thread` | none | runtime checks compiled into Rust _and_ the C dependencies |
| `instrument` | `none`, `coverage`, `fuzz` | `none` | compiler instrumentation: coverage counters, or libFuzzer's coverage feedback |

Each accepts a comma-separated list, so `sanitize=address,leak` and
`instrument=coverage,fuzz` both work; order does not matter.

`instrument` used to be a profile rather than a variable of its own -- there was
a cargo profile called `fuzz`, and asking for coverage meant asking for a
different build. That is why `checked` is named for what it keeps (the debug
assertions and overflow checks `release` strips) rather than for what it is
used for. Instrumentation composes with any of the three profiles now, which is
what makes an instrumented _optimized_ build expressible at all.

`just coverage-archive` sets `instrument=coverage` for you, so a coverage run
needs nothing but `just coverage-archive`. `instrument=fuzz` is the one to set
by hand, and it applies to `just setup-roots` rather than to the fuzz run
itself: `just fuzz` already instruments the Rust side through cargo-bolero, but
the _C_ dependencies -- DPDK above all -- carry whatever instrumentation the
sysroot was built with. To give libFuzzer coverage feedback from those too:

```shell
just instrument=fuzz setup-roots
just fuzz 'some::module::tests::some_property' 10min -p some-package
```

Setting `instrument` for `just build-container` is refused outright: an
instrumented build is a diagnostic, and instrumentation is not part of the
version, so the image would take a clean tag and replace it.

## Linting (clippy)

`just clippy` builds clippy through nix, so a developer and CI run the same
thing and the result is cached. Its first argument is a _package_, not a flag:

```shell
just clippy            # the whole workspace
just clippy nat        # one package, as with `just test`
```

`just clippy -p nat` does not work -- `-p` binds to the package parameter and
the rest is forwarded to `nix build`. It fails rather than silently linting the
wrong thing, but the spelling above is the one that works.

For a fast inner loop, skip the recipe and use the dev shell directly:

```shell
cargo clippy --all-targets
```

Every PR runs `lint/rust` and `coverage/debug`. Coverage skips the gateway
VM tests. To run them before entering the merge queue, add
`ci:+test/all-profiles` or `ci:+merge-ready` to your PR. The first enables
`test/debug` and `test/release`, which otherwise run only nightly and weekly.
The second enables the merge queue's jobs, whose sanitizer runs include them.

## Code Coverage (llvm-cov)

The nix-shell also ships with [cargo llvm-cov] for collecting
[code coverage](https://en.wikipedia.org/wiki/Code_coverage) information.
Assuming you have followed the [README.md], you should be able to run

```shell
just coverage
```

to get code coverage information.

Code coverage reports from CI are uploaded to [our codecov page](https://app.codecov.io/gh/githedgehog/dataplane).

If you wish to study coverage data locally, you can run

```shell
just coverage
cd ./target/nextest/coverage/html
python3 -m http.server
```

And then open a web-browser to [http://localhost:8000](http://localhost:8000) to view coverage data.

### Coverage from a nextest archive

Use `just coverage` for incremental local coverage. To report on the Nix-built
[nextest archive] used by CI, run:

```shell
just coverage-archive          # the whole workspace
just coverage-archive nat      # one package, as with `just test`
```

Additional arguments are forwarded to nextest. CI collects `debug` on every pull
request. It skips `checked`, whose report matches the debug one region for region,
and `release`, which strips the debug assertions and overflow checks that make a
coverage run worth reading. To collect another profile locally, run, for example,
`just profile=checked coverage-archive`.

Reports are written to `./target/coverage`:

- `lcov.info` — repository-relative LCOV report
- `lcov.focused.info`, `lcov.e2e.info` — the same for the focused tests alone and
  the [end-to-end tests](#end-to-end-tests) alone
- `html/index.html` — browsable report with branch counts
- `coverage.profdata` — merged LLVM profile, with `coverage.focused.profdata` and
  `coverage.e2e.profdata` for each set

Both recipes count what VM tests run in their container and guest, not only on the
host: n-vm gives each VM test a writable share for its coverage profiles,
beside the host's, whenever `LLVM_PROFILE_FILE` is set.

The first run requires a full instrumented build. Reports include workspace
sources only; host proc-macro crates and crates that produce no standalone code
may be absent rather than shown at 0%.

### End-to-end tests

A few tests drive as much of the system as they can, typically by applying generated
configurations to a whole pipeline under traffic. They spread their budget over the
whole system, so they cannot test any part of it deeply, and code that only they reach
still needs a focused test. `just coverage-archive` therefore reports the two sets
apart as well as together. `just coverage` reports them only together. On
Codecov, each set has a flag, `focused` and `e2e`.

The filter of the `corpus-replay-e2e` wrapper in `.config/nextest.toml` lists the
end-to-end tests: the packet processor's fuzz harness, two of mgmt's configuration tests
and acl-filter's `end_to_end` module. It goes by what a test is for, not by how it runs.
Running in a VM or building a pipeline does not make a test end-to-end. To add one,
extend the filter and say why in the PR.

## Fuzz testing (bolero)

The dataplane project makes fairly extensive use of [fuzz testing](https://en.wikipedia.org/wiki/Fuzzing).
We use the [bolero] crate for our fuzz tests.

Running the test suite via `cargo test` or `cargo nextest run` will run the fuzz tests.

- The tests (even the fuzz tests) are only run briefly.
- Coverage information and sanitizers are not enabled.
- A full fuzzing engine is not set up, so evolutionary feedback is not provided when the tests are run this way,

### How long each property runs

A native `just test` uses each property's duration or iteration count; Bolero defaults to one second.
Packet-processor coverage checks request fixed sample sizes with `.with_iterations`.

`BOLERO_RANDOM_TEST_TIME_MS` overrides the duration but retains iteration limits.
Sanitized, emulated and feature-gated runs default to a four-second cap.
To set a longer time cap locally:

```bash
BOLERO_RANDOM_TEST_TIME_MS=10000 just test
```

Incomplete samples may skip coverage assertions only when a valid time cap or a smaller
`BOLERO_RANDOM_ITERATIONS` override is configured.
Without either override, missing coverage fails even if generation rejected inputs.
Full samples always enforce coverage.

Using [libfuzzer](https://llvm.org/docs/LibFuzzer.html) or [afl](https://github.com/AFLplusplus/AFLplusplus) can
change this.

The major downside is that these processes are very computationally intensive and can take a long time to run.
In fact, the [afl] fuzzer runs until you terminate it.

## Running a real fuzzing campaign

To run a target under [libfuzzer], which is coverage guided and explores far deeper than the random
driver the test suite uses, list the targets and pick one:

```shell
just fuzz-list -p dataplane-nat
just fuzz 'masquerade::apalloc::region::bolero_tests::decompose_properties' 10min -p dataplane-nat
```

The duration defaults to `60s`; anything after it is forwarded to `cargo bolero test`. As a sense of
the difference, a property that manages a few thousand cases per second under `just test` reaches
several hundred thousand per minute here, because libfuzzer mutates towards inputs that reach new
code rather than sampling blindly.

Findings are written to `.fuzz-corpus/<target>` (set `FUZZ_CORPUS_ROOT` to move it). That directory
is gitignored: the corpus is a local artifact that seeds later runs on the same machine, not
something to commit.

Pass `-j` to spread the campaign over more cores, which is the cheapest way to reach deeper:

```shell
just fuzz 'some::module::tests::some_property' 10min -p some-package -j 60
```

Each worker then writes a `fuzz-<n>.log` into the directory you ran from, rather than into
the corpus directory. Those are gitignored too, and are only worth reading when a run reports a crash.

### Fuzz a Nix test archive

Use `just fuzz-archive` to fuzz the workspace, one package or a selection of tests.
Nix builds the archive with `instrument=fuzz` so libFuzzer gets coverage feedback
from Rust and native dependencies such as DPDK.

```shell
just fuzz-archive                 # Whole workspace, 60 seconds per property
just fuzz-archive nat 10m         # One package, 10 minutes per property
just fuzz-archive nat 10m -E 'test(~masquerade)'
```

Nextest runs each test in its own process, through a wrapper that configures the
engine: `bolero-campaign wrap`, from the Bolero fork that the workspace pins. Use
nextest for parallelism. libFuzzer's `-jobs` and `-fork` would relaunch the test
binary outside nextest's control.

> [!NOTE]
> Run fuzz archives only with `just fuzz-archive`. A plain archive has the same name
> but runs Bolero in random mode, so the recipe checks the `instrumentation` file
> beside the archive.

#### Time budgets

The duration is the libFuzzer budget for each property. Total runtime depends on
parallelism, seed replay, VM startup and how many properties stop early.

By default, libFuzzer stops once it has run at least 16,384 executions after seed
replay and the execution count has doubled twice without a new edge. Adjust these
thresholds with `FUZZ_PLATEAU_MIN_RUNS` and `FUZZ_PLATEAU_DOUBLINGS`. Set
`FUZZ_PLATEAU_DOUBLINGS=0` to disable early stopping.

To give new properties and those with previous findings more time, set
`FUZZ_CALIBRATION` to an earlier run's `stats.jsonl`, or to a file that
`bolero-campaign calibrate` keeps up to date over several runs. These properties get
`FUZZ_NEW_FACTOR` times the base budget (4 by default). Without a calibration
file, all properties get the base budget.

libFuzzer reports an input as a hang once it has run for four to six minutes.
Nextest stops a test ten minutes after the longest configured budget, plus
`FUZZ_MERGE_SECONDS` for the merge described below.

#### Inputs

Each property keeps its own files in `.fuzz-corpus/<target>/<binary>/<test>/`. Set
`FUZZ_CORPUS_ROOT` to move them.

- `corpus/` holds the inputs that later campaigns start from.
- `artifacts/` holds inputs that crashed, hung or ran out of memory. The summary lists
  them at its end.

libFuzzer keeps every input that ever added coverage, and each campaign replays the
whole corpus before it fuzzes. After a property passes, the wrapper therefore merges
its corpus down to a smaller set of inputs with the same coverage. If the merge fails,
finds a failing input or runs out of `FUZZ_MERGE_SECONDS` (600 by default), the wrapper
keeps the corpus as it was and leaves the output in `merge.log`. Set
`FUZZ_MERGE_SECONDS=0` to skip merging.

To replay a failing input, run its test from an ordinary build. Name the directory by
its absolute path, because a test runs in its package's directory:

```shell
BOLERO_CORPUS_DIRS="${PWD}/.fuzz-corpus/<target>/<binary>/<test>/artifacts" \
  BOLERO_CORPUS_REPLAY=all just filter=<test> test <package>
```

In VM tests, n-vm mounts the corpus and artifact directories writable in the guest and
sets the VM's deadline from the property's budget. Fuzzing and merging both run there.

#### Reports

The recipe summarises the campaign at its end, and writes a row per property to
`stats.tsv` and `stats.jsonl` in `.fuzz-corpus/<target>`. Run `just fuzz-stats [package]`
to regenerate them. Rows marked `earlier` belong to properties that this campaign did
not reach. Nextest writes its JUnit report to `target/nextest/fuzz/junit.xml`.

The files behind a row are in the property's directory:

- `report.json` is Bolero's report. It is rewritten about once a second during the run,
  and a last time, marked `"final": true`, when fuzzing ends normally.
- `record.json` is the wrapper's record: the budget and the reason for it, the exit
  status and the result of the merge.
- `stdout.log` and `stderr.log` are the test's output. libFuzzer writes to `stderr.log`.

The `source` column says where the counters came from: the final report (`report`), the
last one of a run that crashed, hung or ran out of memory (`checkpoint`), or neither
(`none`). Only a final report carries a coverage verdict. It considers edges gained
after seed replay, by the rule that stops a run on a plateau:

- `discovering` means coverage grew within the last doubling.
- `plateaued` means the run met the minimum count and quiet period.
- `inconclusive` covers the rest, such as a run too short to judge.

`stopped_on_plateau` says whether libFuzzer actually stopped early.

The summary also flags runs that did not end (`unfinished`), runs without a report
(`no-report`), runs whose seed replay took the whole budget (`replay-only`), slow runs,
low generator validity, flat coverage and large late jumps. Threads share the coverage
counters, so a late jump can come from a background task.

### Fuzz in CI

A campaign runs nightly on `main` and keeps its corpus for the next one. The `test`,
`sanitize` and `coverage` jobs replay that corpus, as described below. Every PR
also runs a short campaign, and a finding blocks it. Inputs that crash or hang are in the
`fuzz-findings` artifact. See the
[workflow guide](../../.github/workflows/README.md#fuzzing) for schedules and budgets.

### Replay corpora in ordinary test runs

`just test`, `just test-each`, `just coverage` and `just coverage-archive` give each
property the corpus that a whole-workspace campaign kept for it, in
`.fuzz-corpus/tests.all`. To replay another campaign, such as `.fuzz-corpus/tests.pkg.nat`
from `just fuzz-archive nat`, name its directory in `FUZZ_REPLAY_ROOT`. To replay none, set
`FUZZ_REPLAY_ROOT` to an empty string.

Replay takes at most half of a property's budget, so a run takes about as long as it would
without a corpus. A property that asks for 64 iterations runs up to 32 inputs from its
corpus and generates the rest, and one with a time limit replays only during the first
half of it. The inputs are picked at random, so repeated runs get through a corpus that is
larger than one budget. `just coverage-archive` replays every input instead, on top of
the property's own budget. Set `BOLERO_CORPUS_REPLAY` to `all` or `sample` to choose.

A campaign keeps inputs for the coverage they add, so a corpus does not follow the
generator's distribution. Tests that check statistics about a generator should count only
generated inputs: `bolero::current_context()` names the file that a replayed input came
from.

Nextest does this through a wrapper, `bolero-campaign replay`, so `cargo nextest run` needs
the dev shell. It replays nothing unless `BOLERO_CAMPAIGN_REPLAY_ROOT` names a campaign's
directory by its absolute path.

### Sanitizers

`cargo bolero` builds with the `checked` profile and links [AddressSanitizer] unless told otherwise, so
a plain `just fuzz` is already an asan campaign. To swap sanitizers, set the same `sanitize`
variable the rest of the justfile uses:

```shell
just sanitize=thread fuzz 'some::module::tests::some_property' 5min -p some-package
```

[ThreadSanitizer] only reports on a target that actually spawns threads, so it is worth the extra
cost on a concurrency suite and close to pointless on a single-threaded property. It also takes
much longer to get going, because thread instrumentation changes the ABI: `just` therefore adds
`--build-std` for it, since a std left uninstrumented fails the build on a mismatch against `core`.

A sanitizer is not free. Instrumentation costs roughly a factor of four in executions per second,
so it is worth spending some of a campaign with none at all, reaching deeper into the input space
in exchange for only catching what the test's own assertions catch:

```shell
just sanitize=NONE fuzz 'some::module::tests::some_property' 30min -p some-package
```

The two are complementary: asan for memory errors the assertions cannot see, `NONE` for depth.

The suite as a whole can also be run under either sanitizer with the standard runner, which is what
CI's `sanitize/*` jobs do:

```shell
just profile=checked sanitize=thread test
just profile=checked sanitize=address test
```

That covers far more code than a single fuzz target, but only with the brief random driver rather
than a real campaign. The two are complementary.

> [!NOTE]
> `just fuzz` passes `--rustc-bootstrap`, because libfuzzer wants a nightly compiler for its
> sanitizer coverage flags while the pinned toolchain is stable. An [afl] recipe is still to come.

[AddressSanitizer]: https://clang.llvm.org/docs/AddressSanitizer.html
[ThreadSanitizer]: https://clang.llvm.org/docs/ThreadSanitizer.html

[README.md]: ../../README.md
[afl]: https://github.com/AFLplusplus/AFLplusplus
[bolero]: https://github.com/camshaft/bolero
[cargo llvm-cov]: https://github.com/taiki-e/cargo-llvm-cov?tab=readme-ov-file#cargo-llvm-cov
[cargo profiles]: https://doc.rust-lang.org/cargo/reference/profiles.html
[nextest archive]: https://nexte.st/docs/ci-features/archiving/
[nextest profiles]: https://nexte.st/docs/configuration/#profiles
[nextest]: https://nexte.st/
