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
`ci:+test/all-profiles` or `ci:+merge-ready` to your PR. Both labels enable
`test/debug` and `test/release`.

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
request and adds `checked` on a deep run or behind the `ci:+test/all-profiles`
label; pick one with, for example, `just profile=checked coverage-archive`.
`release` is deliberately excluded from the coverage matrix: it strips the
debug assertions and overflow checks that make a coverage run worth reading,
and `checked` gives the same optimization while keeping them.

Reports are written to `./target/coverage`:

- `lcov.info` — repository-relative LCOV report
- `lcov.focused.info`, `lcov.e2e.info` — the same, for the focused and the
  [end-to-end tests](#end-to-end-tests) alone
- `html/index.html` — browsable report with branch counts
- `coverage.profdata` — merged LLVM profile, and `coverage.<set>.profdata` for
  each set

Both count what VM tests run in their container and guest, not only on the
host: n-vm gives each VM test a writable share for its coverage profiles,
beside the host's, whenever `LLVM_PROFILE_FILE` is set.

### End-to-end tests

A few tests drive as much of the system as they can, typically by applying
generated configurations to a whole pipeline under traffic: the packet
processor's fuzz harness, mgmt's sample-configuration tests, and acl-filter's
`end_to_end` module. `.config/nextest.toml` lists them, as the filter of the
`corpus-replay-e2e` wrapper.

They are valuable, but they cannot be deep: they spread a budget across the
whole system. So what they reach is not a reason to skip a focused test.
Coverage keeps the two apart. CI uploads each set to Codecov under its own
flag, `focused` and `e2e`, beside the profile's flag, which shows the two
together. A gap in `focused` wants a focused test; a gap in `e2e` says
something about the end-to-end harness and its generators.

The list is by intent, not by mechanism. A test is not end-to-end because it
runs in a VM, which is a harness detail, or because it builds a pipeline, which
many focused tests do. To add one, extend the filter and say why in the PR.
`just coverage` reports the two together.

The first run requires a full instrumented build. Reports include workspace
sources only; host proc-macro crates and crates that produce no standalone code
may be absent rather than shown at 0%.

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

### Replaying fuzz corpora

`just test`, `just test-each`, `just coverage` and `just coverage-archive` replay the corpus a fuzz campaign
kept for each property, from `.fuzz-corpus/tests.all` if there is one (set
`FUZZ_REPLAY_ROOT` to another campaign, which must exist, or to an empty string to replay none). nextest's wrapper, `bolero-campaign
replay`, points Bolero at the property's `corpus` directory through `BOLERO_CORPUS_DIRS`.

By default replay takes at most half of the property's own budget: a property that asks
for 64 iterations runs 64 inputs, up to 32 of them shuffled from its corpus, and a
time-capped one replays only during the first half of its time. A run costs what it did
without the corpus, generated inputs keep the other half, and successive runs work through
a corpus larger than one budget. `just coverage-archive` sets `BOLERO_CORPUS_REPLAY=all`,
which replays every input without a time limit.

A fuzz corpus is chosen for coverage, not drawn from the generator's distribution, so
statistics about a generator, such as the rates the generator-health checks assert, should
count only generated inputs: `bolero::current_context()` names the file a replayed input
came from.

In CI the `test`, `sanitize` and `coverage` jobs restore the corpus that the nightly
campaign on `main` saved.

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

Bolero exits the process when libFuzzer finishes. Nextest runs each test in its
own process. Use nextest for parallelism. libFuzzer's `-jobs` and `-fork` restart
the test binary without nextest's filter.

> [!NOTE]
> Use `just fuzz-archive` for fuzz archives. It checks the `instrumentation` file
> beside the archive and supplies the `BOLERO_LIBFUZZER_ARGS` that each property
> requires. Plain archives run Bolero in random mode.

#### Time budgets

The duration sets the libFuzzer budget for each property. Total runtime depends on
parallelism, seed replay, VM startup and how many properties stop early.

By default, libFuzzer stops once it has run at least 16,384 executions after seed
replay and the execution count has doubled twice without a new edge. Adjust these
thresholds with `fuzz_plateau_min_runs` and `fuzz_plateau_doublings`. Set
`fuzz_plateau_doublings=0` to disable early stopping.

To give new properties and those with previous findings more time, set
`FUZZ_CALIBRATION` to an earlier run's `stats.jsonl`, or to a file that
`bolero-campaign calibrate` keeps up to date over several runs. These properties get
`fuzz_new_factor` times the base budget (4 by default). Without a calibration
file, all properties get the base budget.

Nextest allows each test ten minutes beyond the longest configured budget for
seed replay and VM startup and shutdown, plus `FUZZ_MERGE_SECONDS` for the merge below. For VM tests with `CorpusPolicy::Fuzz`,
n-vm mounts the corpus and artifact directories writable in the guest, and sets the
VM deadline from the property's budget. Bolero writes its report to a directory of
its own, from which n-vm moves it to `BOLERO_REPORT` when the run ends. The corpus
merge runs in the guest as well. It reads the corpus it replaces
as a seed directory: the guest sees the workspace read-only, and n-vm mounts one
seed directory from outside it read-only too, so a `FUZZ_CORPUS_ROOT` or
`FUZZ_REPLAY_ROOT` outside the workspace works. A test that reads two such
directories is an error.

#### Inputs and reports

Each property reuses its own inputs under
`.fuzz-corpus/<target>/<binary>/<test>/corpus`. This keeps slow properties from
replaying other tests' inputs. The adjacent `artifacts` directory holds crash
inputs; the summary lists them at its end. To replay one, run its test from an
ordinary (not fuzzing) build with `BOLERO_CORPUS_DIRS` naming its directory by its
absolute path (a test runs in its package's directory, and a directory it cannot
find has no inputs) and `BOLERO_CORPUS_REPLAY=all`. Set `FUZZ_CORPUS_ROOT` to move the campaign files.

libFuzzer keeps every input that ever added a feature, so a corpus carried over
between campaigns only grows, and campaigns and test runs replay all of it. After a
property passes, the fuzz profile's nextest wrapper (`bolero-campaign wrap`, from the
Bolero fork the workspace pins) merges its corpus (libFuzzer's `-merge=1`) down to the
smallest set of inputs with the same features, typically a third of it. A merge
that fails or runs out of `FUZZ_MERGE_SECONDS` (600 by default) keeps the corpus as
it was and leaves its output in `merge.log`; 0 skips the merge.

The wrapper keeps its own record of each run in `record.json`: the property's names,
its budget and why, how its process exited, and the merge's outcome (the counts
before and after and the seconds it took, or why it kept the corpus).

Bolero writes a report on each run to `report.json` (`BOLERO_REPORT`). It rewrites
the report about once a second while the run goes on, and a last time, marked final,
when libFuzzer's loop ends normally, on its budget or on a plateau. The wrapper also
saves libFuzzer output in `stderr.log` and Bolero output in `stdout.log`. The recipe
summarises each property in `stats.tsv` and `stats.jsonl` under `.fuzz-corpus/<target>`.
Rows marked `earlier` are left from a previous campaign, for properties that this one
did not reach.
Run `just fuzz-stats [package]` (`bolero-campaign stats`) to regenerate them. Nextest writes its JUnit report
to `target/nextest/fuzz/junit.xml`.

Each row records the budget, execution rate, coverage growth, generator validity,
corpus size, the corpus merge and peak memory. `source` says where the counters came
from: the final report (`report`); for a run that crashed, timed out or ran out of
memory, its last report (`checkpoint`); or nowhere (`none`), when a property left
inputs but no report (its log is still in `stderr.log`). Only final reports
carry a coverage verdict, judged on edges gained after seed replay by the rule that
stops a run on a plateau:

- `discovering` means coverage grew within the last doubling.
- `plateaued` means the run met the minimum count and quiet period.
- `inconclusive` covers the rest, such as a run too short to judge.

Check `stopped_on_plateau` to see whether libFuzzer actually stopped early.
The summary also flags runs that did not end (`unfinished`), runs without a report
(`no-report`), runs whose seed replay took the whole
budget (`replay-only`; libFuzzer's time limit includes the replay), slow runs, low
generator validity, flat coverage and large late jumps. Coverage counters are shared
across threads, so a late jump can come from a background task. The wrapper sets
`RUST_TEST_THREADS=1` on the host and in guests to keep libtest's 60-second warning
out of the counts.

#### CI campaigns

Add `ci:+fuzz/campaign` to a PR to run the `fuzz` job. It restores the shared
corpus and calibration data, then uploads crash inputs and the JUnit report
as `fuzz-findings`. The `fuzz.yml` workflow updates the caches only on `main`. See the
[workflow guide](../../.github/workflows/README.md#fuzzing) for schedules and budgets.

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
