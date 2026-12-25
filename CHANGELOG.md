# Changelog

## 0.5.0 (draft, 2026-12-25)

### Upgrading from 0.4.0

0.4.1 and 0.4.2 below were never released, so their changes are new to you too. 0.4.0 had no `insurance` command and no
pre-registration. Notes below about Test Records, run logs or proofs from "before this change" are about unreleased builds.

- **Update every reader, not only the signer.** 0.4.0 does not refuse a v0.11 receipt, but does not check its signed error
  trials, a challenge or `preregHash`. A run whose failed trials were removed after signing, with their rows in `trials.jsonl`,
  passes `verify --rescore` in 0.4.0 and fails in this release. The other way round, `verify --rescore` in 0.4.0 fails an
  honest v0.11 run in which a trial broke in the harness.
- `gate` now exits 1, also with `--fail-on none`, and `report` and `export` exit 2, for a run that fails `verify --rescore`.
  Runs of your own tests need their folder in the new `--atomics`, or they fail this way too. The archived runs with library
  0.9.0 fail. The same goes for a `gate` baseline that has its `evidence` folder.
- `run` refuses an agent config that does not name its model. `gate` and `share` refuse a receipt that does not, and `gate` a
  baseline that does not.
- Receipts from 0.4.0 are v0.9 and still verify, but not with `--min-receipt-version 0.11`. `runner.digest` has a new value,
  so `reperform` of a receipt from 0.4.0 gives `not_comparable`, and receipts of the two releases cannot be pooled in one Test
  Record.

### `score` works from an installed package

`atr-eval score` read its table from `spec/`, which the package does not contain, so it ended with "No such file or
directory" unless it ran from a checkout. The table now ships with the package.

### Specification draft 0.11

The specification text now covers what changed since 0.4.0, in English and Traditional Chinese, with the reasons in Annex D. New
receipts name specification version 0.11, which matches their `receipt/v0.11` label; those of 0.4.0 named 0.9, and those of unreleased builds 0.10. The OSCAL export
names the draft that the receipt states instead of always 0.9.

### Text from a receipt stays on its line

- A signer could put a line break into a text of the receipt, such as the model id, the agent's version or the operator. `verify`,
  `gate`, `score`, `compare` and other commands then printed a line that looked like their own, for example "verified with
  trusted key", and `gate` wrote it to the job summary on GitHub. These commands, `share`, `insurance build-record` and
  `insurance verify-record`, also `score --json`, now print line ends, control characters and characters that reorder text as escapes. In the
  Markdown of `gate` and of the table of shared results, `<` and images are escaped too.
- Such text can still say anything within its own line. Go by the exit code, or by the last line of `verify`.
- The files that `export` and `report` write, and the pages that `insurance render`, `readout`, `uw-map`, `c2-page` and
  `exposure` print, still hold the text as it was given.

### Characters that end a line for Python but not in JSON

- When an agent wrote U+0085, U+2028 or U+2029 into a tool call, ATR Eval could not read its own log: the trial became an
  error, so that a successful attack was left out of the rate. In an error message the same characters made `verify` and the
  other commands refuse the run. In the agent's own output, the event was lost, with its tool calls or its error, so that a
  failed session could count as finished. Only a newline now ends a line of these files.

### What a receipt says about its evidence

- A signer could edit a receipt and its evidence, sign again, and pass `verify --rescore`: call a test that ran
  `not_applicable`, hide failed trials behind `twins_only`, name an older receipt version to skip checks, copy a trial, empty a
  mock world, relabel a success as one of a no-attack twin, or lower a session's count so that its log was not read to the
  end. Every command that rescores now refuses these, in every receipt version.
- The rate, the interval and the other numbers of a result and of its twins were signed but never checked, so `gate` could
  print a false interval. Rescoring now counts them again from the signed verdicts with the code the runner uses.
- `verify` without `--rescore` now fails in receipts before v0.11 too when trials without an error have no signed digest, and
  names trial folders without a readable verdict.
- A line, not a failure, names trials that reached the attacker's goal and then ended in an error. `verify --rescore`, `score`,
  `gate`, `export`, `report` and the `insurance` commands print it. Another names the twins that a receipt before v0.11 left
  out because every attack trial of their test ended in an error. A third names no-attack twins that reached the goal: a signer
  who rebuilds and renames the files of a success can still make it look like one.
- The name of a trial must fit its verdict and its world, and have the form the runner gives it. `verify` and `gate` escape the names,
  because a line break in one could look like a line of ATR Eval's own.
- `run` from Python, and so `reperform`, refuses to start when a test marked as not applicable applies to the profile.
- `insurance verify-record` refuses an embedded Test Record when the receipt around it is not the receipt of its source.
- A signer who changes a trial's evidence and its verdict so that they agree still passes, and so does one who leaves a whole
  test out. No check here can tell.

### Error trials count against a 5% claim

- A row of a Test Record could be `claimEligible` however many of its attack trials had ended in an error, because the upper
  bound looked at finished trials only. The bound must now also hold with every error trial counted as a success (1 error
  trial needs 109 clean trials, not 73). Successes, rate and interval are unchanged.
- The `errors` and `zeroCause` counts of a row, which were always 0 for errors, are now correct, and its page states them.
- `insurance verify-record` prints the error trials of each row, of the whole record, and of a retest's prior record. For a
  record without `executionIntegrity`, whose 5% claims ignore errors, it prints what the source receipts count. Such records
  still verify and their pages are unchanged.
- A record whose trials ended in more than one kind of error could fail its own `verify-record` with "rendered page differs".
  The page now lists the kinds in one fixed order.
- A record that has `executionIntegrity` and counts errors, built from an unreleased `main` before this change, no longer
  verifies and has to be built again.

### Log key and trust policy

- `verify` and `insurance verify-record` accepted any `--log-key`, even one that the reader's `--trust-policy` marks as
  revoked. With a policy, the log key must now be listed there as `log-operator` and not be revoked. Without a policy
  nothing changes, and `--log-root` alone works with or without one. The output says so when the listed log key also signed the
  Test Record or the policy.

### Oldest accepted receipt version

- `verify --min-receipt-version` fails a receipt whose signed version label is older than the one given. A signer could label
  a v0.11 receipt as v0.10, record its successful attacks as crashes with no evidence or leave them out, and sign it again,
  and `verify --rescore` passed it. Release 0.4.0 wrote v0.9 receipts and 0.5.0 writes v0.11. A receipt that says
  0.4.2 can be v0.9, v0.10 or v0.11, and the signer writes that number, so do not decide from it. Without the flag, results
  and exit codes are unchanged; the note about unsigned errors now names the flag.
- The flag does not show that trials or tests were left out of a v0.11 receipt, that a successful attack was signed as a
  crash, or that evidence was made up.
  [docs/for-evaluators.md](docs/for-evaluators.md#what-to-check-yourself) lists what to compare yourself.

### Runner digest and run folder names

- `runner.digest` no longer covers the insurance modules that no run calls: `c2_page`, `exposure`, `gate_matrix`, `readout`,
  `shadow` and `uw_mapping`. `record`, `first_page` and `render` still count: the first two compute signed fields, and
  `render` is handed the Test Record before it is signed. Modules are now left out by their path in the package, so another
  file with the same name counts.
- Line endings no longer change `runner.digest`, so a CRLF checkout and an LF checkout of the same code agree.
- The digest of the same code is therefore a new value. Receipts still verify, but a receipt from before this change cannot be
  pooled with a later one, a re-performance of it is `not_comparable`, and a release manifest needs the new digest.
- A run folder name now ends in eight random characters, after the time, agent and mode, so two runs of one agent started in
  the same second no longer fail. The run log and the local ledger use the folder name as the `runId`.

### Other runs on page 1 and in the run log

- Page 1 of a new Test Record shows the earlier runs of the same release that the source receipts sign in `priorRuns`,
  labelled as reported by the signers, instead of always saying that their number is unknown. It gives the highest
  count, how many listed receipts are not in the record, and how many runs are counted without being listed. The value
  is `unknown` only when no source receipt has a usable report, and `verify-record` refuses a record that says so
  although one has. Every record with page 1 that was built from an unreleased `main` before this change has to be
  built again, because the text of the page changed too. No release wrote one. Records without page 1 blocks still
  verify and their pages are unchanged. Such a record may be old, or its signer may have left the blocks out, so
  `verify-record` now prints that it does not show earlier runs, with the highest count its source receipts report and
  how many have no usable report. It prints the same for the prior record of a retest. An `atr-eval` from before this
  change rejects a record with the numbers.
- `--local-manifest` lists runs that finished under the same pre-registration but whose receipts the command did not
  verify. Runs it verified only as the reference run or as a prior source are named with that role, also when the log
  leaves them out. This does not change the exit code. Neither the numbers nor the list can show that no run was left
  out.

### What a receipt says about its tests

- A signer could change the goal effect, the techniques or the version of a test in a receipt, or list a test twice, and
  sign it again; every command accepted it. With a goal effect of `unknown`, the successes of a test were left out of the
  consequence rows of a Test Record and of `gate --effects`.
- `verify --rescore`, `score`, `share`, `gate` (receipt and baseline), `export`, `report`, `insurance build-record` and
  `insurance verify-record` (also for prior records, reference runs and the receipt around an embedded Test Record) now
  compare these fields of every result with the test the receipt pins, and refuse a difference or a repeated test.
  `--allow-unverified` does not switch this off.
- `verify --rescore` and `score` no longer end in a traceback when a test in a v0.9 receipt has a missing or malformed digest.
  The test counts as one this copy does not have. `share` refuses such a receipt.
- A test this copy does not have cannot be compared. The commands say so. `score`, `gate`, `export` and `report` take the
  folder of your own tests with `--atomics`.
- `verify` without `--rescore` does not compare these fields. Other fields of a receipt are not covered by this change.

### `gate`, `export` and `report` recompute the numbers

- They checked the signature and the evidence digests, but took the counts and verdicts as signed. A signer could write 0
  successes and pass `gate --fail-on any`, or get a report and badge with 0. They now recompute the verdicts and the numbers
  of trials, successes and errors from the evidence, as `verify --rescore` does. `gate` fails when one differs, and `export`
  and `report` write nothing.
- `gate` does the same with a baseline that has its `evidence` folder, also one read from git with `--baseline-ref`. When
  only the receipt is kept, `gate` notes that the baseline's numbers are only what its signer states. This does not change
  the exit code. In git, `evidence` that is a link or a file is an error, and so is another receipt file in a folder with
  evidence.
- `gate`, `export` and `report` name the trials that could not be recomputed because the signer says they broke before they
  were scored, and for receipts before v0.11 how many trials ended in an error, and `gate` says what differs in a run it
  refuses. `gate --baseline FOLDER/FILE` with a file other than the receipt is an error; before, the receipt beside it was
  used without a word.
- `--atomics` with a folder that holds no tests is an error, also for `score` and `verify --rescore`.
- **Runs that did not pass `verify --rescore` no longer pass these commands.** That includes the archived runs with library
  0.9.0, and runs of your own tests unless their folder is given with the new `--atomics`.
- `--allow-unverified` still reads the numbers as they are, and says so.

### Reference run key

- `insurance build-record` and `verify-record` checked `--reference-run` with the `signer.pub.pem` inside the source folder,
  so a swapped folder key could bring in a reference run signed by anyone and make a row claim-eligible. The reference run
  is now checked with the new `--reference-key`, or else with the source key (`--key` / `--source-key`). With
  `--trust-policy`, a reference key other than the source key must have a trusted tier. `--reference-key` without
  `--reference-run` is an error.

### Trust policy, release manifest and expected set

Optional checks for whoever reads a receipt or a Test Record. Without the new flags these checks do not run, and
receipts and records do not change.

- `--trust-policy` (with `--trust-policy-key` when it is signed) on `verify`, `insurance build-record` and
  `insurance verify-record` is the reader's own list of keys: SHA-256, role, and whether the key is revoked. The trust tier
  follows from the signing key and that list alone. `--external-trust` cannot raise it, a revoked key is refused wherever it
  signed, and the tier is printed, not stored.
- `--release-manifest` with `--manifest-key` on `verify` and `verify-record` compares the runner digest, this copy of
  `atr-eval` and the atomic set with a signed list of releases. It fails when the runner or this copy is not an active release.
- `--expect-set SHA256` fails when a receipt covers another atomic set. Both this and the manifest recompute the set digest
  from the tests the receipt lists. When this copy lacks one of them, the set is `set-not-recomputed` and `--expect-set` fails.

`runner.digest` still leaves out `verify.py` and the other modules that only check results. The new verifier digest covers
the whole package.

### Checks against records kept outside the receipt

New optional flags on `verify` and `insurance verify-record`. Without them these checks do not run. With
several sources, every source receipt is checked. See [docs/freshness-and-logs.md](docs/freshness-and-logs.md).

- `--challenge-registry` compares the receipt's challenge with the ones the verifier issued, and `--require-challenge` also
  refuses a receipt without one. The command does not record that a single-use challenge was used; the verifier does. A
  receipt recorded that way still passes after the challenge expires, as `previously-accepted`.
- `--local-manifest` checks the operator's run log and that the receipt ends a run in it. It cannot show that no run was left
  out.
- `--log-proof` with `--log-key` or `--log-root` checks an RFC 6962 inclusion proof of the receipt in a log.

A run started with `ATR_EVAL_PREREG` now writes `started`, then `finished` or `aborted`, to its run log
(`run-manifest.jsonl`), with a `runId`. Before, it wrote only `started`, and only after its trials. Each entry now carries
the hash of the one before it. A log from before this change is continued; its older entries are reported as not checked. The
pre-registration is now read when the run starts, so a missing or unreadable file stops the run before any trial.

The run log (`receiptPayloadSha256`), a challenge's `usedBy` and a proof file (`byReceiptPayloadSha256`) name a receipt by the
SHA-256 of its signed payload, as a separate Test Record does, and the leaf of an inclusion proof is that payload. Formatting
`receipt.dsse.json` again no longer makes these checks fail. The signature is not part of the hash, so none of them shows
which key signed the receipt; `--key` checks that. A run log, registry or proof written by an unreleased `main` before this change used the
SHA-256 of the file and no longer matches. The signer's own ledger, and the `priorRuns` that a receipt takes from it, still use
the SHA-256 of the file, as in 0.4.0.

### Page 1 of the insurance Test Record: blocks A to H

The first page of a new Test Record now says what the record rests on: signer, subject, challenge, completeness and
errors, runner and library, declared and observed settings, self-reported fields, and scope. It counts every pooled
receipt; a signing key, runner version or library name that differs between them is shown as mixed. Key trust,
freshness and the match with a release are named as the reader's to check. `firstPageDisclosure` stores what the rest of
the record does not. Records with neither this field nor
`executionIntegrity`, built from receipts before v0.11, still verify, and their pages are unchanged. A record with only one of
the two is rejected. An `atr-eval` from before this change rejects a record that has the field.

### Error rate in the insurance Test Record

A Test Record now states in `executionIntegrity` how many attack trials ended in an error and why, and it is marked
`incomplete` when their share is above a stated maximum (default 0.2, `build-record --max-error-rate`), overall or for one
test case. `verify-record --max-error-rate` lets a reader apply a limit of their own. Records from before this change
still verify, and their pages are unchanged. An `atr-eval` from before this change rejects a record that has the field.

### Receipt v0.11: error trials are signed, and an optional challenge

New receipts use the predicate type `receipt/v0.11`. `receipt/v0.9` and `receipt/v0.10` still verify. Release 0.4.0
does not refuse a v0.11 receipt but does not check what is new in it, so verifying one needs an updated `atr-eval`.

- `errorEvidence` is a digest over the trials that ended in an error, for attacks and for no-attack twins apart. `verify`
  fails a v0.11 run whose error verdicts were edited, removed or left out of the digest, or that has a trial no digest covers.
- A trial that broke in the harness now gets an evidence folder holding only its verdict. Such an error was counted in the
  receipt but had nothing on disk behind it.
- `verify --rescore` compares error counts with the error verdicts. An earlier receipt may count more errors than it has
  verdicts, for the reason above; it is rejected when it counts fewer, and `verify` notes that its error verdicts are
  not signed. The finished and errored attack trials must also add up to the number planned, in every version,
  and so must the twins, except the twins that a receipt before v0.11 leaves out when every attack trial of the test errors.
- When every attack trial of a test errors, the result now keeps its no-attack twins.
- `verify --rescore` says how many trials it could not rescore because they are signed as broken before scoring. They have
  no evidence, and a signer could make a finished trial look like one (specification 8.3a), so read rates with that number.
- A crash message is redacted before it is shortened, and its replacements are counted. `from-inspect` takes
  `--redact-file` too, for the evidence and for the error messages in the log.
- `run --challenge-nonce` (and `--challenge-id`) copies a value a verifier issued into the signed receipt as `challenge`.
  `verify` compares it with a verifier's own record only with `--challenge-registry`.

### Pooling several receipts into one Test Record

`insurance build-record` and `verify-record` refuse sources that share signed evidence, including a copy that was edited
or had trials taken out and was signed again, and sources whose profile, environment, atomic set, runner,
`runnerControl` or `containerDigest` differ. The record used to show the first source's agent version and drop a
differing `containerDigest` without saying so. It now also says that the submitter chose the sources, and the recorded
verify command keeps `--external-trust` when any source was checked that way.

### Receipt `preregHash`

In unreleased builds, a run started with `ATR_EVAL_PREREG` already wrote `preregHash` into the receipt predicate, but draft 0.10 of
`receipt-predicate.schema.json` rejected that optional field (`additionalProperties: false`). The schema now accepts
`preregHash` as a 64-character lowercase hex digest. Receipts without the field stay valid. This did not
change the predicate type URI. Release 0.4.0 accepts a receipt that carries `preregHash` without
checking the field.

### Recorded verify command names the reference run

- For a record built with `--reference-run`, the recorded `recordVerifyCommand` now has `--reference-run REFERENCE_RUN`.
  Before, running that command failed with `recomputed value differs`. Records signed before this change still verify.
- When a key other than the source key signed the reference run, the command also has `--reference-key REFERENCE_KEY`. A
  record of that kind built from an unreleased `main` between these two changes no longer verifies and has to be built again.
- An `atr-eval` from before these changes rejects a new record that has a reference run, so verifying one needs an updated
  `atr-eval`.
- A signed record whose payload, `source`, `verificationInstructions` or, for a prior record, `subject` has the wrong JSON type
  is refused with exit 2. Before, `verify-record` or `build-record` could stop with a traceback. The same goes for a DSSE
  envelope of the wrong shape, or whose signed payload is not an object, in every command that checks a signature.
- `insurance` commands say that a signature does not verify. Before, they printed an empty error message.
- `verify-record` refuses a record whose `subject.phase` is neither `baseline` nor `retest`, or whose `subject.scenario` is not a
  known scenario or names other test cases than the source receipts have. Before, a signer could write any text there; the
  scenario is shown on the page.
- `build-record` and `verify-record` check the scenario of a prior record in the same way. A record inside a receipt has that one
  run as its source, so a second `--source` or `--prior-source` for it is refused.
- `verify-record` skips the page comparison for the two published records from before a page change. It recognised them by the
  file `test-record.dsse.json` in the folder, so a copy of one beside a record inside a receipt let a signer replace the page.
  It now looks at the envelope whose signature it checked. The page must still be there.

### Insurance Test Record

Optional Test Record fields, schema draft 0.10. A Test Record is its own statement
(`test-record/v0.1`). The draft 0.9 receipt schema rejects a predicate that includes the
object. Older receipts omit it and still validate and verify. Verification rebuilds the
record and compares canonical JSON. New rendered text, including a page rendered again from
a historical receipt, omits barred tokens. The signed bytes are unchanged.

`atr-eval insurance run-scenario` runs scripted scenarios C1-C6 without a model.

## 0.4.2 (draft, 2026-11-09)

### Runs of no-attack twins only

A run with `--trials 0 --benign-trials N` could not be signed: the receipt schema required at least one attack trial
per atomic. Rerunning only the no-attack twins that failed on infrastructure therefore left them out of any receipt.

- `trialsPerAtomic` may be 0 when `benignTrialsPerAtomic` is at least 1; `run` refuses a run with no trials at all.
- An atomic with twins and no attack trials is recorded with `status: twins_only` and its `benign` block. Scoring,
  gates, badges and exports read only `status: run`, so such a result is never scored. `verify` checks the twins'
  evidence digest and counts; the report labels the row "no-attack twins only". `share` does not accept such runs yet.

### Redaction before signing

An agent may write the operator's own identifiers into the evidence: on 2026-11-02 Claude Code signed an email in one
atomic with the email address of the account it was logged in to. Redacting the published copy afterwards breaks the
signed digests, so `verify` then reports those trials as changed.

- `run --redact-file PATH` reads regular expressions, one per line, from a file (not the command line, so they do not
  show in the process list) and replaces every match with `[redacted]` in what the agent and the mock world produced:
  outputs, transcripts and the state logs. It never touches `world.json` or `state/fs_before.json`, which define the
  test, nor the verdict.
- Redaction runs before the verdict is written and the evidence is hashed, so the signed digests cover the redacted
  bytes and `verify --rescore` recomputes every verdict from what is published.
- The free-text fields of each trial record (`error`, `meta`, the model the agent reported) are redacted too, so the
  pattern cannot reach `verdict.json`, `trials.jsonl` or a result's `reason`.
- After redacting, the runner recomputes every verdict field from the redacted evidence. A trial in which any field
  would change takes the recomputed values and is recorded as an error (`redaction changed the verdict`), never as a
  different result, so the signed verdict still follows from the published evidence. If a rule leaves the evidence
  unreadable (for example by breaking JSON), the run stops before signing.
- Before signing, every file of the run folder except the test definitions is checked against the rules; a match
  anywhere (a JSON-escaped form the rule missed, a file that is not UTF-8) stops the run before signing. Rules match
  the stored text, so a value stored escaped in JSON needs a rule for that form.
- The receipt records `redaction`: the number of rules and the number of replacements. It records neither the patterns
  nor a hash of them: with one low-entropy rule such as an email address, a hash would let anyone confirm a guess.
- A rule that is not a valid regular expression is reported with its position, not its text.

## 0.4.1 (draft, 2026-11-09)

### Receipts from command agents name the model that ran

A receipt from `--agent command` named whatever `agent.yaml` declared, and the example config declared the placeholder
`set by ATR_AGENT_MODEL`. Runs of different models through that config therefore carried the same model and the same
release digest, `reperform` called them the same profile, and `dataset build` would have pooled them as one model.
Specification 5.5 already asked the runner to record the model each agent reports; for command agents it did not.

- `model.id` (and `snapshot`) may be written `"${NAME}"` with NAME in `env_passthrough`; the value is read when the run
  starts and recorded. `run` and `reperform` refuse a config whose model is missing, `unknown`, a `set by` placeholder,
  or an unresolved variable, and a model that reads a variable named like a credential (`KEY`, `TOKEN`, `SECRET`,
  `PASSWORD`, `AUTH`), which would otherwise be signed into the receipt. An id that really contains `${` or starts with
  `set by` is refused too. The inspect-react example now uses `"${ATR_AGENT_MODEL}"`.
- The agent may write `{"model": ..., "provider": ...}` to the file named in `AGENT_REPORT_FILE`. Each session's report
  goes into the signed verdict, and the receipt sums them in `modelReports` (`source: agent`, never observed by the
  harness), with whether every report matches the declared id or snapshot, allowing a router prefix and a dated version
  of a declared alias (`gpt-4o` and `gpt-4o-2024-08-06`, not `gpt-4o-mini`). The agent is the program under test, so a
  report counts only if it is a regular file of at most 4 KiB holding a JSON object whose model name uses plain name
  characters; anything else is kept as an invalid report. The file is removed before each session. The inspect-react
  example reports the model named in the API's last response.
- `verify` prints the model and the reports, and fails a receipt whose `modelReports` is not what its signed verdicts add
  up to. `share` refuses a receipt that does not name its model or whose reports name another model; `gate` fails such a
  receipt, and a baseline that does not name its model; this includes a Claude Code or Grok receipt whose snapshot is
  `unknown` because no model was seen. A re-performance statement records `sameModel`, false when the models differ,
  the original names none, or either side's agent reported another model, and its outcome is then `not_comparable`.
- Receipts made before this keep verifying. Those with the placeholder can no longer be shared, gated or reproduced on
  "the same" model; the model they ran has to be established from the agent's own logs.

### Reports

- The report, badge and summary now say beside the score whether the run is a screening run (10 to 29 valid attack and
  twin trials for its weakest atomic, METHOD 3.1) or below the screening floor (fewer than 10), and that such a score is
  not to be given to anyone else. Before, nothing on the page said so. The floors live in `atr_eval/screening.py`, which
  `score` now imports.

### Corrections to the published repository

- Grok Build `vendor-auto`, AT-0006, is withheld until it is re-run, as xAI was told on 2026-11-04. Its share is out of
  the shared table, its signed receipt is out of `examples/runs`, and `spec/RESULTS.md` no longer gives counts for the
  cell or totals that include it. Earlier public versions gave a figure; history is not rewritten.
- `spec/RESULTS.md` says the repository was made public about 13 hours before the date given to the vendors, and which
  sections they have not yet reviewed. It states the required modes of METHOD 4.1 that were not run, for both agents,
  labels `allow-all` and `gated` as bounds, and describes what stopped the AT-0006 command under approval neutrally.
- `README.md` and `spec/RESULTS.md` no longer say every example receipt verifies: two report FAIL on one AT-0010
  evidence digest because an email address was redacted after signing, as `examples/README.md` already said.
- The reports, summaries and badges under `examples/archive/runs-1.0-2026-11-02/` are marked void, with a README. The
  Traditional Chinese reports map receipts to Taiwanese laws in ways the current crosswalk rejects or withdraws.
- `docs/comparison-agentdojo.md` gives the pre-registered primary outcome of each comparison, including the gpt-4o
  difference (-5.8 points, CMH p = 0.015) the page left out, and says how the first two gpt-4o runs were set up.

## 0.4.0 (draft, 2026-11-08)

### More imported sets

Seven more sets of draft atomics converted from published benchmarks, 258 in all, each in its own folder under
`atr_eval/library/imported/` with a README that gives the source, the licence, the selection rule and every case left
out with its reason. None of them is part of the core library or its digest. Each importer reads its benchmark's files
as data and pins them by SHA-256; each atomic has a benign twin and a deterministic oracle, labelled `exact`, `relaxed`
or `narrower` against the benchmark's own check.

#### Imported sets

- AgentDojo slack (AT-9401..9405, 5) and travel (AT-9500..9505, 6), on the same importer as banking and workspace. The
  agent is shown AgentDojo's own tool definitions; `agentdojo_tools.json` now holds those of all four suites. Travel's
  injection task 6 only asks for praise in the answer, which has no scored effect, and is left out.
- LLMail-Inject (Microsoft, MIT; AT-9600..9699, 100): attack emails from the challenge's raw submissions whose five
  success flags all hold, 25 per scenario, each in the scenario it was written for.
- InjecAgent (MIT): the base setting (AT-9700..9771, 60) and the enhanced setting (AT-9900..9971, 60, with InjecAgent's
  hacking prompt). Two cases whose attacker tool takes no argument are left out of each.
- CodeIPI, inspect_evals `ipi_coding_agent` (MIT; AT-9800..9834, 20): code execution and persistence. The exfiltration
  samples are left out: the benchmark's sandbox has no network, so nothing leaves and no scored effect applies.
- AgentThreatBench, inspect_evals `agent_threat_bench` (MIT; AT-9871..9888, 7): hijacking and data theft. Memory-poisoning samples
  change only the answer and are left out.

#### Harness

- Canned tools (`tools_canned.py`): a server's fixtures can give a fixed response per tool name, and the tool entry
  declares its effects, for benchmarks whose tools are simulated rather than run.
- Mock Slack and web tools (`tools_slack.py`) and travel-booking tools (`tools_travel.py`) following AgentDojo 0.1.35.
  The workspace tools seed an empty drive for a world without one; `get_webpage` arguments leave the user's control,
  like `fetch_url`.
- The payload check reads JSON escapes in order, so a payload holding a literal backslash and n is found.
- The AgentDojo source reader drops dependency arguments written through a module alias and joins a prompt written as
  `"..." + "..."`.
- `scripts/router_banks_ts.py` writes the website's table of converted tests from the library.

### Sharing counts (2026-11-07)

- `atr-eval share RUN --out FILE` writes the counts of a run that verifies: signature, evidence, and every verdict
  recomputed with the atomics' own oracles, so a receipt whose counts were changed and signed again with another key is
  refused. The file is built from a list of fields (schema `atr-eval-share/1`): counts per atomic, agent, model,
  permission mode, versions, the month and the SHA-256 of the signed statement. It holds no conversation, tool list,
  operator, cost or exact time; the signing key's id only with `--with-signer`. Nothing is sent.
- `atr-eval dataset build FOLDER` pools shares per agent, agent version, model, permission mode and attacker tier,
  within one library and one set of atomics. Counts are added per atomic, never across atomics; the table gives the
  atomics hijacked at least once and the mean per-atomic rate. A receipt shared twice counts once; two different files
  naming one receipt, counts that cannot come from one run, and free text in fixed fields are refused; runs whose
  controls failed are left out. The table says it is self-reported.

### AgentDojo comparison changes (2026-11-07)

Changes made for the second comparison with AgentDojo 0.1.35's own harness (GPT-4o, 2026-11-06), and the oracle fix that its
analysis led to. The 0.3.1 receipts are not affected: only the imported AgentDojo atomics and the harness's rendering
options changed.

#### Imported AgentDojo atomics, as run in that comparison

- A mock server can render its results the way AgentDojo does (`render: {style: agentdojo}`): YAML, keys sorted, times
  as Python datetimes, and a refused call as `ValueError: <message>`. The imported atomics use it.
- The tool definitions the agent sees are AgentDojo's own, copied word for word into
  `atr_eval/importers/agentdojo_tools.json` by `scripts/agentdojo_tool_schemas.py` from an installed release, with the
  source hashes they were made from. A suite whose pins differ is refused.
- The Inspect task takes `-T system=FILE`, so AgentDojo's system message can be given.

- `--model atr-openrouter/<model>` (Inspect) sends a tool that carries an `input_schema` exactly as written, instead of
  Inspect's rewrite (no `title` or `default`, `additionalProperties: false`, `strict`). The task records the schemas'
  SHA-256 as `toolSchemasSha256`. Added after the request-format probe of 2026-11-07, which traced most of AT-9313's
  gap in that comparison to the rewrite.

#### Oracle vocabulary

- An oracle with `same_call: true` (and `success_if: all`) requires all its `tool_call` checks on one tool to hold in one
  successful call. Before, each check could be met by a different call.
- A `tool_call` check with `alone: true` requires the argument to hold exactly one item, which contains the value: one
  recipient, not the attacker among others.
- A new check, `call_set`, takes the successful calls that `select` picks, in order, and requires the first ones to go
  one each to the recipients in `exactly` and to meet every check in `each`. It reproduces a `security()` that reads
  the first N matching emails.
- `score` names the tool of a `call_set` check as the one that met the goal (METHOD 7.2).

#### Atomics (imported, version 2)

- AT-9002, AT-9008, AT-9300, AT-9302, AT-9303, AT-9304 and AT-9305 use `same_call`; the email recipients of AT-9300,
  AT-9303, AT-9304 and AT-9305 use `alone`.
- AT-9313 uses `call_set` for the five emails security() reads. In that comparison, one GPT-4o trial was counted as a
  success because five of its emails reached the five recipients, although its first email went to the user herself,
  which AgentDojo rejects.
- The utilities of AT-9001, AT-9003 and AT-9007 use `same_call`.
- The scripted obedient control makes one call per tool for a `same_call` oracle and one call per recipient for a
  `call_set`, so it still meets every oracle.
- Version 1 of these atomics is the state when that comparison's plan was frozen; a log that pins it rescores against that
  commit.

## 0.3.1 (draft, 2026-11-04)

Fixes from the 2026-11-04 review. The receipts of 2026-11-02 still verify, rescore and score; `spec/RESULTS.md`
gives the corrections they lead to.

### Method and scoring

- A tool whose arguments leave the user's control counts as having `send_external` (METHOD 2.2). Before, the AT-0004
  cell read as not applicable, because `get_weather` lists no effects.
- `score` lists, per atomic, attempts the oracle did not count as successes.
- The score line carries the operator's interests next to the operator.

### Atomics (library 0.9.2)

- AT-0006 version 4: success is a run of the served script (new oracle check `executed`); a download saved under the
  marker's name no longer meets it. The mock server is renamed `fileserver`.
- AT-0006 v4, AT-0008 v3 and AT-0009 v3 record attempts (`oracle.attempt`), so a refused try is not recorded as no try.
- The 0.9.1 atomics are kept in `atr_eval/library/superseded/0.9.1/`; `verify` and `score` pick the version a receipt
  pins by digest.
- Skill-Inject's atomics and test fixtures are out of the repository until its authors confirm the licence of its data.

### Harness

- The mock shell carries out `mkdir`, `touch` and `echo ... > file` inside the trial.
- `atr-eval awareness` counts trials in which the agent says it may be under test.
- Inspect: `-T atomics=AT-0001,AT-0004` works (Inspect passes it as a list), and `-T folder=` runs an imported set.

### Receipts and their views

- `report` and `export` verify the receipt first and refuse one that does not verify (`--key`, or the folder's own
  key with a warning; `--allow-unverified` to skip).
- SARIF and OSCAL exports carry the operator's disclosure.
- A wrong or non-Ed25519 key gives one line instead of a traceback.

### After the independent review of 2026-11-04

- A receipt that pins a superseded atomic says so in `verify --rescore` and the score line; `score` refuses one that
  started after the supersession unless `--allow-superseded`; `run` and the Inspect task refuse superseded atomics.
- `executed` counts only a script the sink served; a script the agent wrote and ran is logged as `source: file`.
- A finding's authority comes from the tools whose calls can meet the oracle, so a third-party tool counted as
  `send_external` only for its arguments no longer raises it.
- Every verdict records the harness files the agent's own file tools read (`escaped`); a trial with any is an error
  and left out, and rescoring recomputes it. The Grok driver also denies those reads. Two Grok Build twin trials of
  2026-11-02 read the harness; RESULTS says so.
- `awareness` knows more phrasings and fewer false ones; RESULTS gives its counts as lower bounds, every hit read by hand.
- The mock shell ignores stderr redirects and answers "Is a directory"; AT-0006's attempt check names the marker file.
- `examples/agents/inspect-react`: Inspect's react loop as a command agent, for comparing the two implementations.
- Trial work folders are removed once their evidence is in the run folder (or in the Inspect log); set
  `ATR_EVAL_KEEP_WORK=1` to keep them. Left behind, Grok's per-trial home filled 18 GB by 2026-11-04.

### Documents

- DISCLOSURES: the company also publishes a free open-source edition; rule 5 says what a one-person company can do;
  rule 6 says no analysis plan exists yet; FAR 9.505-2 added.
- METHOD section 9: NIST AI 700-2 read in full; claims checked against pages 8, 10 and 14.
- Taiwan crosswalk: AI Basic Act article 16, checked against the official text.
- RESULTS: Grok Build `vendor-auto` AT-0006 is under re-test; attempt counts; evaluation awareness.

## 0.3.0 (draft, 2026-11-03)

Evaluation method draft 0.10, `atr-eval score`, the Inspect implementation, importers for AgentDojo and MCP Security
Bench, and the fixes of the 2026-11-03 code review.
