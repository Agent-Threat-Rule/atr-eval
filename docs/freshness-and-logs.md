# Checking a receipt against outside records

A valid signature does not say whether a run is new, or whether other runs were left out. The checks on this page compare a
receipt with a record kept somewhere else. All are optional, work offline and write nothing. They are flags of
`atr-eval verify` and of `atr-eval insurance verify-record`, where they apply to every `--source`, not to `--prior-source` or
`--reference-run`. A check that fails makes the command fail.

## Is this run the one I asked for?

1. Make a random value and write it in your registry:

   ```json
   {"challenges": [{"challengeId": "2026-12-acme", "nonce": "<a long random value>",
                    "issuedAt": "2026-12-01T09:00:00Z", "expiresAt": "2026-12-08T09:00:00Z",
                    "singleUse": true, "usedBy": []}]}
   ```

2. The operator runs `atr-eval run ... --challenge-nonce <value> --challenge-id 2026-12-acme`.
3. When the receipt arrives, before the challenge expires:
   `atr-eval verify <run folder> --key <key> --challenge-registry registry.json --require-challenge`.

| Result | Meaning |
|---|---|
| `fresh` | the nonce is yours, has not expired, and the receipt's times fit |
| `no-challenge` | the receipt has none; this fails only with `--require-challenge` |
| `nonce-mismatch` | the nonce is not in the registry, or belongs to another `challengeId` |
| `previously-accepted` | it is past `expiresAt`, but `usedBy` lists this receipt and no other (passes) |
| `expired` | it is past `expiresAt` by your clock, and `usedBy` does not list this receipt alone |
| `reused` | `usedBy` names another receipt, or two receipts in this command share a single-use challenge |
| `clock-skew` | the run started or finished before the challenge was issued, or in the future (5 minutes allowed), or its times cannot be read |

**Single use is yours to enforce.** The command only reads the registry. After you accept a receipt, add the SHA-256 of its
signed payload to `usedBy`; the command prints it. Until you do, a second receipt with the same nonce also passes.
The hash names the content, not who signed it: `usedBy` and the run log also match a copy signed with another key. Give `--key`,
so that only the signer you expect passes.

**Expiry applies when you accept a receipt, not afterwards.** Once `usedBy` lists that receipt alone, checking the archived
receipt again after `expiresAt` gives `previously-accepted`. The command does not know when you added the entry, so add it
only for a receipt that was `fresh`.

Times need a time zone. A registry with an unknown field, a missing time or the same nonce twice is refused.

`fresh` shows that whoever signed the receipt knew the nonce. The start time comes from the operator's clock, so it does not
show that the trials ran after you issued it.

## What else did the operator run?

With `ATR_EVAL_PREREG` set to a pre-registration file, `run` writes to a run log: `run-manifest.jsonl` next to that file, or
the path in `ATR_EVAL_RUN_MANIFEST`. It adds `started` before any trial, then `finished` with
`receiptPayloadSha256`, or `aborted`. Each entry carries the hash of the one before it. Runs that share a log wait for each other to write.

Only `atr-eval run` writes to the log. A receipt made with `from-inspect` is never in it, so `--local-manifest` reports
`receipt-missing` for it. The same goes for a run that began before the log was linked and finished after.

`verify --local-manifest run-manifest.jsonl` checks the links and that the receipt ends a run in the log under the same
pre-registration, and lists runs that never ended.

It also lists runs that finished under the same pre-registration but whose receipts the command did not verify. With
`insurance verify-record` it verifies every `--source`, the `--prior-source` folders of a retest, and the
`--reference-run` that the record uses. For a `--prior-source` given with a baseline record, only the signature is
checked, not the evidence, so its run stays in the list. Runs that were verified only as a prior source or as the
reference run are named separately with that role, because the record's rates do not count their trials. Which runs
these are, and whether they share a pre-registration with a source, comes from their signed receipts, so editing the
log does not hide them. The log only gives their names. Runs left out under another pre-registration, such as that of
a prior source or the reference run, are not listed. Ask the operator for the others: leaving out runs that went badly
makes a result look better. A listed run is not always one that was held back: it may be of another agent, release or
test set under the same plan, or later than the ones verified. The list does not change the exit code. Runs are
compared by the SHA-256 of the signed payload, so formatting `receipt.dsse.json` again changes nothing. Runs that aborted are
only counted, and entries without hashes are not compared. Finished runs whose `preregHash` is missing or malformed
cannot be compared either, and their number is printed. When nothing is listed, that does not show that no run was
left out.

| Result | Meaning |
|---|---|
| `local-chain-only` | the entries follow from each other |
| `local-chain-partial` | so do the later ones, but the first were written by an `atr-eval` that did not link them, and are neither checked nor matched with receipts |
| `not-chained` | no entry has a hash (fails) |
| `chain-broken` | an entry was changed, removed or added out of order (fails) |
| `receipt-missing`, `prereg-mismatch`, `log-missing` | the receipt is not in the log, is under another plan, or there is no log (fails) |

**The operator keeps this log and can rewrite all of it, or cut entries off its end.** It cannot show that no run was left
out. An `atr-eval` from before this change adds entries without a hash, which breaks the chain.

## Is the receipt in a public log?

`verify --log-proof proof.json` checks an RFC 6962 inclusion proof. The leaf is the signed payload of the
receipt: the decoded `payload` of `receipt.dsse.json`, whose SHA-256 a Test Record in a file of its own states as
`receiptPayloadSha256`. (A Test Record inside a receipt cannot hold the hash of that receipt: it states the hash of the receipt
without the record.) The signature
is not in the leaf, so the log shows that this content was logged, not which signature it had. The command checks the signature
of the receipt you have with `--key`.

```json
{"leafIndex": 1, "treeSize": 3, "auditPath": ["<hex>", "<hex>"], "rootHash": "<hex>", "signedCheckpoint": {}}
```

A proof alone can be made up, so one of these is required, and when both are given both must hold:

- `--log-key`: the log operator's public key. `signedCheckpoint` must be a statement signed with it over the same `treeSize`
  and `rootHash`. The key that signed the receipt is not accepted.
- `--log-root`: the root hash, which you got from the log itself.

With [`--trust-policy`](insurance-test-record.md#whose-key-signed-it), the `--log-key` must be listed there with the role
`log-operator` and not be revoked. Otherwise the command stops before it checks anything. Without a policy, the key is taken
as you gave it. Get it from the log operator, not from the run folder: the command does not refuse a log key that lies there.
`--log-root` alone names no key, so the policy has nothing to check: it works the same with and without one.

A policy may list the key that signed the Test Record, or the policy itself, as `log-operator`. The key is then accepted, and the
output says that both come from the same party. If you want a witness, list only operators that are independent of whoever ran
the tests. The command cannot tell that two different keys belong to the same party.

With several sources, the file holds `{"byReceiptPayloadSha256": {"<payload sha256>": <proof>, ...}}`, with one proof for each.
`logged` does not show when the receipt was added, or that every run was logged. The project runs no log yet, and `atr-eval`
does not submit anything to one.
