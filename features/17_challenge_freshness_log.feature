# language: en
# Anti-cheat hardening, stage 4, F7: Challenge Nonce, Freshness Window, local hash-chain manifest, LogClient (T19).
# Only the built-in scripted control agent is used.
@F7 @T19
Feature: Challenge nonce, freshness window, local hash-chain manifest, and offline log verification
  New receipts use predicateType receipt/v0.11 while v0.9 and v0.10 remain accepted.
  A verifier can check challenge nonce freshness against a challenge registry, verify a local
  hash-chain manifest for tampering or unfinished runs, and verify RFC 6962 inclusion proofs offline.

  Scenario: A run with a matching fresh challenge nonce verifies as fresh
    Given a verifier challenge registry with an active challenge
    When the scripted control agent runs one atomic with that challenge
    Then freshness evaluation reports "fresh"

  Scenario: A receipt whose nonce does not match the registry fails as nonce-mismatch
    Given a verifier challenge registry with an active challenge
    When the scripted control agent runs one atomic with a different nonce
    Then freshness evaluation fails with "nonce-mismatch"

  Scenario: A run without a challenge nonce passes Tier 1 as no-challenge
    Given ATR_EVAL_PREREG is not set
    When the scripted control agent runs one atomic
    Then freshness evaluation passes with "no-challenge"

  Scenario: Tampering a middle entry in a local hash-chain manifest is detected
    Given a local hash-chain manifest with 3 entries
    When the middle manifest entry is modified
    Then local hash-chain verification fails with "chain-broken"
