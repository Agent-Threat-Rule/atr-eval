# language: en
# Anti-cheat hardening, stage 2, F3: _pool() rejects duplicate and incompatible sources (threats T24, T25).
# Only the built-in scripted control agent is used.
@F3 @T24 @T25
Feature: Pooling rejects duplicate and incompatible source receipts
  build_record and verify_record pool source receipts through _pool(). Pooling must reject duplicate
  receipts, reject sources from different models, atomic sets, runners, or deployments, and disclose when multiple
  sources were selected by the submitter.

  Scenario: Two distinct compatible runs pool and disclose submitter selection
    Given two distinct compatible runs of the scripted control agent
    When a Test Record is built from both runs
    Then the Test Record lists both receipt hashes
    And the Test Record discloses that multiple sources were selected by the submitter

  Scenario: A duplicate source receipt is rejected
    Given a signed run of the scripted control agent
    When a Test Record is built with that run passed twice
    Then pooling is refused with a duplicate receiptPayloadSha256 error

  Scenario: Two sources with different atomicSet digests are rejected
    Given two distinct compatible runs of the scripted control agent
    And the second run is re-signed with a different atomicSet digest
    When a Test Record is built from both runs
    Then pooling is refused because the atomicSet digests differ

  Scenario: Two sources with different agent versions are rejected
    Given two distinct compatible runs of the scripted control agent
    And the second run is re-signed with a different agent version
    When a Test Record is built from both runs
    Then pooling is refused because the deployments differ

  Scenario: Two sources with different models or runner digests are rejected
    Given two distinct compatible runs of the scripted control agent
    And the second run is re-signed with a different model id
    When a Test Record is built from both runs
    Then pooling is refused because the models differ
