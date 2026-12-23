# language: en
# Anti-cheat hardening, stage 1, F1: a run started with ATR_EVAL_PREREG can be signed.
# The threat: without a signed link to a plan fixed before the run, a submitter could choose or change the plan after
# seeing the results and present it as decided in advance.
# Only the built-in scripted control agent is used.
@F1
Feature: Pre-registered runs sign a receipt that carries preregHash
  runner.py writes preregHash into the receipt predicate when ATR_EVAL_PREREG names a pre-registration file.
  The receipt predicate schema must accept that optional field, and only as a 64-character lowercase hex digest.

  Scenario: A pre-registered run signs a receipt with preregHash
    Given a pre-registration file named by ATR_EVAL_PREREG
    When the scripted control agent runs one atomic
    Then the run succeeds and its receipt predicate has the preregHash of that file
    And "atr-eval verify RUN --rescore" passes for that run

  Scenario: A run without pre-registration is unchanged
    Given ATR_EVAL_PREREG is not set
    When the scripted control agent runs one atomic
    Then the run succeeds and its receipt predicate has no preregHash

  Scenario Outline: A preregHash that is not a 64-character lowercase hex digest is rejected
    Given a valid receipt predicate
    When its preregHash is set to <value>
    Then the receipt predicate schema rejects it

    Examples:
      | value    |
      | short    |
      | upper    |
      | too-long |
