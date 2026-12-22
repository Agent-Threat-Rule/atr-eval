# language: en
# Anti-cheat hardening, stage 4, F8: Test Record page 1 disclosure blocks A through H.
# Only the built-in scripted control agent is used.
@F8
Feature: Test Record page 1 presents disclosure blocks A through H
  Every new Test Record includes firstPageDisclosure with blocks A through H and renders them
  clearly on page 1 without any barred wording. Historical legacy fixtures continue to verify.

  Scenario: A new Test Record includes and renders all disclosure blocks A through H
    Given a signed run of the scripted control agent
    When a Test Record is built for page 1 disclosure checks
    Then the Test Record contains all firstPageDisclosure blocks A through H
    And the rendered page 1 contains blocks A through H with zero barred wording

  Scenario: Missing any block in firstPageDisclosure fails schema validation
    Given a signed run of the scripted control agent
    When a Test Record is built for page 1 disclosure checks
    And block "D_completenessAndErrors" is removed from firstPageDisclosure
    Then Test Record schema validation rejects it
