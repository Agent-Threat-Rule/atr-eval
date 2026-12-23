# language: en
# Anti-cheat hardening, F5: a reader's trust policy gives the trust tier (threat T5).
# Only the built-in scripted control agent is used.
@F5 @T5
Feature: A reader's trust policy gives a signing key its trust tier
  The reader lists the keys they trust, by SHA-256 and role. The tier follows from the signing key and that list alone, so
  nothing the signer supplies can raise it, and it is not stored in the Test Record.

  Scenario: A key listed as atr-witness
    Given a signed run of the scripted control agent
    And a trust policy that lists the run signing key with role "atr-witness"
    When the run is loaded with that trust policy
    Then its trust tier is "witnessed-atr-key"

  Scenario: A key listed as enterprise-org
    Given a signed run of the scripted control agent
    And a trust policy that lists the run signing key with role "enterprise-org"
    When the run is loaded with that trust policy
    Then its trust tier is "org-key"

  Scenario: External trust does not raise the tier of an unlisted key
    Given a signed run of the scripted control agent
    And a trust policy that does not list the run signing key
    When the run is loaded with that trust policy and external trust
    Then its trust tier is "self-signed"

  Scenario: A revoked key is refused
    Given a signed run of the scripted control agent
    And a trust policy that marks the run signing key as revoked
    When the run is loaded with that trust policy
    Then it is refused because the key is revoked
