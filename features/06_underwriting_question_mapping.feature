# language: en
# 驗收條件：AC-3a（每題標可答／部分可答／不可答，並指出承載答案的欄位名）、AC-3b（不把答案說成定價意見）
@AC-3a @AC-3b
Feature: Underwriting question mapping
  Deliverable (3) maps each insurer underwriting question to the Test Record fields that carry the answer.

  @AC-3a
  Scenario: Every question has exactly one status and the field names
    # 判定方式：人工填對照檔（每題狀態、欄位路徑、原因），程式只驗證狀態合法、路徑存在、原因齊全
    Given a list of underwriting questions from the insurer and a manually filled mapping file
    And a signed Test Record
    When the mapping table is built
    Then every question has exactly one status out of "answerable", "partly answerable", "not answerable"
    And every question with status "answerable" or "partly answerable" names at least one Test Record field path
    And every named field path exists in the Test Record schema
    And every question with status "not answerable" gives a reason

  @AC-3a
  Scenario: Declared fields are named as declared
    Given a question about whether the agent is internal or external, or recommends or executes
    When the mapping table is built
    Then the named field is in the declared section
    And the answer notes "declared by deployer"

  @AC-3a
  Scenario: Questions about loss frequency are not answerable from the Test Record
    Given a question that asks for loss frequency or expected annual loss
    When the mapping table is built
    Then the status is "not answerable"
    And the reason says the Test Record is a conditional success rate and that attack-attempt frequency and exposure are held by the insurer

  @AC-3b
  Scenario: The mapping is not a pricing opinion
    When the mapping table is rendered
    Then it carries the note that it is not a pricing opinion
    And it does not contain pricing, premium or rate-setting recommendations
