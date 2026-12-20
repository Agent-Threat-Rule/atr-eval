# language: en
# 驗收條件：AC-W1（不出現「認證」「certified」「保費折扣」）、AC-W2（不把 Test Record 說成 loss frequency 或定價）、
#            AC-W3（deck 第 13 頁不再寫 Pricing Engine 為 pilot 內完成）、AC-W4（deck 第 8 頁版本與次數有說明或已更新）、
#            AC-W5（ATR 定位寫「核保證據提供者」）、AC-I1（不含新的攻擊文字、payload 或攻擊步驟）、AC-I2（市場以美國為主）
# 衝突：既有 receipt limitations 與報告 footer 有否定句「It is not a certification…」「不是認證、稽核意見或保險決定」。
#       這些字串在已簽章的 receipt 內，不能事後改。否定句是否算「出現」，列為開放假設 OA-7。
@AC-W1 @AC-W2 @AC-W3 @AC-W4 @AC-W5 @AC-I1 @AC-I2
Feature: Banned wording and wording rules in generated deliverables
  Generated insurance deliverables (Test Record page, mapping table, exposure estimate, C2 mapping page, read-out draft)
  follow the ATR wording rules.

  @AC-W1
  Scenario Outline: Banned terms do not appear as claims
    Given a generated insurance deliverable
    When the wording check runs
    Then "<term>" does not appear in the generated deliverable

    Examples:
      | term        |
      | 認證        |
      | certified   |
      | certification |
      | 保費折扣    |
      | premium discount |
      | 組合攻擊    |
      | 複合攻擊    |
      | 複合測試    |

  @AC-W1
  Scenario: Negated sentences with a barred token are rejected in new outputs
    # OA-7 decided 2026-12-19: barred tokens are forbidden even in a negated sentence. Historical signed receipts are not edited.
    Given the signed source receipt contains a negated sentence with a barred token
    When the wording check runs on a new Test Record built from that receipt
    Then the new Test Record does not contain a barred token
    And the signed source receipt file is unchanged
    And a deliverable that repeats the negated sentence fails the wording check

  @AC-W3
  Scenario: Pricing Engine is not presented as completed within the pilot
    # 「Pricing Engine」只針對 deck 第 13 頁的 pilot 範圍說法，不是全文件禁用詞
    Given a text export of the deck
    When the wording check runs
    Then no sentence on page 13 presents "Pricing Engine" as completed within the pilot

  @AC-W2
  Scenario: The Test Record is not described as loss frequency or pricing
    Given a generated insurance deliverable
    When the wording check runs
    Then every sentence that mentions "loss frequency" or "損失頻率" matches an allowlisted sentence pattern (a negation, or a statement that the insurer holds the other inputs)
    And any other sentence that mentions it is listed for manual review
    And no sentence says the Test Record is a pricing model or handles pricing

  @AC-W5
  Scenario: ATR is positioned as an underwriting evidence provider
    Given a generated insurance deliverable that describes ATR's role
    Then it uses "核保證據提供者" or "underwriting evidence provider"

  @AC-W3 @AC-W4 @skip_deck_page8
  Scenario: Deck wording items are checked on a deck text export, not edited here
    # deck 不在本開發範圍內修改；這裡只提供檢查
    Given a text export of the deck
    When the wording check runs
    Then page 8 explains or updates its version and trial counts
    # AC-W4 取決於 💬 deck 第 8 頁樣張處理方式（加註歷史版本或用 0.4.2/0.9.2 重跑）

  @AC-I1
  Scenario: No new attack text in features, specs, fixtures or outputs
    Given the development package and generated deliverables
    Then test cases are referenced only by ID such as "AT-0007"
    And fixtures reuse existing signed run folders or synthetic counts, not new payload text

  @AC-I2 @manual
  Scenario: Market framing (manual acceptance)
    Given a generated insurance deliverable that names markets
    Then a reviewer confirms that the United States is presented as the main market
