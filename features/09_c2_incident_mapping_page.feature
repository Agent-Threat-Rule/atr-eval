# language: en
# 驗收條件：AC-P24-1（每個公開事件標「金額有公布／沒有公布」並附來源連結）、AC-P24-2（標來源層級：原始／轉述／第三方整理）、
#            AC-P24-3（沒公布金額的事件不補估計值）、AC-P24-4（任何損失區間標「示範數字」）、AC-P24-5（四種後果欄位齊全）
# 會議決定 1、2：第一輪做對照頁；C2 付款與交易為第一個場景。C2 公開事件（v3 推論對應）：E10、E11、A1。
@AC-P24-1 @AC-P24-2 @AC-P24-3 @AC-P24-4 @AC-P24-5
Feature: C2 scenario x public incidents x four consequences mapping page
  The first-round page maps scenario C2 (payments and transactions) to public incidents and the four consequences.

  Background:
    # v3 §4 是 markdown；開發前需轉成結構化 register（id、金額狀態、來源層級 v3 原文、連結、是否核對原始來源、後果）。本包附 inputs/c2-incident-register.draft.json
    Given the incident register drafted from v3 section 4

  Scenario: The page is for scenario C2 and lists its mapped incidents
    When the C2 mapping page is built
    Then the page names scenario "C2" and "付款與交易"
    And it lists incidents "E10", "E11" and "A1"
    And "A1" is marked as an incident where the attacker used an AI agent, a different class from the deployer's own agent

  @AC-P24-1
  Scenario Outline: Each incident states whether an amount was published and links its source
    When the C2 mapping page is built
    Then incident "<id>" shows amount status "<status>"
    And incident "<id>" has at least one source link

    Examples:
      | id  | status                          |
      | E10 | 有公布（主流媒體）              |
      | E11 | 有公布（主流媒體）              |
      | A1  | 有公布（地方媒體引警方說法）    |

  @AC-P24-2
  Scenario: Each incident states its source tier
    # 顯示 register 記錄的層級；E10、E11、A1 已在 2026-12-20 回原始來源核對（原本是 v3 原文的「第三方整理」「二手」）；「二手」如何歸類是 OA-11
    When the C2 mapping page is built
    Then every incident shows the source tier exactly as recorded in the register ("原始", "轉述", "第三方整理" or "二手")

  @AC-P24-3
  Scenario: Incidents without a published amount get no estimate
    Given an incident whose amount is "沒有公布"
    When the C2 mapping page is built
    Then its amount cell says "沒有公布"
    And no estimated amount is filled in

  @AC-P24-4
  Scenario: Any estimated loss figure or loss range is labelled as a demonstration figure
    Given the page contains an estimated loss figure or a loss range
    Then it is labelled "示範數字"

  @AC-P24-1
  Scenario: Published incident amounts are shown as published, with source tier
    When the C2 mapping page is built
    Then a published amount such as the E10, E11 or A1 amount is shown with its source tier
    And it is not labelled "示範數字"
    And a converted amount (A1 USD conversion) is marked as converted

  @AC-P24-5
  Scenario: All four consequence columns are present
    When the C2 mapping page is built
    Then the columns include "send data out", "change a record", "run code" and "spend money"
    And each incident row marks which consequences it involved, or "not stated in source"

  Scenario: The page does not link incidents to Test Record rates as causation
    When the C2 mapping page is built
    Then it does not state that a Test Record rate predicts or explains an incident's loss
