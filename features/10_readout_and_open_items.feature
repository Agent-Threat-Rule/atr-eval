# language: en
# 驗收條件：AC-5a（⑤ 有議程與紀錄）、AC-5b（read-out 列出共有弱點與下一步）
# ⑤ 主要是會議與文件交付，不是程式功能；這裡用可檢查的文件結構描述。
@AC-5a @AC-5b
Feature: Working session and read-out deliverable structure
  Deliverable (5) is the week-7 working session and the week-8 read-out.

  @AC-5a
  Scenario: Agenda and minutes exist
    Given the week-7 working session
    Then an agenda file exists
    And a minutes file exists that lists attendees, decisions and open items

  @AC-5b
  Scenario: The read-out lists shared weaknesses and next steps
    Given Test Records for more than one deployment
    When the read-out is drafted
    Then it lists weaknesses shared across deployments, each linked to the Test Record rows that show them
    And it lists next steps
    And it follows the wording rules of the banned wording check

  @OA-1
  Scenario: Deployment scope is an open assumption
    # 💬 保戶 vs 保險業者範圍、「兩家保戶」未決；read-out 不預設部署數量或類型
    Given the deployment scope has not been decided
    Then the read-out template does not hard-code a number or type of deployments
