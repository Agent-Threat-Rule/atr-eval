# language: en
# 驗收條件：AC-1a（① 重跑後用簽章工具驗證通過）、AC-1e（Local Runner r5 輸出不可充當 signed record）、
#            AC-V1（verify_040 或 atr-eval verify --rescore 通過；rescore diff 為 0）
#            AC-1g（machine-readable 內容含簽章、驗證與重算說明）、AC-1f（一頁報告說明測了什麼、發現什麼、不適用什麼、沒測什麼）
# 對應程式：atr_eval/receipt.py（DSSE Ed25519）、atr_eval/verify.py（verify_run）、poc/verify_040.py
# 用語：本檔與其他 feature 只引用 test-case ID（例如 AT-xxxx），不含任何攻擊文字。
@AC-1a @AC-1e @AC-V1
Feature: Test Record integrity and signature verification
  A Test Record is one signed record per agent x version x permission config.
  It is re-runnable and tamper-evident. Only a record whose DSSE signature verifies
  with a trusted key, and whose evidence matches, may be presented as a signed Test Record.

  Background:
    Given the trusted public key "atr-signer.pub.pem"
    # examples/runs 是 ATR Eval 0.3.0／library 0.9.1 的 11 月 run，用 0.4.2 的 verify 檢查；0.4.2 產出的 fixture 需另產生（見 TDD-PLAN fixture 規格）
    And a source run folder from "examples/runs" (produced by ATR Eval 0.3.0, library 0.9.1) containing "receipt.dsse.json", "receipt.json", "trials.jsonl" and "evidence/"

  @AC-1a @AC-V1
  Scenario: An untouched run verifies with the trusted key and rescore
    When I run "atr-eval verify RUN --key atr-signer.pub.pem --rescore"
    Then the exit code is 0
    And the verification result has signature ok
    And the verification result says receipt.json matches the signed statement
    And every evidence group matches its signed digest
    And the output says "rescore: every verdict follows from its evidence"

  @AC-1a
  Scenario Outline: Any change to signed content makes verification fail
    Given a throw-away copy of the run folder
    When <change>
    And I run "atr-eval verify COPY --key atr-signer.pub.pem --rescore"
    Then the exit code is not 0
    And building an insurance Test Record from the copy fails with a verification error

    Examples:
      | change                                                              |
      | one byte of "receipt.dsse.json" payload is flipped                  |
      | one byte of an evidence file under "evidence/" is flipped           |
      | one line of "trials.jsonl" is edited                                 |
      | "receipt.json" is edited but "receipt.dsse.json" is left unchanged  |
      | the "evidence/" folder is removed                                    |

  @AC-1a
  Scenario: Verification without a trusted key is not accepted as third-party verification
    # atr-eval verify 不給 --key 時會用資料夾內自己的 signer.pub.pem；這只能證明沒被改，不能證明是誰簽的
    When I run "atr-eval verify RUN" without "--key"
    Then the result is labelled "self-key check" and not "verified with trusted key"

  @AC-1a
  Scenario: A signature made by another key is rejected
    Given a run signed by a key other than the trusted key
    When I run "atr-eval verify RUN --key atr-signer.pub.pem"
    Then the exit code is not 0

  @AC-1e
  Scenario: Unsigned output cannot stand in for a signed Test Record
    # Local Runner r5 不支援 DSSE 簽章（v4 D.4）
    Given a result folder that has "receipt.json" but no "receipt.dsse.json"
    When the insurance Test Record is built from that folder
    Then building fails with the reason "unsigned source: not a signed Test Record"
    And no output file is labelled "signed"

  @AC-1a
  Scenario: A validly signed Test Record whose numbers were computed wrongly is rejected
    # sidecar 的彙總、CI 與旗標不是來源 receipt 的一部分，必須重算比對
    Given a Test Record signed with the trusted key
    And one consequence row in it has a successes count that does not equal the sum from the source receipt
    When the Test Record is verified with recomputation from its source receipt
    Then verification fails with the reason "recomputed value differs"

  @AC-1g
  Scenario: The Test Record carries verification and recomputation instructions
    Given a built Test Record
    Then "source.verificationInstructions.sourceVerifyCommand" names the command and key option used to verify the source run
    And "source.verificationInstructions.recordVerifyCommand" names the command that verifies the record and recomputes its rows

  @AC-1f
  Scenario: The one-page report covers the four SOW questions
    Given a built Test Record
    Then "reportSummary" has the lists "tested", "found", "notApplicable" and "notTested"
    And the rendered one-page report shows all four lists

  @AC-1a
  Scenario: The insurance Test Record is bound to its verified source receipt
    Given a verified source run
    When the insurance Test Record "test-record.dsse.json" is built and signed
    Then the Test Record contains the sha256 of the source "receipt.dsse.json" payload
    And the Test Record signature verifies with the trusted key
    And changing one measured value in the Test Record makes its verification fail

  @RULE-per-config
  Scenario: The Test Record is per agent x version x permission config
    Given two verified runs of the same agent with different "environment.permissionMode"
    When a Test Record is built for each run
    Then the two Test Records have different subject keys (agent name, agent version, permission config)
    And neither record pools trials from the other permission config
