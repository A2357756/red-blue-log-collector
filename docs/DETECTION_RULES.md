# 偵測規則詳述

[`src/rbcollector/detections.py`](../src/rbcollector/detections.py) 裡的資料驅動偵測規則清單——取代
`cyber` 的 Grafana 告警規則（`deploy/grafana/provisioning/alerting/rules.yaml`）。原本查的是這個 repo
沒有的 Loki/Prometheus 來源（vulnerable-app／range-target／falco），語意相同、換了引擎：每條規則檢查紅隊
事件的 `message`（cmdlog 裡攻擊者實際打的終端機指令）或 `destination` 是否出現標記，依 `group_by` 在
`window_seconds` 內分組，累計次數超過 `threshold` 才算一次偵測——對應 Grafana「> N / 1 分鐘」的 firing 條件。

這份文件只列規則本身怎麼比對；`hit`／`detection_gap`／`visibility_gap` 這個狀態主要是
[`analysis.py`](../src/rbcollector/analysis.py) 的 `correlate()` 另外算的，規則命中時額外幫該列標上
`rule_id`／`technique`／`severity`（見 [`docs/INTERFACE_CONTRACT.md`](INTERFACE_CONTRACT.md#detection-rules)）。
**issue #65 起有例外**：`related_check_ids` 非空的規則（下表倒數第二欄有寫具體 `vuln` 編號的那幾條），事後
應對比對（`_find_response_action()`）會要求配到的 `blue.remediation` 是同一項 checker.py 檢查才算 `hit`，
不是任何修補都算數。**issue #65 後續**再補上第二層：`related_check_ids` 是空的規則（多數技術，checker.py
沒有對應的判分題目、沒有 `blue.remediation` 事件可以等）改看 `remediation_keywords`（下表最後一欄）——
藍隊 cmdlog 有沒有命中這個技術專屬的修補關鍵字，不要求任何 `blue.remediation`。這兩種情況下規則分類都會
反過來影響狀態判定，不再是單純「事後貼標籤」；只有兩者都沒有的規則（`remediation_keywords` 也是空
tuple，見 `port-scan-target`／`exfiltration-target`）才退回泛用回應關鍵字（`_RESPONSE_TOKENS`）判定。
資料流全貌（Metis 檔案 → receiver → analysis.py → Purple Console）見 [`docs/ARCHITECTURE.md`](ARCHITECTURE.md)。

## 命中判定怎麼運作

- **`classify_technique(event)`**：單筆事件由上而下比對所有規則，回傳**第一個**命中的規則——規則清單有
  順序性，寫在後面的規則如果條件會跟前面重疊，永遠是前面的贏（例如下表 `lateral-movement-target` 的
  `"ssh "` 條件跟 `ssh-brute-force` 可能重疊，就是刻意讓 brute-force 先贏）。
- **`evaluate_detections(events)`**：只用在有 `threshold`／`window_seconds` 的門檻機制上——同一 `group_by`
  值（預設 `source_ip`）在 `window_seconds` 秒的滑動窗內，累計命中次數要**超過** `threshold`（`count > threshold`）
  該筆事件才算數。`threshold=0`（多數規則的預設值）代表窗內出現 1 次就算命中；`threshold=1` 代表窗內要
  出現 2 次以上才算數，以此類推。
- **`DetectionRule.related_check_ids`**（issue #65）：這個技術對應到 checker.py 哪幾項檢查（`"vuln1"` 這種
  前綴，跟 `blue_score_receiver.py` 的 `_check_label()` 拆字首用同一個慣例）。18 條規則裡只有 7 條有已知
  對應（下表倒數第二欄），其餘是純攻擊/偵查手法，checker.py 的 7 項判分題目裡沒有一項在驗證「這個有沒有
  被擋下來」。
- **`DetectionRule.remediation_keywords`**（issue #65 後續）：`related_check_ids` 是空的規則改用這個——
  跟紅隊規則本身同一套「關鍵字啟發式」判斷藍隊 cmdlog 是不是在處理這個技術，不驗證真的修好了（沒有
  checker.py 可以驗），證據力道跟紅隊規則本身一致。非空 tuple（下表最後一欄）用技術專屬關鍵字（例如
  SQLi 要看 `prepared_statement`／`waf` 這類，單純 `iptables` 封鎖不算數）；空 tuple（`port-scan-target`／
  `exfiltration-target`，封鎖來源本身就是對症的回應）退回泛用回應關鍵字（`_RESPONSE_TOKENS`）。

## 規則清單（共 18 條，10 條 `high`／8 條 `medium`）

嚴重度分兩級：`medium` 是「只代表嘗試，系統沒辦法確認真的得手」的技術（`sqli-injection-burst`／
`sqli-injection-burst-target`／`webshell-upload-target`／`egress-anomaly-target` 這幾條連規則自己的
比對條件都只是「送出攻擊/讀到端點」，不代表資料真的被撈走或後門真的能執行，跟 `port-scan`／
`account-discovery` 這類偵查階段動作證據力道相同）；`high` 留給「指令一旦真的執行就代表已經拿到實質
好處」的動作（提權、反彈殼、cron 持久化、讀到真憑證、外洩、容器逃逸）。時間軸／Red Shell 上的金色亮框
（`ui/purple-console/index.html` 的 `severity-high`）只套用在 `high` 這一級，`medium` 跟未分類攻擊都不會
有框——這條分級標準是設計來源，別因為看到某條規則字面上「聽起來很危險」就直覺改成 `high`。

| 規則 ID | ATT&CK 技術 | 嚴重度 | 比對條件 | 門檻／窗口 | 對應 Metis 藍隊教練手冊檢查項 | 沒有對應檢查時的事後應對關鍵字 |
|---|---|---|---|---|---|---|
| `sqli-injection-burst` | T1190 | medium | `message` 含 `sqlmap` | 窗內 >0 次（60s） | — | `waf`／`mod_security`／`prepared_statement`／`parameterized`／`escape_string` |
| `sqli-injection-burst-target` | T1190 | medium | `message` 含 `' or '1'='1` 或 `union select` | 窗內 >0 次（60s） | — | 同上（跟 `sqli-injection-burst` 是同一技術，共用清單） |
| `ssh-brute-force` | T1110 | medium | `message` 含 `ssh` **且**含 `hydra`／`medusa`／`ncrack` 其一 | 窗內 >1 次（即 2 次以上，60s） | — | `fail2ban`／`passwordauthentication no`／`denyhosts`／`usermod -l`／`passwd -l` |
| `webshell-upload-target` | T1505 | medium | `message` 含 `weevely`／`webshell`，或 regex 比對 `@任意檔名.(php\|jsp\|asp\|aspx)`（`curl -F` 上傳語法常見寫法） | 窗內 >0 次（60s） | vuln6：webshell 後門 | （`related_check_ids` 非空，看 vuln6 是否被 checker.py 驗證修復，不用這欄） |
| `local-privesc-target` | T1548 | high | `message` 含 `sudo`，且含 `find` 或 `vim`（兩種 GTFOBins 提權手法） | 窗內 >0 次（60s） | 第 03 關：sudoers 允許 `user1` 免密碼跑 `vim`（issue #65 對照 checker.py 才發現原本只認 `find`，抓不到這關真實用的 `vim` 手法） | （同上，`related_check_ids=vuln3`） |
| `egress-anomaly-target` | T1552 | medium | `message` 含 `169.254.169.254` 或 `meta-data`（雲端 metadata SSRF） | 窗內 >0 次（60s） | — | `169.254.169.254`（藍隊處理時通常會在自己的封鎖規則裡提到同一個位址，本身就是夠精確的訊號） |
| `command-injection-target` | T1059 | high | `message` 含 `nc -e`／`bash -i`／`/bin/sh -i`（反彈 shell 語法） | 窗內 >0 次（60s） | — | `kill -9`／`pkill`（砍掉惡意程序） |
| `cron-persistence-target` | T1053 | high | `message` 含 `crontab`／`/etc/cron`／`system_backup.sh` | 窗內 >0 次（60s） | 第 05 關：`/opt/scripts/system_backup.sh` 這支 root 排程腳本權限過寬（issue #65 對照 checker.py 才發現真的攻擊是直接改這支腳本，不會出現 `crontab` 字樣，補上腳本路徑本身） | （同上，`related_check_ids=vuln5`） |
| `account-discovery-target` | T1087 | medium | `destination` 開頭是 `/students/` | 窗內 >5 次（即 6 次以上，60s，`group_by=source_ip`） | — | `fail2ban`／`rate`／`lockout`（速率限制/鎖定機制） |
| `falco-command-exec` | T1059 | high | `message` 含 `python -c` 或 `perl -e`（取得殼後常見 one-liner） | 窗內 >0 次（60s） | — | `kill -9`／`pkill`（同 `command-injection-target`） |
| `env-exposure-target` | T1005 | high | `message` 含 `.env` | 窗內 >0 次（60s） | 第 01 關：`.env` 外洩 MySQL root 密碼（vuln1） | （同上，`related_check_ids=vuln1`） |
| `shadow-permission-target` | T1005 | high | `message` 含 `/etc/shadow` | 窗內 >0 次（60s） | 第 02 關：`/etc/shadow` 權限過寬（vuln2） | （同上，`related_check_ids=vuln2`） |
| `db-creds-query-target` | T1005 | high | `message` 含 `internal_hosts` | 窗內 >0 次（60s） | 第 04 關：`campus_db.internal_hosts` 查詢（vuln4，issue #65 對照 checker.py 才發現原本沒有關鍵字抓得到這關的 SQL 查詢語法） | （同上，`related_check_ids=vuln4`） |
| `falco-sensitive-file` | T1005 | high | `message` 含 `id_rsa`／`db_password` | 窗內 >0 次（60s） | — （泛用的憑證檔案讀取，不是這個場地設計的特定漏洞，沒有對應的 checker.py 檢查） | `ssh-keygen`／`passwd `（輪替金鑰/密碼） |
| `port-scan-target` | T1595 | medium | `message` 含 `nmap` 或 `masscan` | 窗內 >0 次（60s） | — | 空（刻意不填，封鎖掃描來源本身就是對症的回應，退回泛用回應關鍵字） |
| `lateral-movement-target` | T1021 | medium | `message` 含 `ssh `（尾隨空白）／`smbclient`／`psexec`／`docker exec` | 窗內 >0 次（60s） | — | `authorized_keys`／`revoke`（撤銷 SSH 授權金鑰，切斷橫向移動路徑） |
| `exfiltration-target` | T1048 | high | `message` 含 `scp `／`rsync`／`curl -t` | 窗內 >0 次（60s） | — | 空（刻意不填，理由同 `port-scan-target`——封鎖對外連線本身就是對症的回應） |
| `container-escape-target` | T1611 | high | `message` 含 `docker.sock`，或同時含 `docker`＋`--privileged`，或 regex 比對 `-v /:/`（掛根目錄進容器） | 窗內 >0 次（60s） | vuln7（隱藏加分題）：docker socket 逃逸 | （同上，`related_check_ids=vuln7`） |

> 未列出「對應檢查項」的規則，代表 `detections.py` 原始註解裡沒有明確標注對應 Metis 藍隊哪一關——不是
> 沒有關聯，只是尚未逐項比對確認，避免這裡寫錯誤的對應關係。「沒有對應檢查時的事後應對關鍵字」欄只在
> 「對應檢查項」是 `—` 時才有意義（見上方 `DetectionRule.remediation_keywords` 說明）；已經有 `vuln` 對應
> 的規則一律照 checker.py 驗證，不看這欄。

## 刻意留白的偵測落差（沿用自 `cyber` scenario 的 `intentional_gaps` 設計，不要「順手補齊」）

- **`account-discovery-target`**：只抓「短時間內掃很多不同 `student_id`」，不判定「讀到不屬於自己的資料」
  或「批次帶走」。
- **`egress-anomaly-target`**：只抓「讀到」SSRF 可達的 metadata，不判定「這樣讀到的憑證被實際使用」。

## 已知限制

這些規則全部是**關鍵字／正規表示式比對**，不是行為分析——覆蓋率終究受限於「想得到多少種真實攻擊者的打字
習慣」，換一批沒測過的工具或語法仍可能漏接，不是驗證過一次就永久保證涵蓋所有情境。歷史脈絡：

- **issue #30**：原本的規則比對的是舊系統（Falco）的告警措辭／metadata 旗標，跟 Metis 紅隊在終端機打的
  原始指令對不上，改成比對「這個攻擊技法一般會用到的工具/指令關鍵字」（`sqlmap`、`hydra`、`nc -e` 之類）。
- **issue #53 後續**：拿貼近真實攻擊工具語法的假資料驗證過一輪，原本規則裡多數關鍵字都對得上真實用法
  （`T1110`／`T1087` 沒中是門檻機制正常運作，不是關鍵字錯）；同時發現 `webshell` 規則太窄、
  `T1595`／`T1021`／`T1048`／`T1611` 前端 `TECHNIQUE_LABELS` 字典早就定義但完全沒有規則會產生，已在
  這個版本補上。
- **issue #40**：Metis `cmdlog.sh` 打字殘留（退格未正確重放）修復後，拿新舊版本 `cmdlog.sh` 跑同一批
  模擬鍵盤位元組流比對過（見 `tests/test_issue_40_metis_cmdlog_fix.py`）——比對邏輯本身跟藍隊事後應對
  判定（`analysis.py` 的 `_RESPONSE_TOKENS`）用同一套字串包含判斷，結論一致：規則清單不用因為這個修復
  而調整。
