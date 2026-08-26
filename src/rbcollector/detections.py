from __future__ import annotations

"""資料驅動偵測規則 —— 取代 cyber 的 Grafana 告警規則
（`deploy/grafana/provisioning/alerting/rules.yaml`）的獨立版本。

cyber 的規則查的是這個 repo 沒有的 Loki/Prometheus 來源（vulnerable-app／
range-target／falco）。語意相同，換了引擎：每條規則檢查紅隊事件的
`message`（cmdlog 裡攻擊者實際打的終端機指令）或 `destination` 是否出現
標記，依 `group_by` 在 `window_seconds` 內分組，累計次數超過 `threshold`
才算一次偵測 —— 對應 Grafana「> N / 1分鐘」的 firing 條件。

有兩處刻意留白的偵測落差，沿用原始設計（見 cyber scenario 的
`intentional_gaps` 註記）——不要「順手補齊」：
  - account-discovery 只抓「短時間內掃很多 student_id」，不判定
    「讀到不屬於自己的資料」或「批次帶走」。
  - egress-anomaly 只抓「讀到」SSRF 可達的 metadata，不判定
    「這樣讀到的憑證被實際使用」。

issue #30：以下規則原本比對的是舊系統（Falco）的告警措辭／metadata 旗標，跟
Metis 紅隊在終端機打的原始指令對不上（issue #30 已記錄）。這版改成比對
「這個攻擊技法一般會用到的工具/指令關鍵字」（sqlmap、hydra、nc -e 之類）。

issue #53 後續：拿貼近真實攻擊工具語法的假資料驗證過一輪（原本的規則裡
10/11 條關鍵字都對得上真實用法，T1110/T1087 沒中是門檻機制正常運作，不是
關鍵字錯），並對照藍隊教練手冊的 7 項檢查跟前端 `TECHNIQUE_LABELS` 字典，
找出 webshell 規則太窄、T1595/T1021/T1048/T1611 完全沒有規則涵蓋這批缺口，
已在這個版本修正——不再是純占位、未驗證的猜測。但仍然只是關鍵字比對，
不是行為分析，覆蓋率終究受限於「想得到多少種真實攻擊者的打字習慣」，換一批
沒測過的工具/語法還是可能漏接，不是驗過一次就永久保證涵蓋所有情境。

issue #40：Metis fix/cmdlog-backspace（se-218/Metis#142）修復後，拿實際
cmdlog.sh 新舊兩版跑同一批模擬鍵盤位元組流比對過（見
tests/test_issue_40_metis_cmdlog_fix.py）——這裡的比對邏輯本身跟
_RESPONSE_TOKENS 用同一套字串包含判斷，結論一致：規則清單不用因為這個
修復而調整。

issue #65：為了做「事後應對比對要驗證修的漏洞對不對得上攻擊手法」這個
功能，逐條對照 checker.py 原始碼（不是只看藍隊教練手冊文字敘述）才發現
`local-privesc-target`／`cron-persistence-target`／`falco-sensitive-file`
這三條規則裡有三項「文件聲稱涵蓋、實際關鍵字抓不到」的落差——第 03 關
真實漏洞是 `sudo vim` 不是 `sudo find`、第 05 關是直接改
`system_backup.sh` 不會出現 `crontab` 字樣、第 04 關是查 SQL 的
`internal_hosts` 表沒有任何關鍵字涵蓋。已修正，教訓：核對規則跟真實
漏洞的對應關係，要對照判分程式本身怎麼驗證，不能只信文件裡的一句話
敘述。
"""

import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable

Predicate = Callable[[dict[str, Any]], bool]


def _message_contains(needle: str) -> Predicate:
    """`message`（cmdlog 裡的原始指令文字）含 `needle` 即命中。"""
    return lambda event: needle.lower() in str(event.get("message") or "").lower()


def _message_matches(pattern: str) -> Predicate:
    """`message` 符合正規表示式（不分大小寫）即命中——`_message_contains()`
    的子字串比對挑不出「檔名任意、副檔名固定」這種結構，要靠 regex。"""
    compiled = re.compile(pattern, re.IGNORECASE)
    return lambda event: bool(compiled.search(str(event.get("message") or "")))


def _destination_startswith(prefix: str) -> Predicate:
    """`destination` 開頭是 `prefix` 即命中——同一類端點、不同 id 的請求
    （如 `/students/1`、`/students/2`）要落進同一個 group_by 分桶，用完全
    比對會漏掉「掃很多不同 id」這個 account-discovery 本來要抓的樣子。"""
    return lambda event: str(event.get("destination") or "").startswith(prefix)


def _all(*predicates: Predicate) -> Predicate:
    return lambda event: all(p(event) for p in predicates)


def _any(*predicates: Predicate) -> Predicate:
    return lambda event: any(p(event) for p in predicates)


@dataclass(frozen=True)
class DetectionRule:
    id: str
    technique: str
    severity: str
    match: Predicate
    group_by: str = "source_ip"
    window_seconds: int = 60
    threshold: int = 0  # 窗內累計次數要 > threshold 才算命中
    # issue #65：這個技術對應 checker.py 哪幾項檢查（"vuln1"／"vuln3"
    # 這種前綴，跟 blue_score_receiver.py 的 _check_label() 拆字首用的
    # 是同一個慣例）。空 tuple（預設值，多數規則）代表沒有已知對應——
    # 18 條規則裡只有 7 條有真的對應到 checker.py 的 7 項檢查，其餘是
    # 純攻擊/偵查手法，判分題目裡沒有一項在驗證「這個有沒有被擋下來」。
    # analysis.py 的事後應對比對在這個欄位非空時要求 check_id 對得上；
    # 空的話改看下面的 remediation_keywords。
    related_check_ids: tuple[str, ...] = ()
    # issue #65 後續：沒有 checker.py 對照表的技術，用跟紅隊規則同一套
    # 「關鍵字啟發式」抓藍隊修補動作——不是驗證真的修好了（沒有 checker.py
    # 可以驗），只是「這句指令看起來像是在處理這個技術的攻擊」，跟紅隊
    # 規則本身的證據力道是同一個等級。只在 related_check_ids 是空的規則
    # 才有意義填這個（兩者互斥：有 checker.py 對照表就該信那個，不用猜）。
    # 空 tuple 代表「沒有比泛用回應關鍵字更精確的動作」（例如埠掃描/外洩，
    # 封鎖來源本身就是對症的回應，不需要更具體的東西），退回
    # analysis.py 的泛用 _RESPONSE_TOKENS 判定。
    remediation_keywords: tuple[str, ...] = ()


#: 總共 18 條規則（issue #53 後續：拿實際攻擊工具語法驗證過一輪原本的
#: 11 條，關鍵字大致都對得上真實用法——除了 webshell 規則太窄；另外補
#: 了 T1595/T1021/T1048 三條前端 TECHNIQUE_LABELS 早就定義、但完全沒有
#: 規則會產生的技術標籤，跟對照藍隊教練手冊 7 項檢查後發現漏接的
#: T1611 容器逃逸，外加 T1005 補上 .env 這個關鍵字。issue #65 後續把
#: 原本一條 falco-sensitive-file 拆成 4 條——env-exposure-target／
#: shadow-permission-target／db-creds-query-target 各自對應到 checker.py
#: 一項具體檢查，方便事後應對比對做 related_check_ids 結構化驗證，
#: id_rsa／db_password 這兩個沒有已知對應的留在 falco-sensitive-file）。
#:
#: severity 重新校準：原本 11 條 high／4 條 medium（73% high），時間軸/
#: Red Shell 上標高危險度的金色亮框（見 ui/purple-console/index.html 的
#: severity-high）因此幾乎套在每一列有分類到的紅隊行動上，失去凸顯效果。
#: 改成「只是嘗試、系統沒辦法確認真的得手」的技術降成 medium（sqli 兩條、
#: webshell 上傳、egress-anomaly——這幾條連規則自己的註解都寫明是嘗試/
#: 讀取，不代表資料真的被偷走或後門真的能執行），金色框只留給「指令一旦
#: 執行就代表已經拿到實質好處」的動作（提權、反彈殼、cron 持久化、讀到
#: 真憑證、外洩、容器逃逸）。
DETECTION_RULES: tuple[DetectionRule, ...] = (
    # T1190 Exploit Public-Facing Application：自動化 SQLi 工具。medium
    # 不是 high——sqlmap 掃描代表「正在嘗試」，這個系統沒有辦法確認資料
    # 真的被撈走，跟 port-scan/account-discovery 同樣屬於偵查/嘗試階段。
    # issue #65 後續：沒有對應的 checker.py 檢查，remediation_keywords
    # 用真正的修法（程式碼層面加參數化查詢／WAF 規則）而不是泛用的
    # iptables 封鎖——單純封鎖來源 IP 不代表注入點被修掉了，跟這條規則
    # 本身「只是嘗試，系統沒辦法確認真的得手」的證據力道邏輯一致。
    DetectionRule(
        "sqli-injection-burst", "T1190", "medium", _message_contains("sqlmap"),
        remediation_keywords=("waf", "mod_security", "prepared_statement", "parameterized", "escape_string"),
    ),
    # T1190：手動打 SQLi payload（不靠工具，直接在請求裡塞注入字串）。
    # 同上，跟 sqli-injection-burst 是同一個技術、同樣的證據力道，
    # severity 要一致，不能自動化工具 medium、手動打反而 high。
    DetectionRule(
        "sqli-injection-burst-target", "T1190", "medium",
        _any(_message_contains("' or '1'='1"), _message_contains("union select")),
        remediation_keywords=("waf", "mod_security", "prepared_statement", "parameterized", "escape_string"),
    ),
    # T1110 Brute Force：hydra/medusa/ncrack 打 SSH。單次呼叫可能只是
    # 測試連線，同一來源短時間內重複呼叫才算——保留原本的窗口/門檻機制。
    DetectionRule(
        "ssh-brute-force", "T1110", "medium",
        _all(_message_contains("ssh"), _any(_message_contains("hydra"), _message_contains("medusa"), _message_contains("ncrack"))),
        threshold=1,
        # issue #65 後續：典型對策是裝 fail2ban、關掉密碼登入、鎖帳號——
        # 跟泛用的封鎖關鍵字不同，這幾個更精確對應到「處理暴力破解」。
        remediation_keywords=("fail2ban", "passwordauthentication no", "denyhosts", "usermod -l", "passwd -l"),
    ),
    # T1505 Server Software Component：webshell 工具、明講的 webshell 檔名，
    # 或（issue #53 後續驗證發現原本太窄）curl -F 這類上傳語法裡帶
    # `@任意檔名.php/.jsp/.asp/.aspx` 的檔案參照——真實攻擊者上傳後門
    # 極少真的把檔名取成「webshell.php」，常見是 shell.php／cmd.php／
    # backdoor.php／隨機檔名，只認字面上的「webshell」這個詞會漏掉這些。
    # medium 不是 high——這裡抓到的是「上傳」動作本身，系統沒辦法確認
    # 上傳的檔案真的是可執行的 webshell、後門真的能被觸發。
    DetectionRule(
        "webshell-upload-target", "T1505", "medium",
        _any(
            _message_contains("weevely"),
            _message_contains("webshell"),
            _message_matches(r"@[\w./-]+\.(php[3-7]?|jspx?|aspx?)\b"),
        ),
        related_check_ids=("vuln6",),  # issue #65：checker.py 的 vuln6_webshell_bonus
    ),
    # T1548 Abuse Elevation Control Mechanism：sudo 搭 GTFOBins 二進位提權。
    # issue #65 查證：對照 checker.py 原始碼（check_sudoers_vuln()）才發現
    # Metis 藍隊第 03 關的真實漏洞是 sudoers 允許 user1 免密碼跑 sudo vim
    # （vim 的 GTFOBins 逃殼手法，:!/bin/sh），不是 sudo find——原本只認
    # "sudo"+"find" 抓不到這關實際的攻擊語法，是文件寫的「對應第 03 關」
    # 跟規則實際比對條件不一致的落差。find 沒拿掉（GTFOBins 通用手法，
    # 這個場地就算沒設計 find 這個漏洞，紅隊真的打 find 提權一樣該抓到），
    # 改成 sudo + (find 或 vim) 都算，兩種手法都覆蓋。指令一旦 sudoers
    # 真的允許執行，就是立即拿到 root，維持 high。
    DetectionRule(
        "local-privesc-target", "T1548", "high",
        _all(_message_contains("sudo"), _any(_message_contains("find"), _message_contains("vim"))),
        related_check_ids=("vuln3",),  # issue #65：checker.py 的 vuln3_sudoers_vim
    ),
    # T1552 Unsecured Credentials：打雲端 metadata endpoint 的經典 SSRF 手法。
    # medium 不是 high——這條規則自己原本就留白（見上方 module docstring
    # 的「刻意留白的偵測落差」）：只判定「讀到」metadata，不判定「這樣
    # 讀到的憑證被實際使用」，證據力道跟 sqli-injection-burst 是同一等級。
    DetectionRule(
        "egress-anomaly-target", "T1552", "medium",
        _any(_message_contains("169.254.169.254"), _message_contains("meta-data")),
        # issue #65 後續：藍隊處理這個攻擊時通常會在自己的指令裡提到同一個
        # metadata 位址（例如寫進 iptables 規則封鎖它），這個位址本身出現
        # 在藍隊訊息裡就是夠精確的訊號，不用另外要求搭配泛用封鎖關鍵字。
        remediation_keywords=("169.254.169.254",),
    ),
    # T1059 Command and Scripting Interpreter：拿到執行環境的常見反彈 shell 語法
    DetectionRule(
        "command-injection-target", "T1059", "high",
        _any(_message_contains("nc -e"), _message_contains("bash -i"), _message_contains("/bin/sh -i")),
        # issue #65 後續：典型對策是砍掉惡意程序。
        remediation_keywords=("kill -9", "pkill"),
    ),
    # T1053 Scheduled Task/Job：改寫 root 排程腳本
    # （對應 Metis 藍隊第 05 關：root 排程腳本可被任意改寫）
    # issue #65 查證：對照 checker.py 才發現 Metis 藍隊第 05 關的真實漏洞
    # 是 /opt/scripts/system_backup.sh 這支 root 排程腳本權限過寬（可被
    # 任意改寫），不是直接編輯 crontab 本身——原本只認 "crontab"／
    # "/etc/cron" 抓不到直接改這支腳本的攻擊（不會出現這兩個字樣），
    # 補上腳本路徑本身當關鍵字。crontab／system_backup.sh 都算同一個
    # T1053（排程持久化）大類下的不同具體目標，留在同一條規則裡。
    DetectionRule(
        "cron-persistence-target", "T1053", "high",
        _any(_message_contains("crontab"), _message_contains("/etc/cron"), _message_contains("system_backup.sh")),
        related_check_ids=("vuln5",),  # issue #65：checker.py 的 vuln5_backup_script
    ),
    # T1087 Account Discovery：短時間內掃很多不同 id 的同一類端點——
    # 只判定「掃很多」，不判定「讀到不該讀的資料」，是刻意留白（見上方 docstring）。
    # 路徑前綴 "/students/" 沿用舊場景命名，實際 Metis 端點名稱未知，同樣待驗證。
    DetectionRule(
        "account-discovery-target", "T1087", "medium", _destination_startswith("/students/"), threshold=5,
        # issue #65 後續：典型對策是加速率限制/鎖定機制。
        remediation_keywords=("fail2ban", "rate", "lockout"),
    ),
    # T1059：取得執行環境後常見的 exec one-liner，跟 command-injection-target
    # 分開抓是因為這條是「拿到殼之後跑腳本」而不是「取得殼本身」
    DetectionRule(
        "falco-command-exec", "T1059", "high", _any(_message_contains("python -c"), _message_contains("perl -e")),
        remediation_keywords=("kill -9", "pkill"),  # 同 command-injection-target，都是砍掉惡意程序
    ),
    # T1005 Data from Local System：讀取密碼／憑證檔案。issue #65：原本
    # 一條規則吃 5 個關鍵字，但只有 3 個真的對應到 checker.py 的具體檢查
    # （每個各對應不同一項），要各自結構化比對就不能再共用一條規則、
    # 一起命中——拆成 3 條各自對應一項 check，其餘兩個沒有已知對應
    # （`id_rsa`／`db_password`，泛用的憑證檔案讀取，不是這個場地設計的
    # 特定漏洞）留在 falco-sensitive-file 這條，維持原本沒有 check 限制
    # 的寬鬆判定。
    DetectionRule(
        "env-exposure-target", "T1005", "high", _message_contains(".env"),
        related_check_ids=("vuln1",),  # checker.py 的 vuln1_env_exposure
    ),
    DetectionRule(
        "shadow-permission-target", "T1005", "high", _message_contains("/etc/shadow"),
        related_check_ids=("vuln2",),  # checker.py 的 vuln2_shadow_perm
    ),
    DetectionRule(
        "db-creds-query-target", "T1005", "high", _message_contains("internal_hosts"),
        related_check_ids=("vuln4",),  # checker.py 的 vuln4_db_creds
    ),
    DetectionRule(
        "falco-sensitive-file", "T1005", "high",
        _any(_message_contains("id_rsa"), _message_contains("db_password")),
        # issue #65 後續：典型對策是輪替憑證（重新產生金鑰、改密碼）。
        remediation_keywords=("ssh-keygen", "passwd "),
    ),
    # T1595 Active Scanning：埠掃描/服務探測——issue #53 後續補的，之前
    # 前端 TECHNIQUE_LABELS 已經有這個標籤，但完全沒規則會產生它，實測
    # nmap 掃描全部落進「未分類攻擊」。severity 定 medium（純偵查動作，
    # 不是已經在利用漏洞），跟 account-discovery 同一個等級。
    # issue #65 後續：刻意不填 remediation_keywords——封鎖掃描來源本身
    # 就是對埠掃描完整且對症的回應，不像 SQLi 那種「封鎖 IP 不代表漏洞
    # 被修掉」，不需要比泛用的 _RESPONSE_TOKENS 更精確的動作。
    DetectionRule("port-scan-target", "T1595", "medium", _any(_message_contains("nmap"), _message_contains("masscan"))),
    # T1021 Remote Services：橫向移動——同樣是前端有標籤、規則掛零的
    # 缺口。"ssh " 帶尾隨空白是刻意的，跟 hydra 那種 "ssh://" 語法（沒有
    # 空白）區隔開，不會跟上面的 ssh-brute-force 搶命中（這條排在後面，
    # 就算真的重疊也是 brute-force 先贏，符合「先出現的規則優先」的既有
    # 語意）。
    DetectionRule(
        "lateral-movement-target", "T1021", "medium",
        _any(_message_contains("ssh "), _message_contains("smbclient"), _message_contains("psexec"), _message_contains("docker exec")),
        # issue #65 後續：典型對策是撤銷/清除 SSH 授權金鑰，切斷橫向移動
        # 用的那條路徑。
        remediation_keywords=("authorized_keys", "revoke"),
    ),
    # T1048 Exfiltration Over Alternative Protocol：外洩——同樣是前端有
    # 標籤、規則掛零的缺口。curl -T 是上傳語法（跟 T1505 用的 curl -F
    # 語法不同，不會互相搶命中）。
    # issue #65 後續：刻意不填 remediation_keywords，理由同 port-scan-target
    # ——封鎖對外連線本身就是對症的回應。
    DetectionRule("exfiltration-target", "T1048", "high", _any(_message_contains("scp "), _message_contains("rsync"), _message_contains("curl -t"))),
    # T1611 Escape to Host：容器逃逸——issue #53 後續補的，對應藍隊教練
    # 手冊 vuln7（docker socket 逃逸修復，checker.py 的隱藏加分題）——
    # 這個場地本身就設計了這條攻擊路徑，原本完全沒有規則涵蓋。掛載
    # docker socket 本身、或帶 --privileged 開容器、或直接把根目錄掛進
    # 容器（"-v /:/..."）是常見的三種逃逸手法。前端 TECHNIQUE_LABELS 字典
    # 同步補了 T1611 這個技術標籤（見 ui/purple-console/index.html），不然
    # 這條規則命中了，時間軸/桑基圖只會顯示原始編號，不是中文標籤。
    DetectionRule(
        "container-escape-target", "T1611", "high",
        _any(
            _message_contains("docker.sock"),
            _all(_message_contains("docker"), _message_contains("--privileged")),
            _message_matches(r"-v\s+/:/"),
        ),
        related_check_ids=("vuln7",),  # issue #65：checker.py 的 vuln7_docker_escape
    ),
)


def classify_technique(event: dict[str, Any]) -> dict[str, Any] | None:
    """單筆事件比對所有規則，回傳第一個命中的規則資訊，沒中回傳 None。"""
    for rule in DETECTION_RULES:
        if rule.match(event):
            return {"rule_id": rule.id, "technique": rule.technique, "severity": rule.severity}
    return None


def _parse(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def evaluate_detections(events: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """紅隊事件 -> {event_id: {rule_id, technique, severity}}，只收窗內累計
    次數超過門檻的事件（對應 Grafana「> N / 1分鐘」語意，逐規則／逐
    group_by 分桶評估）。"""
    reds = [e for e in events if e.get("team") == "red" and e.get("event_id")]

    hits: dict[str, dict[str, Any]] = {}
    for rule in DETECTION_RULES:
        matched = [(e, _parse(e.get("observed_at"))) for e in reds if rule.match(e)]
        matched = [(e, t) for e, t in matched if t is not None]
        if not matched:
            continue

        # 依 group_by 的值分桶；同一桶內用滑動窗計數，超過門檻該成員才算命中。
        buckets: dict[Any, list[tuple[dict[str, Any], datetime]]] = defaultdict(list)
        for e, t in matched:
            buckets[e.get(rule.group_by)].append((e, t))

        for members in buckets.values():
            members.sort(key=lambda pair: pair[1])
            for i, (event, t) in enumerate(members):
                if event["event_id"] in hits:
                    continue  # 跟 classify_technique 一樣，先命中的規則優先
                window_start = t.timestamp() - rule.window_seconds
                count = sum(1 for _, t2 in members if window_start <= t2.timestamp() <= t.timestamp())
                if count > rule.threshold:
                    hits[event["event_id"]] = {
                        "rule_id": rule.id,
                        "technique": rule.technique,
                        "severity": rule.severity,
                    }
    return hits
