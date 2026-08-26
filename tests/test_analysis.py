from rbcollector.analysis import summarize


def _red(observed_at: str):
    return {
        "team": "red",
        "observed_at": observed_at,
        "event_type": "red.action",
        "message": "webshell upload",
    }


def _cmdlog(observed_at: str, message: str):
    return {"team": "blue", "observed_at": observed_at, "event_type": "blue.log", "message": message}


def _remediation(observed_at: str):
    return {"team": "blue", "observed_at": observed_at, "event_type": "blue.remediation", "message": "checker.py: webshell 後門封鎖 已修復"}


# issue #33：藍隊事後應對（封鎖/修補）——獨立於 30 秒即時偵測窗口的
# 5 分鐘比對，cmdlog 關鍵字跟 checker.py 驗證過的 blue.remediation 事件
# 兩者都要出現在窗口內才算數，缺一不可。

def test_response_hit_requires_both_signals_within_five_minutes():
    events = [
        _red("2026-08-19T11:00:00+08:00"),
        _cmdlog("2026-08-19T11:03:00+08:00", "iptables -A INPUT -s 10.0.0.10 -j DROP"),
        _remediation("2026-08-19T11:03:10+08:00"),
    ]
    result = summarize(events)
    row = result["correlations"][0]
    assert row["status"] == "hit"
    assert row["detection_method"] == "response"
    assert row["latency_ms"] == 180_000  # 以 cmdlog 那筆的時間算，不是 remediation 那筆
    assert result["detected"] == 1
    assert result["detection_rate"] == 1.0


def test_response_not_counted_with_only_cmdlog_keyword():
    # 有看起來像在封鎖的指令，但 checker.py 沒有對應的 remediation 事件
    # （可能指令打錯、改錯檔案，根本沒修好）——不能只憑猜測就算數。
    events = [
        _red("2026-08-19T11:00:00+08:00"),
        _cmdlog("2026-08-19T11:03:00+08:00", "iptables -A INPUT -s 10.0.0.10 -j DROP"),
    ]
    result = summarize(events)
    assert result["correlations"][0]["status"] == "visibility_gap"
    assert result["detected"] == 0


def test_response_not_counted_with_only_remediation_event():
    # checker.py 驗證過修好了，但完全找不到對應的 cmdlog 指令——同樣不夠
    # 可靠（見 issue #33 設計討論），維持 gap。
    events = [
        _red("2026-08-19T11:00:00+08:00"),
        _remediation("2026-08-19T11:03:10+08:00"),
    ]
    result = summarize(events)
    assert result["correlations"][0]["status"] == "visibility_gap"
    assert result["detected"] == 0


def test_response_outside_five_minute_window_not_counted():
    events = [
        _red("2026-08-19T11:00:00+08:00"),
        _cmdlog("2026-08-19T11:06:00+08:00", "iptables -A INPUT -s 10.0.0.10 -j DROP"),  # 6 分鐘後
        _remediation("2026-08-19T11:06:10+08:00"),
    ]
    result = summarize(events)
    assert result["correlations"][0]["status"] == "visibility_gap"


def test_alert_within_30s_still_takes_priority_over_response_path():
    # 30 秒內已經有真的告警命中，不該再去看 5 分鐘窗口——即時偵測優先。
    events = [
        _red("2026-08-19T11:00:00+08:00"),
        {"team": "blue", "observed_at": "2026-08-19T11:00:05+08:00", "event_type": "blue.alert", "message": "sqli alert"},
        _cmdlog("2026-08-19T11:03:00+08:00", "iptables -A INPUT -s 10.0.0.10 -j DROP"),
        _remediation("2026-08-19T11:03:10+08:00"),
    ]
    result = summarize(events)
    row = result["correlations"][0]
    assert row["status"] == "hit"
    assert row["detection_method"] == "alert"
    assert row["latency_ms"] == 5_000


# issue #65：事後應對比對要驗證修的漏洞跟攻擊手法對不對得上——只在
# 這次紅隊技術有對應到 checker.py 檢查（DetectionRule.related_check_ids
# 非空）時才要求，且要靠 event_id（evaluate_detections() 只處理帶
# event_id 的紅隊事件，跟既有的技法標籤邏輯用同一個前提，不是新加的
# 限制）。

def test_response_requires_matching_check_id_for_mapped_technique():
    """webshell-upload-target 對應 checker.py 的 vuln6，remediation 的
    check_id 也是 vuln6 才算數——這是正常情況，應該還是 hit。"""
    events = [
        {
            "team": "red", "event_id": "r1", "observed_at": "2026-08-19T11:00:00+08:00",
            "event_type": "red.action", "message": "curl -F 'file=@shell.php' http://x/upload",
        },
        _cmdlog("2026-08-19T11:03:00+08:00", "rm -f /var/www/html/uploads/shell.php"),
        {
            "team": "blue", "observed_at": "2026-08-19T11:03:10+08:00", "event_type": "blue.remediation",
            "message": "checker.py: webshell 後門封鎖 已修復", "metadata": {"check_id": "vuln6"},
        },
    ]
    result = summarize(events)
    row = result["correlations"][0]
    assert row["status"] == "hit"
    assert row["detection_method"] == "response"


def test_response_rejected_when_check_id_does_not_match_technique():
    """跟上一個測試幾乎一樣的情境，差別只在 remediation 的 check_id 是
    vuln1（.env 修復），跟這次紅隊打的 webshell 上傳（對應 vuln6）對不
    上——即使 cmdlog 關鍵字、時間窗都符合，也不該算 hit。這是這輪查證
    真實資料時抓到的真實案例：紅隊打 SQL 注入卻配到「webshell 後門封鎖」
    的修補，手法完全對不上，issue #65 要修的就是這個。"""
    events = [
        {
            "team": "red", "event_id": "r1", "observed_at": "2026-08-19T11:00:00+08:00",
            "event_type": "red.action", "message": "curl -F 'file=@shell.php' http://x/upload",
        },
        _cmdlog("2026-08-19T11:03:00+08:00", "chmod 644 /var/www/html/.env"),
        {
            "team": "blue", "observed_at": "2026-08-19T11:03:10+08:00", "event_type": "blue.remediation",
            "message": "checker.py: .env 權限修復 已修復", "metadata": {"check_id": "vuln1"},
        },
    ]
    result = summarize(events)
    row = result["correlations"][0]
    assert row["status"] == "visibility_gap"
    assert row["detection_method"] is None


def test_response_stays_loose_for_fully_unclassified_red_action():
    """完全沒分類到任何規則的紅隊事件（tag 是 None）——維持修 issue #65
    之前的舊行為：泛用回應關鍵字 + 任何 blue.remediation（不管 check_id
    是什麼）都算數，不會因為做這個功能反而讓沒有分類的攻擊永遠配不上。"""
    events = [
        {
            "team": "red", "event_id": "r1", "observed_at": "2026-08-19T11:00:00+08:00",
            "event_type": "red.action", "message": "這句話不會命中任何一條 detections.py 規則",
        },
        _cmdlog("2026-08-19T11:03:00+08:00", "iptables -A INPUT -j DROP"),
        {
            "team": "blue", "observed_at": "2026-08-19T11:03:10+08:00", "event_type": "blue.remediation",
            "message": "checker.py: 任何一項 已修復", "metadata": {"check_id": "vuln7"},
        },
    ]
    result = summarize(events)
    row = result["correlations"][0]
    assert row["status"] == "hit"
    assert row["detection_method"] == "response"


# issue #65 後續：沒有 checker.py 對照表的技術（多數規則），改用跟紅隊
# 規則同一套「關鍵字啟發式」判斷藍隊是不是在處理，不用等 checker.py 的
# remediation 事件（反正也不會有）。

def test_response_requires_technique_specific_keyword_when_no_check_mapping():
    """SQL 注入沒有對應的 checker.py 檢查，改用技術專屬關鍵字——單純
    iptables 封鎖不代表注入點被修掉了，不該算數（即使窗內剛好有一筆
    不相關的 blue.remediation，因為這個模式根本不看 remediation 事件）。"""
    events = [
        {
            "team": "red", "event_id": "r1", "observed_at": "2026-08-19T11:00:00+08:00",
            "event_type": "red.action", "message": "sqlmap -u http://x/product?id=1 --batch",
        },
        _cmdlog("2026-08-19T11:03:00+08:00", "iptables -A INPUT -j DROP"),
    ]
    result = summarize(events)
    row = result["correlations"][0]
    assert row["status"] == "visibility_gap"


def test_response_hits_with_technique_specific_keyword_and_no_remediation_event():
    """同上情境，這次藍隊真的打了 SQLi 專屬的修補指令（加參數化查詢）
    ——不需要任何 blue.remediation 事件就該算 hit，因為 checker.py
    根本沒有對應的檢查可以驗證。"""
    events = [
        {
            "team": "red", "event_id": "r1", "observed_at": "2026-08-19T11:00:00+08:00",
            "event_type": "red.action", "message": "sqlmap -u http://x/product?id=1 --batch",
        },
        _cmdlog("2026-08-19T11:03:00+08:00", "改成 prepared_statement 避免注入"),
    ]
    result = summarize(events)
    row = result["correlations"][0]
    assert row["status"] == "hit"
    assert row["detection_method"] == "response"


def test_response_uses_generic_tokens_when_rule_has_no_specific_keywords():
    """port-scan-target 刻意不填 remediation_keywords（見 detections.py
    的說明：封鎖來源本身就是對症的回應）——泛用回應關鍵字就該算數。"""
    events = [
        {
            "team": "red", "event_id": "r1", "observed_at": "2026-08-19T11:00:00+08:00",
            "event_type": "red.action", "message": "nmap -sS -p- 10.0.0.0/24",
        },
        _cmdlog("2026-08-19T11:03:00+08:00", "iptables -A INPUT -j DROP"),
    ]
    result = summarize(events)
    row = result["correlations"][0]
    assert row["status"] == "hit"
    assert row["detection_method"] == "response"


def test_response_does_not_double_claim_same_blue_event_across_two_red_events():
    """issue #65 後續發現的既有缺口：一筆藍隊指令不該同時滿足兩個不相關
    的攻擊。sqli-injection-burst／sqli-injection-burst-target 是同一個
    技術的兩種攻擊語法（工具化／手動），remediation_keywords 清單完全
    一樣（都是 SQLi 的修法）——這裡故意讓兩筆紅隊事件都能碰到同一筆
    「加了 prepared_statement」的藍隊指令，只有先處理到的那筆該拿到它，
    另一筆該落空，不能兩筆都算 hit。"""
    events = [
        {
            "team": "red", "event_id": "r1", "observed_at": "2026-08-19T11:00:00+08:00",
            "event_type": "red.action", "message": "sqlmap -u http://x/product?id=1 --batch",
        },
        {
            "team": "red", "event_id": "r2", "observed_at": "2026-08-19T11:00:05+08:00",
            "event_type": "red.action", "message": "curl \"http://x/product?id=1' union select null--\"",
        },
        _cmdlog("2026-08-19T11:03:00+08:00", "改成 prepared_statement 避免注入"),
    ]
    result = summarize(events)
    hits = [r for r in result["correlations"] if r["status"] == "hit" and r["detection_method"] == "response"]
    # 只有一筆紅隊事件該拿到這句修補指令，不是兩筆都拿到。
    assert len(hits) == 1


def test_shared_correlation_id_produces_hit_and_latency():
    events = [
        {
            "team": "red",
            "observed_at": "2026-08-17T11:00:00+08:00",
            "source_ip": "10.0.0.10",
            "destination": "10.0.0.20",
            "correlation_id": "a-1",
            "event_type": "red.action",
            "message": "scan",
        },
        {
            "team": "blue",
            "observed_at": "2026-08-17T11:00:05+08:00",
            "source_ip": "10.0.0.10",
            "destination": "10.0.0.20",
            "correlation_id": "a-1",
            "event_type": "blue.alert",
            "message": "scan detected",
        },
    ]

    result = summarize(events)
    assert result["red_actions"] == 1
    assert result["detected"] == 1
    assert result["detection_rate"] == 1.0
    assert result["mttd_p50_ms"] == 5000
