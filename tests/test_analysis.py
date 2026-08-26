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


def test_response_stays_loose_for_technique_without_known_check_mapping():
    """SQL 注入（sqli-injection-burst）沒有對應到任何 checker.py 檢查
    （related_check_ids 是空 tuple）——維持原本寬鬆判定，remediation
    不管 check_id 是什麼都算數，不會因為做這個功能反而讓沒有對照表的
    技術永遠配不上。"""
    events = [
        {
            "team": "red", "event_id": "r1", "observed_at": "2026-08-19T11:00:00+08:00",
            "event_type": "red.action", "message": "sqlmap -u http://x/product?id=1 --batch",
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
