from __future__ import annotations

from datetime import datetime
from statistics import median
from typing import Any

from rbcollector.detections import DETECTION_RULES, evaluate_detections

# issue #65：技術（規則 id）→ 對應到 checker.py 哪幾項檢查，事後應對
# 比對要用這個決定「這次要不要驗證修的漏洞對不對得上」。從 DETECTION_RULES
# 反查，不是另外編一份——規則本身的 related_check_ids 才是唯一出處，避免
# 這裡跟 detections.py 各寫一份、之後改規則忘記同步。
_RELATED_CHECK_IDS_BY_RULE: dict[str, tuple[str, ...]] = {r.id: r.related_check_ids for r in DETECTION_RULES}
# issue #65 後續：技術（規則 id）→ 沒有 checker.py 對照表時要用的專屬
# 修補關鍵字，同樣從 DETECTION_RULES 反查。
_REMEDIATION_KEYWORDS_BY_RULE: dict[str, tuple[str, ...]] = {r.id: r.remediation_keywords for r in DETECTION_RULES}


def correlate(events: list[dict[str, Any]], technique_hits: dict[str, dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """technique_hits：evaluate_detections(events) 的結果（event_id ->
    {rule_id, technique, severity}），issue #65 用來查這次紅隊事件的
    技術有沒有對應到 checker.py 的檢查，事後應對比對才知道要不要驗證
    check_id。summarize() 呼叫時會帶入自己算好的那份，這裡不重算一次；
    直接呼叫 correlate()（如測試）不帶就自己算，維持向後相容。"""
    if technique_hits is None:
        technique_hits = evaluate_detections(events)
    reds = [e for e in events if e.get("team") == "red"]
    blues = [e for e in events if e.get("team") == "blue"]
    results: list[dict[str, Any]] = []

    # 已經被某一列用掉的藍隊事件（alert 配對、事後應對 cmdlog、或它們背後
    # 依賴的 blue.remediation）——避免下面「藍隊自主修補」那段重複列出
    # 同一筆藍隊事件。用 id(event)（物件本身的記憶體位址）當 key，不是
    # event_id 欄位——測試 fixture 常常不帶 event_id，用欄位值當 key 在
    # 缺欄位時會整個失效（claim 永遠 no-op），物件識別才是真的可靠。
    claimed_blue_ids: set[int] = set()

    def _claim(event: dict[str, Any] | None) -> None:
        if event is not None:
            claimed_blue_ids.add(id(event))

    for red in reds:
        match = _find_match(red, blues)
        if match is not None:
            latency_ms = _delta_ms(red.get("observed_at"), match.get("observed_at"))
            if _is_detection(match):
                results.append({
                    "red": red,
                    "blue": match,
                    "status": "hit",
                    "latency_ms": latency_ms,
                    "detection_method": "alert",
                })
                _claim(match)
                continue
            # 30 秒內有配對到藍隊事件，但不是告警——先記下來當 fallback。
            # 事後應對比對（issue #33）等一下如果也沒找到更好的結果，就用
            # 這筆，沿用原本 detection_gap 的行為，不因為新增這條路就讓
            # 這種情況突然沒有 blue 可以顯示。
            fallback = {"red": red, "blue": match, "status": "detection_gap", "latency_ms": latency_ms, "detection_method": None}
        else:
            fallback = {"red": red, "blue": None, "status": "visibility_gap", "latency_ms": None, "detection_method": None}

        # issue #33：30 秒即時偵測沒找到告警，不代表藍隊完全沒處理——用
        # 獨立的 5 分鐘窗口找「事後應對」（封鎖/修補），跟上面的即時偵測
        # 窗口分開算，見 _find_response_action() 的說明。
        # issue #65：這次紅隊技術如果有對應到 checker.py 的檢查
        # （related_check_ids 非空），要求配到的 remediation 是那幾項
        # 檢查其中之一，不能隨便補一項不相關的漏洞就算應對了這次攻擊。
        # issue #65 後續：完全沒分類到規則（tag 是 None）才傳 None 給
        # remediation_keywords，觸發 _find_response_action() 的第 3 種
        # 模式（維持修這個之前的舊行為）；有分類到規則就一定傳一個
        # tuple（即使是空的），代表「這次不用等 checker.py 的
        # remediation 事件，看技術專屬關鍵字（或退回泛用關鍵字）就好」。
        tag = technique_hits.get(red.get("event_id"))
        rule_id = tag["rule_id"] if tag else None
        required_check_ids = _RELATED_CHECK_IDS_BY_RULE.get(rule_id, ()) if rule_id else ()
        remediation_keywords = _REMEDIATION_KEYWORDS_BY_RULE.get(rule_id, ()) if rule_id else None
        response = _find_response_action(red, blues, required_check_ids, remediation_keywords, claimed_blue_ids)
        if response is not None:
            results.append({
                "red": red,
                "blue": response,
                "status": "hit",
                "latency_ms": _delta_ms(red.get("observed_at"), response.get("observed_at")),
                "detection_method": "response",
            })
            _claim(response)
            # 只有「這次判定其實靠著 blue.remediation 事件」的兩種模式
            # （required_check_ids 非空，或完全沒分類到規則）才需要把用到
            # 的 remediation 標記已使用；issue #65 後續的技術專屬關鍵字
            # 模式（rule_id 有值但 required_check_ids 是空的）根本沒有
            # remediation 事件參與判定，不用也不該標記任何東西。
            if required_check_ids or rule_id is None:
                for candidate in blues:
                    if not _is_remediation_event(candidate) or not _within_response_window(red.get("observed_at"), candidate):
                        continue
                    if required_check_ids and (candidate.get("metadata") or {}).get("check_id") not in required_check_ids:
                        continue
                    _claim(candidate)
        else:
            results.append(fallback)

    # 藍隊自主修補：紅隊完全沒動作、藍隊自己抓到並修好漏洞的情況。
    # correlate() 本來完全以紅隊事件為錨點，這種情況原本會直接從時間軸上
    # 消失（見討論：使用者明確要求要能單獨看到）。這裡額外掃一輪——每一
    # 筆通過 checker.py 驗證、還沒被上面任何一列用掉的 blue.remediation，
    # 往前找同樣通過雙訊號驗證（cmdlog 關鍵字）的動作，單獨列一筆，跟
    # 「事後應對」用同一套雙訊號規則，只是沒有紅隊事件可以掛。
    for remediation in blues:
        if not _is_remediation_event(remediation):
            continue
        if id(remediation) in claimed_blue_ids:
            continue
        candidate = _find_autonomous_fix(remediation, blues, claimed_blue_ids)
        if candidate is not None:
            results.append({
                "red": None,
                "blue": candidate,
                "status": "hit",
                "latency_ms": None,
                "detection_method": "autonomous",
            })
            _claim(candidate)
            _claim(remediation)
    return results


def summarize(events: list[dict[str, Any]]) -> dict[str, Any]:
    # 只算一次，傳給 correlate()——issue #65 開始，correlate() 內部的事後
    # 應對比對也要查這份技術分類（決定要不要驗證 check_id），跟下面幫每
    # 一列標技法用的是同一份結果，不要各自重算一次可能兜不起來的版本。
    technique_hits = evaluate_detections(events)
    rows = correlate(events, technique_hits)

    # 資料驅動偵測規則（取代 cyber 的 Grafana 告警規則，見 detections.py）
    # 幫每一列標上紅隊事件命中的技法，不動上面已經算好的
    # hit/detection_gap/visibility_gap 判定。藍隊自主修補列（row["red"]
    # 是 None）沒有紅隊事件可以比對技法，維持 None 即可。
    for row in rows:
        red = row["red"]
        tag = technique_hits.get(red.get("event_id")) if red else None
        row["rule_id"] = tag["rule_id"] if tag else None
        row["technique"] = tag["technique"] if tag else None
        row["severity"] = tag["severity"] if tag else None

    latencies = [r["latency_ms"] for r in rows if r["latency_ms"] is not None and r["status"] == "hit"]
    hits = sum(r["status"] == "hit" for r in rows)
    detection_gaps = sum(r["status"] == "detection_gap" for r in rows)
    visibility_gaps = sum(r["status"] == "visibility_gap" for r in rows)
    total = len(rows)
    return {
        "red_actions": total,
        "detected": hits,
        "detection_gaps": detection_gaps,
        "visibility_gaps": visibility_gaps,
        "detection_rate": (hits / total) if total else None,
        "mttd_p50_ms": round(median(latencies)) if latencies else None,
        "mttd_p95_ms": _nearest_rank(latencies, 95) if latencies else None,
        "correlations": rows,
    }


def _find_match(red: dict[str, Any], blues: list[dict[str, Any]]) -> dict[str, Any] | None:
    corr = red.get("correlation_id")
    if corr:
        for blue in blues:
            if blue.get("correlation_id") == corr:
                return blue

    red_time = _parse(red.get("observed_at"))
    best: tuple[float, dict[str, Any]] | None = None
    for blue in blues:
        if red.get("source_ip") and blue.get("source_ip") and red.get("source_ip") != blue.get("source_ip"):
            continue
        if red.get("destination") and blue.get("destination") and red.get("destination") != blue.get("destination"):
            continue
        blue_time = _parse(blue.get("observed_at"))
        if red_time is None or blue_time is None:
            continue
        delta = (blue_time - red_time).total_seconds()
        if delta < 0 or delta > 30:
            continue
        if best is None or delta < best[0]:
            best = (delta, blue)
    return best[1] if best else None


def _is_detection(event: dict[str, Any]) -> bool:
    event_type = str(event.get("event_type") or "").lower()
    message = str(event.get("message") or "").lower()
    return any(token in event_type or token in message for token in ("alert", "detect", "detection", "firing"))


# issue #33：藍隊「事後應對」（封鎖/修補）比對用的獨立時間窗，跟
# _find_match() 的 30 秒即時偵測窗口分開算——不能直接把 30 秒拉長，那樣
# 會讓「最近的藍隊事件」配對變不準，稀釋掉即時偵測的準確度（5 分鐘內
# 藍隊通常會打很多指令，隨便一句都可能被誤配對成「最近的」）。5 分鐘
# 是跟使用者對過的長度，覆蓋「發現後調查幾分鐘才動手」的實際情境。
_RESPONSE_WINDOW_SECONDS = 300

# 藍隊教練手冊列出的 7 項檢查實際修補指令（.env/shadow 權限、sudoers、
# DB 憑證、cron、iptables、docker socket）整理出的關鍵字，不是憑空編的。
# 只是「看起來像在處理」的啟發式線索，不保證真的成功——真正的驗證交給
# _is_remediation_event()，兩者都成立才算事後應對命中。
#
# issue #40：Metis fix/cmdlog-backspace（se-218/Metis#142）修復退格／方向鍵
# 重放後，拿實際的 cmdlog.sh 新舊兩版跑同一批模擬鍵盤位元組流比對過（見
# tests/test_issue_40_metis_cmdlog_fix.py）——修復前殘留字元有機會污染到
# 關鍵字本身中間（如 "iptables" 被打斷成 "itpables...DROPt"，比對失敗)，
# 修復後不再發生。列表本身沒有理由跟著改，維持不動。
_RESPONSE_TOKENS = (
    "chmod", "chown", "iptables", "ufw", "firewall-cmd", "nft ",
    "drop", "deny", "block",
    "rm -f", "delete from", "sudoers",
)


def _is_response_action(event: dict[str, Any]) -> bool:
    message = str(event.get("message") or "").lower()
    return any(token in message for token in _RESPONSE_TOKENS)


def _is_remediation_event(event: dict[str, Any]) -> bool:
    """checker.py 驗證過的修補訊號——blue_score_receiver.py 偵測到某項
    check 從 fail 翻 pass 時，會補一筆這種事件（見該檔案的
    _record_newly_passed_checks()），不是猜的，是客觀驗證過的結果。"""
    return str(event.get("event_type") or "") == "blue.remediation"


def _within_response_window(anchor_observed_at: Any, blue: dict[str, Any]) -> bool:
    """`blue` 是否落在 anchor 時間點之後、_RESPONSE_WINDOW_SECONDS 秒內
    （不檢查 source_ip/destination——只用來判斷「這筆 remediation 是不是
    已經被某個紅隊事件的事後應對用掉了」，不是重新做一次配對）。"""
    anchor_time = _parse(anchor_observed_at)
    blue_time = _parse(blue.get("observed_at"))
    if anchor_time is None or blue_time is None:
        return False
    delta = (blue_time - anchor_time).total_seconds()
    return 0 <= delta <= _RESPONSE_WINDOW_SECONDS


def _find_response_action(
    red: dict[str, Any], blues: list[dict[str, Any]], required_check_ids: tuple[str, ...] = (),
    remediation_keywords: tuple[str, ...] | None = None, claimed_ids: set[int] = frozenset(),
) -> dict[str, Any] | None:
    """5 分鐘窗口內找「cmdlog 看起來在處理」的事後應對（issue #33）。只在
    紅隊行動之後（不含之前）的窗口內找，不是找「最近的任意事件」——那是
    _find_match() 在做的事，這裡要更嚴格，因為窗口寬很多，隨便配對到不
    相關指令的風險更高。

    回傳 cmdlog 那筆（不是 remediation 那筆，如果有的話）：它的時間點
    通常比 checker.py 驗證完成的時間早，latency 算的是「藍隊開始處理」
    而不是「checker.py 確認修好」，比較符合「反應時間」的直覺。

    三種模式，呼叫端（correlate()）依這次紅隊事件的分類結果決定用哪種：

    1. `required_check_ids` 非空（issue #65，技術有對應到 checker.py
       檢查）：cmdlog 命中泛用回應關鍵字（_RESPONSE_TOKENS）**且**窗內
       至少有一筆 check_id 落在這個集合裡的 blue.remediation——兩種
       訊號都要存在，單靠其中一種都不夠可靠：cmdlog 命中只代表「看起來
       在處理」（可能打錯指令、改錯檔案，根本沒修好）；remediation
       只代表「有東西修好了」（不確定是不是同一項）。不能隨便補一項
       不相關的檢查就算應對了這次攻擊。
    2. `remediation_keywords` 不是 None（issue #65 後續，技術有分類到
       規則但沒有對應的 checker.py 檢查——大多數技術屬於這類，沒有
       判分題目在驗證「這個有沒有被擋下來」，沒有 remediation 事件可以
       等）：只看 cmdlog 有沒有命中這個技術專屬的修補關鍵字（非空 tuple
       時）或泛用回應關鍵字（空 tuple，見 detections.py 的
       port-scan-target／exfiltration-target 說明：封鎖來源本身就是
       對症的回應，不需要更精確的動作）——不要求任何 remediation 事件，
       跟紅隊規則本身同一種「關鍵字啟發式」證據力道，不是驗證真的修好。
    3. 都不給（`remediation_keywords` 維持預設 `None`，這次紅隊事件
       完全沒分類到任何規則）：維持修 issue #65 之前的舊行為——cmdlog
       命中泛用回應關鍵字，且窗內至少有一筆任意 blue.remediation（不管
       哪一項）。沒有技術資訊可以縮小範圍，只能用最寬鬆但仍然要求
       「真的驗證過修好了」這個訊號的判定。

    claimed_ids（issue #65 後續）：已經被別的紅隊事件用掉的藍隊事件
    （id(event) 當 key）。一筆藍隊指令/remediation 只能算一次應對——不
    然像 "fail2ban" 這種同時出現在 ssh-brute-force／account-discovery-
    target 兩份 remediation_keywords 清單裡的字，可能同時「滿足」兩個
    不相關的攻擊。這是修這個之前就存在的缺口（correlate() 原本只在
    「藍隊自主修補」那段查 claimed_blue_ids，事後應對這條路徑完全沒接
    進去），這次順便補上，不只是給新加的關鍵字用。
    """
    red_time = _parse(red.get("observed_at"))
    if red_time is None:
        return None

    def _delta_in_window(blue: dict[str, Any]) -> float | None:
        if id(blue) in claimed_ids:
            return None
        if red.get("source_ip") and blue.get("source_ip") and red.get("source_ip") != blue.get("source_ip"):
            return None
        if red.get("destination") and blue.get("destination") and red.get("destination") != blue.get("destination"):
            return None
        blue_time = _parse(blue.get("observed_at"))
        if blue_time is None:
            return None
        delta = (blue_time - red_time).total_seconds()
        if delta < 0 or delta > _RESPONSE_WINDOW_SECONDS:
            return None
        return delta

    if required_check_ids:
        def _remediation_matches(blue: dict[str, Any]) -> bool:
            if not _is_remediation_event(blue) or _delta_in_window(blue) is None:
                return False
            return (blue.get("metadata") or {}).get("check_id") in required_check_ids
        if not any(_remediation_matches(b) for b in blues):
            return None
        response_tokens = _RESPONSE_TOKENS
    elif remediation_keywords is not None:
        response_tokens = remediation_keywords or _RESPONSE_TOKENS
    else:
        def _remediation_matches(blue: dict[str, Any]) -> bool:
            return _is_remediation_event(blue) and _delta_in_window(blue) is not None
        if not any(_remediation_matches(b) for b in blues):
            return None
        response_tokens = _RESPONSE_TOKENS

    best: tuple[float, dict[str, Any]] | None = None
    for candidate in blues:
        delta = _delta_in_window(candidate)
        if delta is None:
            continue
        message = str(candidate.get("message") or "").lower()
        if not any(token in message for token in response_tokens):
            continue
        if best is None or delta < best[0]:
            best = (delta, candidate)
    return best[1] if best else None


def _find_autonomous_fix(
    remediation: dict[str, Any], blues: list[dict[str, Any]], claimed_ids: set[int]
) -> dict[str, Any] | None:
    """藍隊自主修補：以 blue.remediation 事件本身為錨點（不是紅隊事件），
    往前 _RESPONSE_WINDOW_SECONDS 秒內找同樣通過雙訊號驗證的 cmdlog——
    邏輯跟 _find_response_action 對稱，只是時間窗方向相反（remediation
    在後、cmdlog 在前），且排除已經被別的列用掉的候選（claimed_ids，用
    id(event) 當 key，理由見 correlate() 裡 _claim() 旁的說明）。
    """
    rem_time = _parse(remediation.get("observed_at"))
    if rem_time is None:
        return None

    best: tuple[float, dict[str, Any]] | None = None
    for candidate in blues:
        if id(candidate) in claimed_ids:
            continue
        if not _is_response_action(candidate):
            continue
        candidate_time = _parse(candidate.get("observed_at"))
        if candidate_time is None:
            continue
        delta = (rem_time - candidate_time).total_seconds()
        if delta < 0 or delta > _RESPONSE_WINDOW_SECONDS:
            continue
        if best is None or delta < best[0]:
            best = (delta, candidate)
    return best[1] if best else None


def _parse(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def _delta_ms(start: Any, end: Any) -> int | None:
    a, b = _parse(start), _parse(end)
    if a is None or b is None:
        return None
    return round((b - a).total_seconds() * 1000)


def _nearest_rank(values: list[int], percentile: int) -> int:
    ordered = sorted(values)
    import math
    rank = max(1, math.ceil((percentile / 100) * len(ordered)))
    return ordered[rank - 1]
