# 資料流架構

從 Metis 主機端原始檔案，到 Purple Console 螢幕上的每一個面板，完整的一條路徑。規則命中的細節另見
[`docs/DETECTION_RULES.md`](DETECTION_RULES.md)；`/ingest/*` 的欄位別名、正規化事件格式、`correlate()`
演算法的逐步邏輯另見給紅／藍隊看的 [`docs/INTERFACE_CONTRACT.md`](INTERFACE_CONTRACT.md)——這份文件只
負責把「資料從哪裡來、經過哪些元件、最後在哪個面板出現」串成一張圖。

## 整體流程圖

```mermaid
flowchart TB
    subgraph METIS["Metis 主機端檔案（唯讀掛載進各 receiver container）"]
        CMD["seat/*.cmd<br/>紅/藍隊終端機指令"]
        OUT["seat/*.out + *.timing<br/>終端機錄影、離開碼標記"]
        LB["leaderboard/leaderboard_&lt;target&gt;.json<br/>checker.py 判分結果"]
    end

    subgraph RECV["Receiver container（各自 tail/poll Metis 檔案，無 HTTP push）"]
        SLR["seat_log_receiver.py"]
        BD["breach_detector.py"]
        ECR["exit_code_receiver.py"]
        BSR["blue_score_receiver.py"]
    end

    CMD --> SLR
    OUT --> BD
    OUT --> ECR
    LB --> BSR

    subgraph ADAPT["adapters/red.py, adapters/blue.py（欄位別名正規化）"]
        AD[" "]
    end
    SLR --> ADAPT

    subgraph PG["PostgreSQL"]
        NE[("normalized_events")]
        RE[("raw_events")]
        BS[("blue_scores")]
        PB[("possible_breaches")]
        RST[("red_seats")]
        BST[("blue_seats")]
    end

    ADAPT --> NE
    ADAPT --> RE
    SLR -->|tail 到檔案就記一筆存在| RST
    ECR -->|回填 action_result| NE
    BSR -->|寫入判分快照| BS
    BSR -->|poll 到新目標就記一筆存在| BST
    BSR -.->|fail→pass 時額外送一筆 blue.remediation 事件| NE
    BD --> PB

    subgraph ANALYSIS["analysis.py"]
        CORR["correlate()<br/>比對紅/藍事件、套用 detections.py 18 條規則"]
    end
    NE --> CORR

    subgraph API["server.py（FastAPI）"]
        EP_AN["/analysis"]
        EP_BS["/blue-scores"]
        EP_BST["/blue-seats"]
        EP_RST["/red-seats"]
        EP_PB["/possible-breaches"]
        EP_EV["/events"]
    end
    CORR --> EP_AN
    BS --> EP_BS
    BST --> EP_BST
    RST --> EP_RST
    PB --> EP_PB
    NE --> EP_EV

    subgraph UI["Purple Console（ui/purple-console/index.html，每 3 秒輪詢）"]
        P_TL["攻防事件關聯時間軸"]
        P_TOPO["紅隊攻擊拓樸"]
        P_PROG["藍隊整體修補進度"]
        P_SANKEY["攻擊技術/偵測結果桑基圖"]
        P_SHELL["Red Shell／Blue Shell"]
    end
    EP_AN --> P_TL
    EP_AN --> P_SANKEY
    EP_PB --> P_TOPO
    EP_RST --> P_TOPO
    EP_BS --> P_PROG
    EP_BST --> P_PROG
    EP_BS -.->|經藍隊修補進度面板快取，非重新 fetch| P_TOPO
    EP_BST -.->|經藍隊修補進度面板快取，非重新 fetch| P_TOPO
    EP_EV --> P_SHELL
```

## 各段落說明

### 1. Metis 主機端檔案 → Receiver

Metis 把紅／藍隊的操作跟判分結果直接寫進 host 端檔案，沒有 API，四支 receiver 各自用「直接讀 Metis 自己
的檔案」這個共同模式（tail 或 poll），不透過 forwarder 腳本、不透過 `/ingest/*`、不需要 bearer token：

| Receiver | 讀什麼檔案 | 判斷方式 | 寫進哪裡 |
|---|---|---|---|
| [`seat_log_receiver.py`](../src/rbcollector/seat_log_receiver.py) | `seat/*.cmd` | 檔名判隊伍：`red-*.cmd` → 紅隊；`blue-{a,b}-*.cmd` → 藍隊 | 經 `adapters/red.py`／`adapters/blue.py` 正規化後寫入 `normalized_events`＋`raw_events`；順便把 tail 到的紅隊席位記進 `red_seats`（issue #21 後續，攻擊拓樸面板左側來源格數用這個算） |
| [`breach_detector.py`](../src/rbcollector/breach_detector.py) | `seat/*.out`（終端機錄影，不是 `.cmd`） | 偵測終端機標題 OSC 跳脫序列（`ESC ] 0 ; user@host: cwd BEL`）跟 seat 自己的基準主機名是否不同，heuristically 推論有沒有 pivot 到別台主機——**純推論，不是確認過的攻擊成功事件** | `possible_breaches` |
| [`exit_code_receiver.py`](../src/rbcollector/exit_code_receiver.py)（issue #41） | `seat/*.out` 的 `[[METIS_EXIT:<code>]]` 標記行＋`*.timing`（byte-offset 換算時間） | 把離開碼配回對應的 cmdlog 事件（同樣是啟發式訊號，來賓是容器內 root，能自己偽造離開碼） | 回填既有 `normalized_events` 列的 `action_result` |
| [`blue_score_receiver.py`](../src/rbcollector/blue_score_receiver.py)（issue #22） | `leaderboard/leaderboard_<target>.json` | 輪詢目錄，套用跟 `checker.py` 自己一樣的洩題過濾（`visible_checks()`），2 題隱藏加分題在 5 題公開題全過前不外露 | `blue_scores`；同時把 poll 到的藍隊席位記進 `blue_seats`（跟 `red_seats` 對稱設計）；某項檢查 fail→pass 時額外送一筆 `blue.remediation` 事件進 `normalized_events`，供下一步關聯比對用 |

詳細部署/路徑設定（`BLUE_SCORE_DIR`、`METIS_BLUE_SCORE_HOST_DIR` 覆寫方式）見
[README「藍隊計分接收器」](../README.md#藍隊計分接收器)，這裡不重複。

### 2. `normalized_events` → `analysis.py` 的 `correlate()`

`correlate()` 逐一比對每筆紅隊事件，依序嘗試三條路徑（完整演算法、時間窗口數字、可見性過濾規則見
[`docs/INTERFACE_CONTRACT.md#correlation-logic`](INTERFACE_CONTRACT.md#correlation-logic)，這裡只講
結果分成哪幾類）：

- **`hit`＋`detection_method="alert"`**：即時告警路徑（30 秒窗）——這個場景藍隊沒有自動告警機制，**目前
  這條路徑完全用不到**，保留給以後真的接上告警系統。
- **`hit`＋`detection_method="response"`**：事後應對路徑（5 分鐘窗），依這次紅隊技術的分類結果分三層
  （issue #65／issue #65 後續，見 [`docs/DETECTION_RULES.md`](DETECTION_RULES.md#命中判定怎麼運作)）：
  1. 技術有對應到 checker.py 具體檢查（`DetectionRule.related_check_ids` 非空，18 條規則裡只有 7 條）：
     cmdlog 出現泛用回應關鍵字**且** `checker.py` 驗到那一項檢查從 fail 翻 pass（`blue.remediation`
     事件，`check_id` 要對得上）——不是隨便補一項不相關的漏洞就算應對了這次攻擊。
  2. 技術有分類到規則、但沒有 checker.py 對應（`related_check_ids` 空，多數技術）：改看
     `DetectionRule.remediation_keywords`——cmdlog 命中這個技術專屬的修補關鍵字（或沒填時的泛用回應
     關鍵字）就算數，不需要任何 `blue.remediation` 事件（反正也不會有）。
  3. 完全沒分類到任何規則：維持最寬鬆的舊行為——cmdlog 命中泛用回應關鍵字，且窗內有任意一筆
     `blue.remediation`（不管哪一項）。
  三層都要求 1 分鐘內算快速應對、超過算延遲應對；同一筆藍隊事件（cmdlog 或 remediation）只能被一筆
  紅隊事件用掉，避免像 `fail2ban` 這種同時出現在多條規則 `remediation_keywords` 清單裡的字，同時
  「滿足」兩個不相關的攻擊。
- **`hit`＋`detection_method="autonomous"`（`red: null`）**：紅隊完全沒動作，藍隊自己抓到並修好，一樣要求
  雙訊號在 5 分鐘窗口內同時成立。
- **`visibility_gap`／`detection_gap`**：兩條路徑都沒配對到——前者完全沒有藍隊訊號，後者有訊號但不構成
  偵測/應對。

同一步也套用 [`detections.py`](../src/rbcollector/detections.py) 的 18 條規則（見
[`docs/DETECTION_RULES.md`](DETECTION_RULES.md)），命中時幫該列多標上 `rule_id`／`technique`／`severity`
——分類結果不是單純的事後貼標籤，見上方事後應對路徑的三層說明：7 條有 `related_check_ids` 對應表的規則
要求 `blue.remediation` 的 `check_id` 對得上；其餘大多數規則靠 `remediation_keywords` 縮小事後應對比對
的關鍵字範圍；只有完全沒分類到規則的紅隊事件才維持最寬鬆的舊判定。

### 3. `correlate()` → API → Purple Console 面板

`server.py` 把 `correlate()` 的結果跟其他幾張表各自包成一個唯讀端點（不寫死表數，避免之後加表又要同步改這裡），
`ui/purple-console/index.html` 每 3 秒輪詢：

| 面板 | 讀哪個端點 | 對應的資料 |
|---|---|---|
| 攻防事件關聯時間軸 | `GET /analysis` | `correlate()` 的逐列結果（四色分類） |
| 攻擊技術/偵測結果桑基圖 | `GET /analysis` | 跟時間軸同一份 correlations，另外拆出 `rule_id`/`technique` 分流 |
| 紅隊攻擊拓樸 | `GET /possible-breaches`＋`GET /red-seats`＋（見下方說明）`GET /blue-scores`／`GET /blue-seats` | 左側來源格數＝`/red-seats` 真實席位數；右側靶機格數＝藍隊席位數；疑似突破亮燈＋光束＝`breach_detector.py` 的 pivot 推論結果 |
| 藍隊整體修補進度 | `GET /blue-scores`＋`GET /blue-seats` | `blue_score_receiver.py` 寫入的判分快照；`/blue-seats` 補「真實存在但還沒回報分數」的席位數 |
| Red Shell／Blue Shell | `GET /events?team=red\|blue` | 未經 `correlate()` 處理的原始正規化事件（純顯示打字內容） |

**紅隊攻擊拓樸不會重新 fetch `/blue-scores`／`/blue-seats`**——`refreshBreachPanel()`（`ui/purple-console/index.html`）
直接讀藍隊修補進度面板（`refreshBlueProgress()`）已經抓好、快取在 `lastBlueScores`／`lastBlueSeatNames` 的結果，
算出右側靶機格數。因此前端刻意先 `await refreshBlueProgress(apiBase)` 讓快取寫入完成，才呼叫
`refreshBreachPanel(apiBase, ...)`——兩支若同時 fire-and-forget，攻擊拓樸讀到的會是上一輪的舊快取（第一次
載入時是初始值 `0`，格數會誤退回保底的 6 格）。

各面板的顯示邏輯（顏色分類、桑基圖三段式流向、Shell 面板自動換行等 UI 細節）跟前端額外的雜訊過濾
（`isNoiseMessage()`／`collapseBursts()`，只影響畫面不影響資料庫）見
[README「Purple Console」](../README.md#purple-console投影戰況板)一節。
