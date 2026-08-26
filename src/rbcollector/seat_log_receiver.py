"""File-based log receiver that tails /var/log/metis/seat/*.cmd files.

Instead of relying on rsyslog's TCP syslog (which has permission/role/buffering
issues per issue #16), this module directly monitors the Metis seat log files.

File naming convention automatically determines the team:
  - red-*.cmd → red team
  - blue-a-*.cmd, blue-b-*.cmd → blue team

This bypasses rsyslog's role-tagging issues and operates at the source filesystem
level where team ownership is unambiguous.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import time
from pathlib import Path
from typing import Any

from .adapters import blue, red
from .store import EventStore

logger = logging.getLogger("rbcollector.seat_log_receiver")

DEFAULT_SEAT_LOG_DIR = "/var/log/metis/seat"
DEFAULT_POLL_INTERVAL = 1.0  # seconds

def get_team_from_filename(filename: str) -> str | None:
    """Extract team from Metis seat log filename.

    Returns:
        "red" if filename matches red-*.cmd
        "blue" if filename matches blue-{a,b}-*.cmd
        None otherwise
    """
    basename = Path(filename).name
    if re.match(r"^red-.*\.cmd$", basename):
        return "red"
    if re.match(r"^blue-[ab]-.*\.cmd$", basename):
        return "blue"
    return None


def parse_command_line(line: str) -> dict[str, Any] | None:
    """Parse a single command line from a seat log file.

    Seat log format: each line is a command executed, with optional timestamp
    and other metadata. At minimum, extract the command itself.

    Expected format (loose, from issue context):
      [timestamp] command [args...]

    For now, treat the entire non-empty line as the command and extract
    timestamp if available. Timestamp parsing is lenient.
    """
    line = line.strip()
    if not line:
        return None

    # Try to extract ISO timestamp at the beginning
    # Pattern: 2026-08-19T11:00:00+08:00 or similar
    # 時區/毫秒尾段用 [^\s']* 卡在遇到空白就停，不能用 [^']*——貪婪比對搭配
    # 後面的 \s+ 會反過來從指令內容最後一個空白切開，把指令前幾個字吃進
    # timestamp 群組（指令是多個字詞時就會踩到，e.g. "nmap -sV 10.0.0.20"）。
    ts_match = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[^\s']*)\s+(.+)$", line)

    if ts_match:
        timestamp_str, command = ts_match.groups()
        return {
            "timestamp": timestamp_str,
            "command": command,
        }

    # Fallback: no timestamp, entire line is the command
    return {
        "timestamp": None,
        "command": line,
    }


# issue #62：Metis flat 部署的座位 IP 是純公式算出來的，不是動態表
# （~/Metis/install.sh 的 seat_net()，經 VM 上真實資料核對過）：
#   紅隊第 i 席（1-indexed）： 172.31.<X>.<10+i>
#   藍隊第 i 席： 外網(a) 172.30.<X>.<8i+2>，內網(b) 172.29.<X>.<8i+3>
# <X> 是 NET_X（這台 VM 自己 IP 的最後一碼）。blue-a 其實還有第三個位址
# （172.29.<X>.<8i+2>，內網那側介面），這裡刻意不用它當 destination——
# 那個位址只有紅隊已經先攻陷 blue-a、從裡面橫向移動時才連得到，紅隊從
# 外面直接攻擊 blue-a 時打的一定是 172.30 這個對外位址，用它當代表值
# 覆蓋率比較高。已知限制：這個罕見的「已經站穩 blue-a、內部再打一次
# blue-a 自己」情境不會被這裡的比對覆蓋到。
_BLUE_SEAT_RE = re.compile(r"^blue-([ab])-(\d+)$")
# 只認藍隊私網段（172.29./172.30.），不是任意 IP——紅隊指令裡常出現的
# 其他 IP（nc/scp 帶的攻擊者自己的 C2／外洩伺服器位址）跟藍隊座位完全
# 無關，抓進來只會污染 destination 比對，不會提升覆蓋率。
_BLUE_NET_IP_RE = re.compile(r"\b(172\.(?:29|30)\.\d{1,3}\.\d{1,3})\b")


def blue_seat_destination(source: str, net_x: int) -> str | None:
    """藍隊座位名稱（"blue-a-01"／"blue-b-01"）＋ NET_X 算出這席自己的
    IP，套用上面 seat_net() 的公式。解析不出座位格式（非預期命名）回傳
    None，呼叫端就不填 destination，不強行湊一個錯的值。

    座位編號超出範圍時最後一碼會溢出合法 IPv4 octet（0-255）——真的用
    VM 上的一次性容器跑過這支函式才抓到：install.sh 自己靠
    check_count() 的埠範圍限制藍隊最多 20 席（8*20+3=163，還在範圍
    內），這裡沒有那層限制，"blue-a-99" 這種不合理的編號會算出
    "172.30.<X>.794" 這種語法上就不是合法 IP 的字串。與其信任呼叫端
    只會傳真的存在的座位名稱，這裡直接檢查算出來的 octet 有沒有落在
    合法範圍，沒有就回 None——比照 install.sh 自己「上限由埠範圍夾住」
    的精神，但用「算出來的值合不合法」自己驗證，不依賴另一份可能會
    跟著改的席次上限常數。"""
    m = _BLUE_SEAT_RE.match(source)
    if not m:
        return None
    role, i = m.group(1), int(m.group(2))
    b = 8 * i
    last_octet = b + 2 if role == "a" else b + 3
    if not (0 <= last_octet <= 255):
        return None
    return f"172.30.{net_x}.{last_octet}" if role == "a" else f"172.29.{net_x}.{last_octet}"


def red_payload_from_seat_log(parsed: dict[str, Any], filename: str) -> dict[str, Any]:
    """Build red team ingest payload from seat log entry."""
    payload: dict[str, Any] = {
        "command": parsed["command"],
        "source": Path(filename).stem,  # e.g., "red-seat-1" from red-seat-1.cmd
    }
    if parsed.get("timestamp"):
        payload["observed_at"] = parsed["timestamp"]

    # issue #62：只抓藍隊網段（172.29./172.30.）的 IP 當攻擊目標，不是
    # 隨便抓指令裡第一個看起來像 IP 的字串——舊版任意 IP 都收，會把
    # nc/scp 帶的攻擊者自己 C2／外洩位址誤當成目標，見上方 module 註解。
    ip_match = _BLUE_NET_IP_RE.search(parsed["command"])
    if ip_match:
        payload["target_ip"] = ip_match.group(1)

    return payload


def blue_payload_from_seat_log(parsed: dict[str, Any], filename: str, net_x: int | None = None) -> dict[str, Any]:
    """Build blue team ingest payload from seat log entry.

    net_x：issue #62 後續——有給的話順便算出這席自己的 IP 填進
    destination，讓 analysis.py 既有的 destination 比對邏輯（原本兩邊
    都是空值、形同沒作用）能真的把事後應對比對限制在同一個藍隊座位的
    範圍內，避免多隊演練互相誤配。沒給（None，預設值，向後相容舊部署）
    就不填，行為跟修這個之前完全一樣。"""
    source = Path(filename).stem  # e.g., "blue-a-monitor" from blue-a-monitor.cmd
    payload: dict[str, Any] = {
        "message": parsed["command"],
        # "source"，不是 "host"：這裡代表「哪個席位打的指令」，跟
        # red_payload_from_seat_log 的 source 語意一致（誰做的）。BlueAdapter
        # 的 source 候選欄位是 source/producer/sensor，沒有 host——原本用
        # "host" 會被 BlueAdapter 的 destination 候選欄位撿走，變成「目標是
        # 誰」，跟語意剛好相反，畫面上也因此看不到實際席位名稱。
        "source": source,
    }
    if parsed.get("timestamp"):
        payload["observed_at"] = parsed["timestamp"]
    if net_x is not None:
        destination = blue_seat_destination(source, net_x)
        if destination:
            payload["destination"] = destination

    return payload


def is_noise(command: str) -> bool:
    """判斷一行指令是否明顯是雜訊（純數字、重複字元等打字測試）。

    issue #40 重新驗證結論：這三項檢查**維持不動**，不因 Metis
    fix/cmdlog-backspace（se-218/Metis#142）而簡化。原因是拿實際的
    Metis cmdlog.sh 新舊兩版（修復前 commit 1ae6855^、修復後 origin/main
    a32d288）餵同一批模擬鍵盤位元組流（含退格／方向鍵修正）跑過（見
    tests/test_issue_40_metis_cmdlog_fix.py 的 REAL_PIPELINE_SAMPLES）：
    - Metis 的修復解決的是「退格／方向鍵修正的殘留字元污染單行內容」
      （如 "iptables ... DROPP"、"itpables ... DROPt"），這批污染在修
      復後確實消失了，但它們從來就不是純數字/重複字元，is_noise() 原本
      也沒在管這個——修不修都跟這三項檢查無關。
    - 這裡要濾的「純數字」「單一字元重複」「重複字元夾空白」是選手打字
      測試/等待時的敲擊噪音，跟 cmdlog.sh 有沒有正確重放退格是兩件事：
      同一批鍵盤輸入餵給修復前後兩版 cmdlog.sh，"aaaaaa"／"123456" 這類
      輸出完全一致，修復對它們沒有任何影響。
    上一輪（PR #50/#51，已被 main 回退）把重複字元檢查拿掉，前提是「碎片
    消失了所以不用濾」，但這批真實資料顯示重複字元雜訊本來就不是碎片，
    拿掉沒有事實根據，這裡改回保留。

    Returns:
        True if the line is obvious noise, False if it looks like a real command
    """
    if not command:
        return True

    # 純數字
    if command.isdigit():
        return True

    # 單一字元重複（如 "aaaa"、"1111"）— 留意 len >= 3 才當雜訊
    # 兩個字元可能是縮寫（"ls"、"cd"），不過濾
    if len(command) >= 3 and len(set(command)) == 1:
        return True

    # 單一字元重複的變種，留個空白（退格測試："a a a"）
    if len(set(c for c in command if c != ' ')) == 1 and command.count(' ') >= 2:
        return True

    return False


def ingest_seat_log_line(store: EventStore, team: str, filename: str, line: str, net_x: int | None = None) -> None:
    """Parse one seat log line and normalize + store it.

    A single bad line is logged and skipped rather than raising, to keep
    file monitoring resilient.

    net_x：見 blue_payload_from_seat_log() 的說明，只有 team == "blue"
    時用得到，紅隊那邊不需要（destination 是從指令內容解析出來的，跟
    這台自己的 NET_X 無關）。
    """
    parsed = parse_command_line(line)
    if parsed is None:
        return

    # 不在 ingest 層過濾——原始日誌完整存入 normalized_events，明顯雜訊的
    # 過濾工作交給顯示層（前端 buildChain 根據 status 決定顯示）。這樣保留
    # 完整資料以供稽核，也避免把「沒命中規則但確實被偵測到」的真實案例
    # 誤隱（issue #20 審查意見）。

    if team == "red":
        adapter_normalize = red.normalize
        payload = red_payload_from_seat_log(parsed, filename)
    elif team == "blue":
        adapter_normalize = blue.normalize
        payload = blue_payload_from_seat_log(parsed, filename, net_x)
    else:
        logger.warning("unexpected team %r for file %s", team, filename)
        return

    try:
        event = adapter_normalize(payload)
    except ValueError:
        logger.exception("failed to normalize seat-log-derived %s payload: %r", team, payload)
        return

    raw_payload = {
        "raw_line": line,
        "filename": filename,
        "team": team,
    }
    store.append(team=team, raw_payload=raw_payload, event=event)


class SeatLogTailer:
    """Monitors a set of .cmd files in /var/log/metis/seat and tails new lines."""

    def __init__(
        self, seat_log_dir: str, store: EventStore, poll_interval: float = DEFAULT_POLL_INTERVAL,
        net_x: int | None = None,
    ):
        self.seat_log_dir = Path(seat_log_dir)
        self.store = store
        self.poll_interval = poll_interval
        self.net_x = net_x  # issue #62：見 ingest_seat_log_line() 的說明
        # Track file position (inode, size) to detect rotations
        self.file_state: dict[Path, tuple[int, int]] = {}  # path -> (inode, size)
        # Track open file handles for efficient tailing
        self.open_handles: dict[Path, tuple[int, Any]] = {}  # path -> (last_pos, file_handle)

    def _get_seat_log_files(self) -> list[Path]:
        """List all .cmd files in the seat log directory."""
        if not self.seat_log_dir.exists():
            logger.warning("seat log directory does not exist: %s", self.seat_log_dir)
            return []

        try:
            return sorted([f for f in self.seat_log_dir.glob("*.cmd")])
        except OSError as e:
            logger.exception("error listing seat log directory: %s", e)
            return []

    def _tail_file(self, filepath: Path) -> None:
        """Tail new lines from a file, starting from last known position."""
        team = get_team_from_filename(filepath.name)
        if team is None:
            logger.debug("skipping file with unknown team naming: %s", filepath.name)
            return

        # 記「這個紅隊席位真的存在」——只看檔名/檔案存不存在，不看有沒有
        # 新內容可以 tail，這樣才能算出真實紅隊席位數（見 issue #21 後續
        # 討論，攻擊拓樸面板的左側來源格改成不再跟藍隊格數綁死）。跟藍隊
        # 那邊的 blue_seats（blue_score_receiver.py）是對稱設計，只是紅隊
        # 這邊本來就在 tail *.cmd，順手記，不用另開一支輪詢程式。
        if team == "red":
            try:
                self.store.record_known_red_seat(seat=filepath.stem)
            except Exception:
                logger.exception("failed to record known red seat %s", filepath.stem)

        try:
            # Check if file has been rotated
            stat = filepath.stat()
            inode = stat.st_ino
            size = stat.st_size

            last_inode, last_size = self.file_state.get(filepath, (0, 0))
            if last_inode != 0 and last_inode != inode:
                # File was rotated, reset position
                logger.info("detected file rotation for %s", filepath.name)
                if filepath in self.open_handles:
                    _, handle = self.open_handles.pop(filepath)
                    handle.close()
                self.file_state[filepath] = (inode, 0)
                last_pos = 0
            elif last_size > size:
                # File was truncated
                logger.info("detected file truncation for %s", filepath.name)
                if filepath in self.open_handles:
                    _, handle = self.open_handles.pop(filepath)
                    handle.close()
                self.file_state[filepath] = (inode, 0)
                last_pos = 0
            else:
                last_pos = self.open_handles.get(filepath, (0, None))[0] if filepath in self.open_handles else 0

            # Open and read new lines
            with open(filepath, "r", encoding="utf-8", errors="replace") as f:
                f.seek(last_pos)
                for line in f:
                    try:
                        ingest_seat_log_line(self.store, team, filepath.name, line, self.net_x)
                    except Exception:
                        logger.exception("error ingesting seat log line from %s: %r", filepath.name, line[:200])

                # Update state
                pos = f.tell()
                self.file_state[filepath] = (inode, size)
                self.open_handles[filepath] = (pos, None)

        except FileNotFoundError:
            # File was deleted between listing and reading
            logger.debug("file disappeared: %s", filepath.name)
            self.file_state.pop(filepath, None)
            self.open_handles.pop(filepath, None)
        except PermissionError:
            logger.error("permission denied reading %s (need adm group or equivalent)", filepath.name)
        except OSError:
            logger.exception("error tailing file %s", filepath.name)

    async def run(self) -> None:
        """Main loop: periodically scan for new files and tail them."""
        logger.info("seat log tailer started, monitoring %s", self.seat_log_dir)

        while True:
            try:
                files = self._get_seat_log_files()
                for filepath in files:
                    self._tail_file(filepath)

                # Clean up state for files that no longer exist
                for tracked_path in list(self.file_state.keys()):
                    if tracked_path not in files:
                        logger.debug("forgetting deleted file: %s", tracked_path.name)
                        self.file_state.pop(tracked_path, None)
                        if tracked_path in self.open_handles:
                            _, handle = self.open_handles.pop(tracked_path)
                            if handle:
                                handle.close()

                await asyncio.sleep(self.poll_interval)
            except KeyboardInterrupt:
                raise
            except Exception:
                logger.exception("error in seat log tailer loop, continuing")
                await asyncio.sleep(self.poll_interval)


async def serve(
    seat_log_dir: str = DEFAULT_SEAT_LOG_DIR,
    poll_interval: float = DEFAULT_POLL_INTERVAL,
    store: EventStore | None = None,
    net_x: int | None = None,
) -> None:
    """Start the seat log receiver."""
    store = store or EventStore.from_env()
    store.ensure_schema()

    tailer = SeatLogTailer(seat_log_dir, store, poll_interval, net_x)
    await tailer.run()


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    seat_log_dir = os.environ.get("SEAT_LOG_DIR", DEFAULT_SEAT_LOG_DIR)
    poll_interval = float(os.environ.get("SEAT_LOG_POLL_INTERVAL", str(DEFAULT_POLL_INTERVAL)))
    # issue #62：跟 Metis 自己的 install.sh 同一個環境變數名稱（架構
    # §3.1 定址公式的 <X>）——沒設就是 None，藍隊事件不會有 destination，
    # 行為退回這次修復之前的樣子，不會讓服務啟動失敗。
    net_x_raw = os.environ.get("NET_X")
    net_x = int(net_x_raw) if net_x_raw else None
    asyncio.run(serve(seat_log_dir=seat_log_dir, poll_interval=poll_interval, net_x=net_x))


if __name__ == "__main__":
    main()
