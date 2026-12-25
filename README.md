# Eva Server (反推自 MagicGroup/eva)

依據 [MagicGroup/eva](https://github.com/MagicGroup/eva) 原始碼（`src/libeva/`）反推實作的 **QQ2006 (`0x0F5F`)** 相容伺服器，零第三方相依（純 Python 3 標準函式庫），同時支援 **UDP 與 TCP**（預設埠 `8000`）。

## 檔案結構

- `qq_crypt.py` — 完整實作 `EvaCrypt`（16 輪 OICQ-TEA 加解密、雙重 MD5 密碼金鑰 `MD5(MD5(password))`、`fileSessionKey`）。
- `protocol.py` — `0x0F5F` 封包框架（含 Client→Server 與 Server→Client 不對稱標頭差異）、指令常數與 GB18030 編解碼。
- `server.py` — `asyncio` 雙協定（UDP + TCP）伺服器主程式，含使用者資料庫持久化（`users.json`）。
- `test_client.py` — 模擬真實 Eva 客戶端（UDP + TCP 跨協定互通）的單元與整合測試。

## 協定重點（反推摘要）

1. **封包格式**：
   - Client → Server（UDP）：`0x02 | version(2) | command(2) | sequence(2) | qq(4) | body | 0x03`
   - Server → Client（UDP）：`0x02 | version(2) | command(2) | sequence(2) | body | 0x03`（不含 `qq`）
   - TCP 模式於最前方加上 2 位元組 Big-Endian 總長度。
2. **加密規則**：
   - `0x0062`（`REQUEST_LOGIN_TOKEN`）：明文請求與回應。
   - `0x00BA`（`REQUEST_LOGIN_TOKEN_EX`）：請求前 16 位元組為金鑰、其餘 TEA 加密；回應以 `TQQ_Client_Key`（16 個 `0x66`）加密。
   - `0x0091`（`SERVER_DETECT`）：回應以 `TQQ_Client_Key` 加密（`0x0000` 表示就緒）。
   - `0x0022`（`LOGIN`）：請求前 16 位元組為 `iniKey`，內層前 16 位元組為 `TEA("", passwordKey)`；回應以 `passwordKey` 加密。
   - 其餘已登入指令：以登入時核發的 16 位元組 `sessionKey` 進行 TEA 加解密。

## 已實作指令

- 登入前：`0x0091` Server Detect、`0x0062` Login Token、`0x00BA` Login Token EX、`0x0022` Login（支援離線訊息補發）
- 狀態與心跳：`0x0001` Logout、`0x0002` Keep Alive、`0x000D` Change Status、`0x0081` 好友狀態推播
- 使用者與好友：`0x0006` Get User Info（37 欄 GB18030）、`0x0004` Modify Info、`0x0026` Get Friend List、`0x0027` Get Online Friends、`0x003C` Group Name Op、`0x0058` Download Group Friend、`0x003D` Upload Group Friend、`0x005C` Get Level、`0x0065` Extra Info、`0x0067` Signature Op、`0x001D` Request Key、`0x00A7` Add Friend EX、`0x000A` Delete Friend
- 即時訊息：`0x0016` Send IM（含離線暫存）、`0x0017` Receive IM 推播與 ACK

## 啟動與測試

```bash
# 啟動伺服器（預設建立 10001 / 10002 / 10003，密碼皆為 password）
python3 server.py --host 0.0.0.0 --port 8000

# 允許未知帳號自動註冊（密碼為 password）
python3 server.py --auto-register

# 執行端對端協定測試
python3 test_client.py
```

## Eva 客戶端連線設定

在 Eva 登入視窗的網路設定中，將伺服器位址指向本伺服器 IP 與埠（`8000`），協定可選 UDP 或 TCP；預設測試帳號：

| QQ 號碼 | 密碼 | 暱稱 |
| --- | --- | --- |
| `10001` | `password` | Alice |
| `10002` | `password` | Bob |
| `10003` | `password` | Charlie |
