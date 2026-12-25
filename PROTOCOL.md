# Eva Server 協定與技術文件

> 本文件記錄依據 [`MagicGroup/eva`](https://github.com/MagicGroup/eva)（KDE / Qt3 QQ 客戶端）原始碼 `src/libeva/` 反推整理的 **QQ2006 正式版（`0x0F5F`）** 通訊協定，以及 [`eva-server`](https://github.com/Mmmmm2556/eva-server) 的實作架構與使用方式。

---

## 1. 概述與版本相容性

本伺服器為純 Python 3（零第三方相依）實作的 `asyncio` 雙協定伺服器，同時監聽 **UDP 與 TCP**（預設埠 `8000`）。

| 客戶端 / 協定版本 | 版本碼 | 相容狀態 | 說明 |
| --- | --- | --- | --- |
| **Eva (`MagicGroup/eva`)** | `0x0F5F` | ✅ 完全相容 | 預設目標客戶端（`TQQ_CLIENT_VERSION`） |
| **官方 Windows QQ2006 正式版** | `0x0F5F` | ✅ 登入流程已支援 | 支援普通登入（`R₁₅` → `LT` → `0x0022`）與驗證碼登入（`R₁₅₁` → `R₂₅` → `LT`，可用 `--require-captcha` 啟用），動態使用 `rk₁` / `rk'` / `rk₂` |
| **QQ2006 Beta 3** | `0x0F4B` | ⚠️ 理論相容 | 框架與加解密相同，登入資料長度為 `456`（正式版為 `449`） |
| **QQ2008（普通登入）** | `0x115B` | ✅ 登入流程已支援 | 支援 `0x0091`（動態 `rk₀`）、`0x0062`（26B `PT`）、`0x00BA`（`R₃₅`）、`0x00DD`（`PreSK`、`TT(58)`/`TK(16)`）與 `0x0022`（284B 回應 / 296B TEA） |
| **QQ2009+ / NTQQ / QQ9** | — | ❌ 不相容 | 完全不同的通訊協定與加密體系 |

---

## 2. 傳輸層與封包框架

### 2.1 不對稱標頭差異（重要）

從 `src/libeva/evapacket.cpp` 可知，客戶端與伺服器的封包標頭**並不對稱**：Server → Client 的封包**不包含 `qqNum`**。

**Client → Server（UDP）**
```text
+--------+---------+---------+----------+--------+--------+--------+
| 0x02   | version | command | sequence | qqNum  |  body  | 0x03   |
| 1 byte | 2 bytes | 2 bytes | 2 bytes  | 4 bytes| var.   | 1 byte |
+--------+---------+---------+----------+--------+--------+--------+
```

**Server → Client（UDP）**
```text
+--------+---------+---------+----------+--------+--------+
| 0x02   | version | command | sequence |  body  | 0x03   |
| 1 byte | 2 bytes | 2 bytes | 2 bytes  | var.   | 1 byte |
+--------+---------+---------+----------+--------+--------+
```

### 2.2 TCP 封包包裝

在 TCP 模式下，於上述完整封包最前方加上 **2 位元組 Big-Endian 總長度**（含這 2 位元組本身）：

```text
+-------------+-------------------------------------+
| totalLength | 0x02 | ... header ... | body | 0x03 |
|   2 bytes   |          totalLength - 2            |
+-------------+-------------------------------------+
```

所有多字節整數欄位皆使用 **Network Byte Order（Big-Endian）**；字串編碼使用 **GB18030**。

---

## 3. 加密與金鑰機制

### 3.1 `EvaCrypt`（16 輪 OICQ-TEA）

實作於 [`qq_crypt.py`](qq_crypt.py)，對應 `src/libeva/evacrypt.cpp`：

- **金鑰長度**：16 bytes（4 個 32-bit unsigned int）
- **區塊大小**：8 bytes（2 個 32-bit unsigned int）
- **輪數**：`16`（`0x10`）
- **常數**：`DELTA = 0x9E3779B9`，解密起始 `SUM = 0xE3779B90`（`(DELTA * 16) & 0xFFFFFFFF`）
- **填充格式**：
  - `pad_len = (8 - ((len(plaintext) + 10) % 8)) % 8`
  - `[隨機位元組(高5位) | pad_len(低3位)]` + `pad_len` 個隨機位元組 + `2` 個隨機位元組 + `plaintext` + `7` 個 `0x00`
- **連鎖模式**：
  - `xored_plain[i] = block[i] ^ prev_crypt[i]`
  - `crypt[i] = TEA_ENC(xored_plain[i], key) ^ prev_plain[i]`
  - 第 0 個區塊的 `prev_plain` 與 `prev_crypt` 皆為全 `0`
- **解密驗證**：檢查明文末尾是否為連續 **7 個 `0x00`**，否則視為解密失敗（回傳 `None`）。

### 3.2 金鑰種類與衍生方式

| 金鑰名稱 | 長度 | 來源 / 計算方式 | 用途 |
| --- | --- | --- | --- |
| `TQQ_CLIENT_KEY` / `rk₁` | 16 B | 客戶端 `0x00BA` 請求自帶（Eva 固定為 `0x66 * 16`；官方 QQ2006 為隨機 `rk₁`） | `0x0091` 加密、`0x00BA` 請求與回應動態加密 |
| `iniKey` | 16 B | 客戶端登入封包前 16 bytes（Eva 固定 `0x01 * 16`） | `0x0022` 登入請求內層加密、錯誤訊息回應 |
| `passwordKey` | 16 B | `MD5(MD5(password))`（雙重 MD5） | 驗證登入封包內層前 16 B、加密 `0x0022` 成功回應 |
| `sessionKey` | 16 B | 伺服器登入成功時隨機產生 | 所有已登入指令的加解密 |
| `fileSessionKey` | 16 B | `MD5(be32(qqNum) + sessionKey)` | IM 內文標頭中的檔案/會話金鑰欄位 |

---

## 4. 登入與通訊流程

```mermaid
sequenceDiagram
    participant C as Eva 客戶端
    participant S as Eva Server (UDP/TCP:8000)

    opt 伺服器偵測（重定向後觸發）
        C->>S: 0x0091 SERVER_DETECT (client_key + TEA)
        S-->>C: 0x0091 OK (0x0000, TQQ_CLIENT_KEY 加密)
    end

    C->>S: 0x0062 / 0x00BA 請求 Login Token
    S-->>C: 回傳隨機 Token（不需驗證碼）

    C->>S: 0x0022 LOGIN (iniKey + TEA(login_data[449], iniKey))
    alt 密碼錯誤或帳號不存在
        S-->>C: 0x0022 PWD_ERROR (0x05 + GB18030 訊息, iniKey 加密)
    else 驗證成功
        S-->>C: 0x0022 OK (184 bytes 含 sessionKey, passwordKey 加密)
        S-->>C: 補發離線訊息 (0x0017 RECV_IM)
    end

    C->>S: 0x0026 GET_FRIEND_LIST (sessionKey 加密)
    S-->>C: 0x0026 好友清單 (0xFFFF 結束)
    C->>S: 0x0027 GET_FRIEND_ONLINE (sessionKey 加密)
    S-->>C: 0x0027 線上好友清單 (0xFF 結束)

    loop 對話與心跳
        C->>S: 0x0016 SEND_IM (目標 QQ + 文字與字型)
        S-->>C: 0x0016 ACK (0x00)
        S-->>C: 0x0017 RECV_IM 轉發給目標好友（或離線暫存）
        C->>S: 0x0017 ACK (16B replyKey)
        C->>S: 0x0002 KEEP_ALIVE (每 60 秒)
        S-->>C: 0x0002 線上人數 / IP / Port / 時間
    end

    C->>S: 0x0001 LOGOUT
    S-->>C: 廣播 0x0081 離線狀態給線上好友
```

---

## 5. 已實作指令一覽

| 指令碼 | 名稱 | 加密金鑰 | 方向 | 說明 |
| --- | --- | --- | --- | --- |
| `0x0091` | `SERVER_DETECT` | `TQQ_CLIENT_KEY` | 雙向 | 回覆 `0x0000` 表示伺服器就緒 |
| `0x0062` | `REQUEST_LOGIN_TOKEN` | 明文 | 雙向 | 核發 24-byte 隨機登入 Token |
| `0x00BA` | `REQUEST_LOGIN_TOKEN_EX` | 請求自帶 `rk₁` | 雙向 | 使用 `rk₁` 加密回覆 32-byte `LoginToken`（解密 38B / TEA 48B），相容 `R₁₅` 與 QQ2008 `R₃₅` |
| `0x00DD` | `PRE_SESSION_KEY` (`PreSK`) | `rk₂` / `M2P` | 雙向 | QQ2008 新增：驗證 `PVS'`（`MD5(pass)+4B`），回覆 155B（TEA 168B）含 `TT(58)` + `TK(16)` |
| `0x0022` | `LOGIN` | `iniKey`/`TK` 與 `M2P` | 雙向 | 2006 回覆 184B（TEA 200B）；2008 以 `TT(58)` 標頭 + `TK` 解密 495B，回覆 284B（TEA 296B） |
| `0x0001` | `LOGOUT` | `sessionKey` | C→S | 移除會話並廣播 `0x0081` 離線 |
| `0x0002` | `KEEP_ALIVE` | `sessionKey` | 雙向 | 回覆線上人數、客戶端 IP/Port、時間戳 |
| `0x0004` | `MODIFY_INFO` | `sessionKey` | 雙向 | 依 `0x1F` 分隔更新暱稱/性別/簡介等並持久化 |
| `0x0006` | `GET_USER_INFO` | `sessionKey` | 雙向 | 回傳 37 個以 `0x1E` 分隔的 GB18030 欄位 |
| `0x000A` | `DELETE_FRIEND` | `sessionKey` | 雙向 | 從好友清單移除指定 QQ |
| `0x000D` | `CHANGE_STATUS` | `sessionKey` | 雙向 | 更新狀態並回覆 `0x30`，同時廣播 `0x0081` |
| `0x0016` | `SEND_IM` | `sessionKey` | 雙向 | 確認 `0x00` 並即時轉發 `0x0017`（或寫入離線佇列） |
| `0x0017` | `RECV_IM` | `sessionKey` | S→C / ACK | 推播文字訊息；客戶端回覆 16B `replyKey` |
| `0x001D` | `REQUEST_KEY` | `sessionKey` | 雙向 | 簽發 File Agent Key（16B）與 Token（24B） |
| `0x0026` | `GET_FRIEND_LIST` | `sessionKey` | 雙向 | 好友清單（末尾標記 `0xFFFF`） |
| `0x0027` | `GET_FRIEND_ONLINE` | `sessionKey` | 雙向 | 線上好友（每筆 38 B，開頭標記 `0xFF`） |
| `0x0030` | `QUN_CMD` | `sessionKey` | 雙向 | 群組指令 Stub（回覆錯誤碼避免客戶端重試） |
| `0x003C` | `GROUP_NAME_OP` | `sessionKey` | 雙向 | 下載 / 上傳好友分組名稱 |
| `0x003D` | `UPLOAD_GROUP_FRIEND` | `sessionKey` | 雙向 | 上傳好友所屬分組對應 |
| `0x0058` | `DOWNLOAD_GROUP_FRIEND` | `sessionKey` | 雙向 | 下載好友所屬分組對應 |
| `0x005C` | `GET_LEVEL` | `sessionKey` | 雙向 | 查詢 QQ 等級與在線時數 |
| `0x0065` | `REQUEST_EXTRA_INFO` | `sessionKey` | 雙向 | 回傳個性簽名等額外資訊旗標 |
| `0x0067` | `SIGNATURE_OP` | `sessionKey` | 雙向 | 新增/修改、刪除與查詢個性簽名 |
| `0x0081` | `RECV_MSG_FRIEND_CHANGE_STATUS` | `sessionKey` | S→C | 主動推播好友上下線或狀態變更 |
| `0x00A7` | `ADD_FRIEND_EX` | `sessionKey` | 雙向 | 簡易新增好友（無驗證直接加入） |

---

## 6. 關鍵封包結構

### 6.1 `0x0022` 登入成功回應（184 bytes，以 `passwordKey` 加密）

| 偏移 | 長度 | 內容 |
| --- | --- | --- |
| `0` | 1 | `0x00`（`TQQ_LOGIN_REPLY_OK`） |
| `1..16` | 16 | `sessionKey` |
| `17..20` | 4 | 使用者 QQ 號碼 |
| `21..24` | 4 | 客戶端外網 IP |
| `25..26` | 2 | 客戶端 Port |
| `27..30` | 4 | 伺服器 IP（`127.0.0.1`） |
| `31..32` | 2 | 伺服器 Port（預設 `8000`） |
| `33..36` | 4 | 本次登入時間（Unix timestamp） |
| `39..62` | 24 | `fileShareToken` |
| `83..114` | 32 | `clientKey` |
| `115..118` | 4 | `0x00000001` |
| `127..130` | 4 | 上次登入 IP |
| `131..134` | 4 | 上次登入時間 |

### 6.2 `0x0016` / `0x0017` 文字訊息轉發

`0x0016` 的 `SendIM` body 前 8 bytes 為 `sender(4) + receiver(4)`，自 offset `8` 起即為 `NormalIMBase` 結構（`version`、`sender`、`receiver`、`fileSessionKey`、`contentType`、`msgSeq`、`sendTime`、`face`、字型旗標、訊息內文與字型屬性）。

伺服器轉發 `0x0017` 時，只需在前段加上 20 bytes `ReceiveIMPacket` 標頭：

```text
sender(4) | receiver(4) | intSequence(4) | senderIP(4) | senderPort(2) | 0x0009(2) | plain[8:]
```

其中前 16 bytes 即為客戶端回覆 ACK 時使用的 `replyKey`。

---

## 7. 程式碼架構與啟動方式

```text
eva-server/
├── protocol.py      # 協定常數、Client/Server 封包編解碼、GB18030 工具
├── qq_crypt.py      # EvaCrypt 16 輪 OICQ-TEA、雙重 MD5 passwordKey、fileSessionKey
├── server.py        # asyncio UDP/TCP 伺服器、指令派發、users.json 持久化
├── test_client.py   # 模擬真實 Eva 客戶端（UDP + TCP 跨協定）測試套件
├── PROTOCOL.md      # 本技術文件
└── README.md        # 快速啟動說明
```

### 啟動指令

```bash
# 基本啟動（同時監聽 UDP 與 TCP 8000 埠）
python3 server.py --host 0.0.0.0 --port 8000

# 允許未知帳號自動建立（預設密碼 password）
python3 server.py --auto-register

# 指定資料庫檔案與除錯紀錄
python3 server.py --db ./users.json --debug
```

### 預設測試帳號

初次啟動若無 `users.json`，會自動建立：

| QQ 號碼 | 密碼 | 暱稱 |
| --- | --- | --- |
| `10001` | `password` | Alice |
| `10002` | `password` | Bob |
| `10003` | `password` | Charlie |

### 執行測試

```bash
python3 test_client.py
```

---

## 8. 目前限制與後續擴充方向

- 尚未實作完整群聊（`0x0030`）、臨時會話（`0x0066`）、P2P 檔案傳輸中繼。
- 預設以明文密碼存於 `users.json`（方便開發除錯），正式部署建議改為只儲存 `passwordKey`（雙重 MD5）或加鹽雜湊。
- 尚未持久化離線訊息（目前暫存於記憶體中，重啟伺服器會清空）。
- 如需支援官方 Windows QQ2006 的完整圖形驗證碼或群組功能，可擴充 `0x00BA` 與 `0x0030` 子指令處理器。
