## 魔神轉生 (Majin Tensei) — 中文漢化 v4.2

Super Famicom《魔神轉生》（Japan Rev 2）**繁體中文 / 简体中文** 漢化 IPS 補丁。

### 必須嘅原版 ROM

| | |
|---|---|
| 大小 | **1,572,864 bytes**（1.5 MB / 12 Mbit，LoROM） |
| **CRC32** | **`5415b5e9`** |
| MD5 | `fdc72b52865167ccabea1e5e23aa2c6d` |
| SHA-1 | `26f5c4afdbe5f4130b10b8aedf393596fba216cb` |
| SHA-256 | `f49490abbe896d16a71e737994635f53fd5062efb83834c754f8d3597ae00283` |

### 補丁

| 檔案 | 語言 | 大小 | SHA-256 |
|---|---|---|---|
| `Majin_Tensei_ZH-TW_v4.2.ips` | 繁體中文（台港） | 2,714,117 | `1e9e433792cd7b4ccc63b7bd832f3d0049fef619b02908e315ce5d6969a22779` |
| `Majin_Tensei_ZH-CN_v4.2.ips` | 简体中文 | 2,714,116 | `2d7b043ba5db6b5cfecfa92ebf5ef8942f55e1cfe9f04432506876a5d1730c74` |

兩個補丁都係標準 IPS 格式（`PATCH` … `EOF`），offset 係絕對檔案位置。

### 輸出 ROM

打補丁後 ROM 由 1,572,864 bytes 擴展到 **4,194,304 bytes（4 MB）**
（中文字型 + 65c816 動態字型引擎放入原版冇嘅 LoROM bank，補丁已包含全部內容）。

| 補丁 | 輸出大小 | 輸出 CRC32 |
|---|---|---|
| `Majin_Tensei_ZH-TW_v4.2.ips` | 4,194,304 | `06f887d0` |
| `Majin_Tensei_ZH-CN_v4.2.ips` | 4,194,304 | `dcb975f2` |

### 點用

```bash
# 有 Python 嘅話（無 dependency）
python3 tools/ips_tool.py apply Majin_Tensei.sfc Majin_Tensei_ZH-TW_v4.2.ips Majin_Tensei_TW.sfc
python3 tools/ips_tool.py verify Majin_Tensei_TW.sfc
```

Windows 用 Floating IPS / Lunar IPS 拖放就得；網頁版可以用 Rom Patcher JS。

⚠️ 兩個語言版唔可以互相 patch，亦唔可以用已 patch 過嘅 ROM 做 base。

### 版權

補丁內嘅翻譯文字同中文字型由 **Ashley Yan** 創作，以 CC BY-NC-SA 4.0 授權。
遊戲本體《魔神轉生》版權屬原版權方，本 release **不包含**原版 ROM。
