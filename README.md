# 《魔神轉生》(Majin Tensei) — 中文漢化 IPS 補丁

**Majin Tensei / 魔神轉生**（Japan Rev 2，Super Famicom）中文漢化 IPS 補丁。

本 repo 提供 **繁體中文** 與 **简体中文** 兩套漢化 IPS 補丁。

> ⚠️ **本 repo 不包含任何 ROM 資料。** 你需要自己擁有正版日版卡帶，
> 再用本 repo 的 IPS 補丁自行打 patch。

---

## 1. 漢化補丁（IPS）

| 語言 | 補丁檔 | 版本 |
|---|---|---|
| 繁體中文（台港） | `patches/Majin_Tensei_ZH-TW_v4.2.ips` | v4.2 |
| 简体中文 | `patches/Majin_Tensei_ZH-CN_v4.2.ips` | v4.2 |

兩個補丁都係標準 IPS 格式（`PATCH` … `EOF`），offset 係 **絕對檔案位置**。

### 補丁校驗（SHA-256）

| 補丁 | 大小 | SHA-256 |
|---|---|---|
| `Majin_Tensei_ZH-TW_v4.2.ips` | 2,714,117 | `1e9e433792cd7b4ccc63b7bd832f3d0049fef619b02908e315ce5d6969a22779` |
| `Majin_Tensei_ZH-CN_v4.2.ips` | 2,714,116 | `2d7b043ba5db6b5cfecfa92ebf5ef8942f55e1cfe9f04432506876a5d1730c74` |

---

## 2. 原版 ROM 校驗（一定要對得上先打補丁）

| | |
|---|---|
| 遊戲 | 魔神轉生（Majin Tensei, Japan Rev 2） |
| 大小 | 1,572,864 bytes（1.50 MB / 12 Mbit，LoROM） |
| CRC32 | `5415b5e9` |
| MD5 | `fdc72b52865167ccabea1e5e23aa2c6d` |
| SHA-1 | `26f5c4afdbe5f4130b10b8aedf393596fba216cb` |
| SHA-256 | `f49490abbe896d16a71e737994635f53fd5062efb83834c754f8d3597ae00283` |

內部 header 位於 `0x7FC0`（LoROM），廠商碼 `E `，SRAM 2 KB（帶電池）。

---

## 3. 點打補丁

### ⚠️ 重要：輸出 ROM 會由 1.5 MB 擴展到 4 MB

呢啲補丁會寫入原版 ROM **冇嘅 LoROM bank**（中文字型 + 65c816 動態字型引擎），
所以打完之後輸出 ROM 由 1,572,864 bytes 擴展到 **4,194,304 bytes（4 MB）**。
補丁本身已經包含所有新 bank 嘅內容，唔需要手動擴容。

### 用法 A：內置工具（只用 Python 3，冇其他 dependency）

```bash
# 先睇補丁資訊
python3 tools/ips_tool.py info patches/Majin_Tensei_ZH-TW_v4.2.ips

# 打補丁：原版 ROM + 補丁 → 漢化 ROM
python3 tools/ips_tool.py apply Majin_Tensei.sfc patches/Majin_Tensei_ZH-TW_v4.2.ips Majin_Tensei_TW.sfc

# 校驗輸出
python3 tools/ips_tool.py verify Majin_Tensei_TW.sfc
```

### 用法 B：Floating IPS / Lunar IPS

直接拖放原版 ROM 上 `.ips` 檔就得（兩者都會自動處理擴容）。

### 用法 C：Rom Patcher JS（網頁版）

打開 <https://github.com/btimofeev/RomPatcherJS> 或線上版本，拖入原版 ROM 再拖入 `.ips`，
輸出會係 4 MB 嘅漢化 ROM。

### 輸出 ROM 校驗

| 補丁 | 輸出大小 | 輸出 CRC32 |
|---|---|---|
| `Majin_Tensei_ZH-TW_v4.2.ips` | 4,194,304 | `06f887d0` |
| `Majin_Tensei_ZH-CN_v4.2.ips` | 4,194,304 | `dcb975f2` |

---

## 4. 注意事項

- 兩個語言版 **唔可以互相 patch**，亦唔可以用已 patch 過嘅 ROM 做 base。
- 部分 emulator 對 >4 MB LoROM 支援唔完美，建議用 bsnes / Mesen / higan / SNES9x 最新版。
- 補丁只改寫部分數據，其餘區域保持原版不變。

---

## 5. 版權

補丁內的翻譯文字同中文字型由 **Ashley Yan** 創作，以 **CC BY-NC-SA 4.0** 授權。
遊戲本體《魔神轉生》版權屬原版權方，本 repo **不包含**原版 ROM。
