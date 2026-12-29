# cpbl-ballpark-data（公開資料 repo）

音速看球日記 App 的每日資料來源。這個 repo 是**公開**的，但資料檔是加密的：

- `.github/workflows/update-data.yml`：每天台灣時間 23:40（UTC 15:40）自動執行，
  也可在 Actions 分頁手動 Run workflow。
- `scripts/scrape_cpbl.py`：用 Python（標準函式庫 urllib）爬 CPBL 官方網站
  cpbl.com.tw 的完整賽程/比分（逐月、近 6 年，含例行賽/季後挑戰賽/台灣大賽）、
  戰績表、團隊數據表，以及官方數據站 stats.cpbl.com.tw 的進階排行榜。
  爬取或驗證失敗時 workflow 會失敗並印出原因，**不會覆蓋**舊的加密資料。
- `scripts/encrypt_data.py`：用 `DATA_PASSWORD` secret 把 JSON 加密成
  `data/cpbl-data.enc.js`（ChaCha20 + PBKDF2-HMAC-SHA256 + HMAC 驗證）。
- App 下載 `data/cpbl-data.enc.js` 後，用 APK 內建的同一組密碼解密顯示。

## 設定（只需一次）

1. 建立公開 repo `cpbl-ballpark-data`，把這個資料夾的內容放進去
   （包含 `.github/workflows/update-data.yml`）。
2. 到 repo **Settings → Secrets and variables → Actions** 新增 secret：
   名稱 `DATA_PASSWORD`，值與 App repo 的同名 secret 相同。
3. 到 **Actions** 分頁手動執行一次 **Update CPBL data**，確認成功並產生
   `data/cpbl-data.enc.js`。

## 安全說明（重要）

- 加密是**混淆等級**：密碼內建在 APK 裡，有心人反編譯 APK 就能取出密碼解密。
  它只防止別人隨手打開 repo 就直接讀到資料，不防逆向工程。
- 因此**不要**把個人資料放進資料檔；這裡只有公開的 CPBL 賽事數據。
- 密碼不要寫進任何檔案或 commit，只放在兩個 repo 的 Actions secret。
- 換密碼時：同時更新兩個 repo 的 `DATA_PASSWORD` secret、重新跑一次
  Update CPBL data、重新編譯 APK，舊版 App 就讀不到新資料（會退回備援來源）。
