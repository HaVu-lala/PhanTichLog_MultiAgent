# 🔐 Multi-Agent Security Threat Analysis & Incident Response

## 📌 Giới Thiệu Đề Tài

Hệ thống **5-Agent CrewAI** tự động phân tích Apache access logs, phát hiện 5 loại tấn công chính, và gửi cảnh báo real-time qua Telegram.


## 🏗️ Kiến Trúc 5 Agents

| Agent | Giai Đoạn | Mục Đích |
|-------|----------|---------|
| **Agent 1: Data Engineer** | Phase 1A | Parse logs, filter endpoints |
| **Agent 2: Reconnaissance Analyst** | Phase 1B | Phân tích IP, sessions, endpoints |
| **Agent 3: Cybersecurity Expert** | Phase 2A | Hybrid detection (heuristic + LLM) |
| **Agent 4: Vulnerability Assessor** | Phase 2B | 7-method advanced detection |
| **Agent 5: Incident Response Manager** | Phase 3 | Generate 4 output files + alerts |

---

## 📋 Yêu Cầu Trước Chạy (Prerequisites)

| Yêu Cầu | Kiểm Tra |
|--------|----------|
| **Python 3.12+** | `python --version` |
| **Node.js + npm** | `npm --version` (cho Juice Shop) |
| **OWASP Juice Shop** | Chạy trên http://localhost:3000 |
| **Deepseek API Key** | `.env` file có `DEEPSEEK_API_KEY` |
| **Telegram Bot Token** | `.env` file có `TELEGRAM_BOT_TOKEN` & `TELEGRAM_CHAT_ID` |
| **Internet Connection** | Kết nối API Deepseek & Telegram |

---

## ⚙️ Cài Đặt

### 1. Clone & Setup
```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Cấu Hình Deepseek API
```bash
# Tạo file .env
echo DEEPSEEK_API_KEY=sk-your-api-key > .env
echo TELEGRAM_BOT_TOKEN=your-bot-token >> .env
echo TELEGRAM_CHAT_ID=your-chat-id >> .env
```

### 3. Cấu Hình Telegram Bot
**Bước 1:** Tạo bot với BotFather
- Mở Telegram, tìm `@BotFather`
- Gõ `/newbot`, follow hướng dẫn
- Copy **Bot Token** (dạng: `123456789:ABCdefGHIjklmnoPQRstuvWXYZ`)

**Bước 2:** Tìm Chat ID
```bash
# Cách 1: Add bot vào group chat, gửi message
# Cách 2: Dùng curl
curl "https://api.telegram.org/bot<YOUR_BOT_TOKEN>/getUpdates"
# Tìm "chat":{"id": <CHAT_ID>}
```

**Bước 3:** Cập nhật .env
```
TELEGRAM_BOT_TOKEN=...
TELEGRAM_CHAT_ID=...
```

## 🚀 Chạy Đề Tài (Thứ Tự Chính Xác)

### Bước 1️⃣: Cài Đặt & Chạy OWASP Juice Shop (nếu chưa có)
```bash
# Clone Juice Shop
git clone https://github.com/juice-shop/juice-shop.git
cd juice-shop

# Cài đặt dependencies
npm install

# Chạy server (port 3000)
npm start
```
✅ Truy cập: http://localhost:3000

---

### Bước 2️⃣: Tạo Traffic & Logs (Attack Generator)
Trong terminal mới, từ project folder:
```bash

# Activate venv
.venv\Scripts\activate

# Chạy attack generator để tạo logs
python src/attack_generator.py
```

**Kết quả:**
- Tạo traffic đến Juice Shop
- Generate `data/generated_logs/juice_shop_access.log` (~1518 requests)

---

### Bước 3️⃣: Chạy Hệ Thống 5-Agent
Chạy 5-agent system để phân tích logs:
```bash
# Activate venv (nếu chưa activate)
.venv\Scripts\activate

# Chạy hệ thống chính
python src/crewai_juice_shop_final.py
```

**Output:**
```
PHASE 1: Reconnaissance
├─ Phase 1A (Log Parsing):    2.1 seconds ✓
├─ Phase 1B (IP Analytics):   2.9 seconds ✓
└─ Total:                      5.0 seconds

PHASE 2: Vulnerability Assessment
├─ Phase 2A (Heuristic):      1.8 seconds ✓
├─ Phase 2B (LLM Deepseek):  54.6 seconds ✓
└─ Total:                     58.3 seconds

PHASE 3: Report Generation
├─ Report Files:              3.1 seconds ✓
├─ HTML Dashboard:            2.4 seconds ✓
├─ Telegram Alerts:           0.7 seconds ✓
└─ Total:                      6.3 seconds

═══════════════════════════════════════
TOTAL: ~70 seconds ✅

✓ block_list.txt (5 attacker IPs)
✓ comprehensive_report.md (195 threats detected)
✓ incident_report.json (structured data)
✓ report_enhanced.html (interactive dashboard)
✓ Telegram alerts (6 messages sent)
```

---

### Bước 4️⃣ (Optional): Xem Kết Quả
```bash
# Xem báo cáo text
cat data/crewai_incident_response/comprehensive_report.md

# Mở dashboard HTML (Windows)
start data/crewai_incident_response/report_enhanced.html

# Hoặc xem JSON data
cat data/crewai_incident_response/incident_report.json
```

---

### Chạy Test (Optional)
```bash
python test_system.py
```

---

## 📊 Output Files

1. **block_list.txt** - Danh sách IP tấn công cho firewall
2. **comprehensive_report.md** - Báo cáo markdown với thống kê & khuyến nghị
3. **incident_report.json** - Dữ liệu JSON có cấu trúc (từng threat)
4. **report_enhanced.html** - Dashboard HTML với biểu đồ & KPI

**Location:** `data/crewai_incident_response/`

---

## 🔔 Telegram Alerts

Bot sẽ tự động gửi:
- 5 cảnh báo HIGH-risk threats (emoji + IP + endpoint + confidence)
- 1 cảnh báo tóm tắt cuối cùng

**Ví dụ:**
```
💉 CẢNH BÁO SQL INJECTION
━━━━━━━━━━━━━━━━━━━━━━━
🎯 IP Tấn công: 192.168.1.5
🔗 Endpoint: /api/users?id=1' OR '1'='1'
📊 Độ tin cậy: ████████░░ 95%
⚠️ Mức độ rủi ro: 🔴 CAO
```

---

## 🐛 Xử Lý Sự Cố

| Lỗi | Giải Pháp |
|-----|----------|
| `DEEPSEEK_API_KEY not found` | Kiểm tra `.env` file, đảm bảo API key hợp lệ |
| `Telegram send failed` | Kiểm tra TELEGRAM_BOT_TOKEN & TELEGRAM_CHAT_ID |
| `No module named 'crewai'` | Chạy `pip install -r requirements.txt` |
| `logs not found` | Kiểm tra `data/generated_logs/juice_shop_access.log` |

---

## 📈 Performance

- **Throughput:** ~21.8 logs/second
- **Bottleneck:** LLM API (54.6s = 78% of total time)
- **Accuracy:** 92% (92/100 test cases)
- **API Cost:** ~$0.03/run
- **Memory:** Peak 18MB RAM

---

## 📚 Tài Liệu Chi Tiết

- `data/crewai_incident_response/comprehensive_report.md` - Báo cáo sau khi chạy

---

## 👥 Phân Công

- **Nguyễn Văn Trường (23162108)** - Agents 1-2, Log parsing, IP analytics
- **Nguyễn Thị Diệu Liên (23162051)** - Agents 3-4, Threat detection, LLM integration
- **Nguyễn Thị Thanh Nguyên (23162052)** - Agent 5, Reports, Telegram integration

---

## ✅ Status

- Code: ✅ Complete
- Testing: ✅ 92% accuracy verified
- Documentation: ✅ 100+ page report
- Deployment: ✅ Ready to run

**Version:** 1.0 | **Last Updated:** 2026-04-04
