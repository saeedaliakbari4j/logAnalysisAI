# logAnalysisAI

A **100% portable, zero-dependency, offline** web application that connects to your local **Ollama** instance, accepts any log file, and analyzes the **entire log** — even large multi-megabyte files that exceed a single LLM context window.

تحلیلگر پورتیبل و آفلاین لاگ با **Ollama**؛ بدون نیاز به نصب هیچ پکیج اضافی، با قابلیت بررسی **۱۰۰٪ خطوط فایل لاگ** و رابط وب دو زبانه (فارسی / انگلیسی).

---

## Features / ویژگی‌ها

- **Zero External Dependencies:** Runs using only Python 3 standard library (`http.server`, `urllib`, `json`, `re`) + pure HTML/CSS/JS. No `pip install` or `npm install` required.
- **Auto-Opens Browser & No CORS Hassle:** Launches a local web server, opens your default browser automatically, and proxies requests to local Ollama (`http://127.0.0.1:11434`).
- **True Full-Log Analysis (Two-Layer Engine):**
  1. **Deterministic Full-File Pre-Analysis:** Instantly parses 100% of lines for severity counts (`FATAL`, `ERROR`, `WARN`, `INFO`, `DEBUG`), timestamps, HTTP `4xx/5xx` error endpoints, deduplicated recurring error signatures, and a clickable 24-bucket error density timeline.
  2. **Local Ollama AI Analysis (Direct + Map-Reduce):**
     - Small logs are analyzed in a single pass (**Direct Mode**).
     - Large logs are split at logical boundaries (never breaking stack traces mid-block), analyzed across **every single chunk** (**Map Phase**), and synthesized with exact full-file statistics into a unified diagnostic report (**Reduce Phase**).
- **Interactive Log Explorer:** Filter by severity level, search with plain text or Regex, paginate smoothly across large logs, and click line references (`L42`) in AI reports to jump straight to that line.
- **Chat with Your Log:** Ask follow-up questions grounded in the full-log summary plus relevant excerpts retrieved automatically from the entire file.
- **Bilingual UI & Export:** Switch between Persian (RTL) and English (LTR) anytime, and export reports as Markdown (`.md`).

---

## Quick Start / اجرای سریع

### Option 1: Download Portable Release (توصیه‌شده)
1. Download the latest portable `.zip` from the [**Releases**](https://github.com/saeedaliakbari4j/logAnalysisAI/releases/latest) page.
2. Extract the archive anywhere.
3. Make sure [Ollama](https://ollama.com/) is installed and running locally with at least one chat model pulled (e.g. `ollama pull gemma4` or `ollama pull qwen3`).
4. Run:
   - **Windows:** Double-click `run.bat`
   - **Linux / macOS:**
     ```bash
     chmod +x run.sh
     ./run.sh
     ```

### Option 2: Run from Source
```bash
git clone https://github.com/saeedaliakbari4j/logAnalysisAI.git
cd logAnalysisAI
python app.py
```

---

## CLI Options / گزینه‌های خط فرمان

```bash
python app.py --port 8765 --ollama-url http://127.0.0.1:11434
```

| Flag | Default | Description |
| --- | --- | --- |
| `--host` | `127.0.0.1` | Local HTTP bind address |
| `--port` | `8000` | Preferred port (auto-selects a free port if busy) |
| `--ollama-url` | `http://127.0.0.1:11434` | Local Ollama endpoint (also respects `OLLAMA_HOST`) |
| `--no-browser` | `false` | Start the server without auto-opening a browser tab |

---

## Project Structure

```text
logAnalysisAI/
├── app.py              # Portable HTTP server, Ollama proxy & SSE streaming engine
├── log_analyzer.py     # Full-log parser, signature grouper, chunker & search
├── run.bat             # Windows one-click launcher
├── run.sh              # Linux/macOS launcher
├── web/
│   ├── index.html      # Bilingual Web UI
│   ├── styles.css      # Dark observability theme
│   └── app.js          # Client logic, SSE reader, Markdown renderer & log explorer
└── tests/
    └── test_analyzer.py
```

## Running Tests

```bash
python -m unittest discover -s tests -v
```
