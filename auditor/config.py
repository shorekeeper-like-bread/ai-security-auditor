"""Hằng số dùng chung. Đổi luật hoặc IR thì tăng ENGINE_VERSION để bỏ kết quả nhớ cũ."""
APP_ID = "aisec-auditor"
VERSION = "1.0.0"
ENGINE_VERSION = "4"

HOST = "127.0.0.1"
PORT = 8000
PORT_LAST = 8019

MAX_FILE_BYTES = 1_000_000
ZIP_MAX_PACKED = 300 * 1024**2
ZIP_MAX_UNPACKED = 1024**3
ZIP_MAX_ENTRIES = 50_000
ZIP_MAX_RATIO = 100
GIT_TIMEOUT = 300
GIT_MAX_BYTES = 1024**3
POOL_MIN_FILES = 200
POOL_WORKERS = 4

SEVERITIES = ("critical", "high", "medium", "low")
WEIGHTS = {"critical": 40, "high": 15, "medium": 5, "low": 1}

AI_DEFAULTS = {
    "provider": "ollama",
    "base_url": "http://127.0.0.1:11434",
    "model": "qwen3.5:9b",
    "num_ctx": 8192,
    "max_steps": 6,
}
AI_MAX_TOKENS_PER_FINDING = 12_000
AI_MAX_LINES_PER_FINDING = 400
AI_CONTEXT_TOKENS = 3_000
AI_SCAN_FINDINGS = 60
AI_SCAN_TOKENS = 400_000
