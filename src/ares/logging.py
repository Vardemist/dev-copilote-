from __future__ import annotations

import logging
import re
from pathlib import Path


REDACTION_PATTERNS = (
    re.compile(r"(?i)(authorization|cookie|api[_-]?key|token|password|secret)\\s*[:=]\\s*[^,\\r\\n;]+"),
)


def redact(value: object) -> str:
    text = str(value)
    for pattern in REDACTION_PATTERNS:
        text = pattern.sub(r"\\1=[REDACTED]", text)
    return text


class RedactingFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        # Format first so secrets passed through %-style arguments are covered.
        # Redact the rendered output instead of mutating the shared LogRecord.
        return redact(super().format(record))


def configure_logging(log_path: Path) -> logging.Logger:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("ares")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if logger.handlers:
        return logger

    formatter = RedactingFormatter("%(asctime)s %(levelname)s %(message)s")
    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)
    return logger
