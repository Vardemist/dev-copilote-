from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from .models import DocumentChunk


_MARKDOWN_HEADING = re.compile(r"^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$")
_LABEL_HEADING = re.compile(r"^[A-Z][A-Z0-9 /_-]{2,79}:$")
_SECURITY_IDENTIFIER = re.compile(
    r"\b(?:CVE-\d{4}-\d{4,}|CWE-\d+|T\d{4}(?:\.\d{3})?)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class DocumentChunker:
    chunk_size: int = 1_000
    overlap: int = 120
    max_document_chars: int = 500_000

    def __post_init__(self) -> None:
        if not 128 <= self.chunk_size <= 8_000:
            raise ValueError("chunk_size must be between 128 and 8000 characters")
        if not 0 <= self.overlap < self.chunk_size // 2:
            raise ValueError("overlap must be less than half the chunk size")
        if not 1 <= self.max_document_chars <= 500_000:
            raise ValueError("max_document_chars must be between 1 and 500000")

    @property
    def profile(self) -> str:
        return f"plain-v1:size={self.chunk_size}:overlap={self.overlap}"

    def chunk(
        self,
        content: str,
        *,
        title: str | None = None,
        description: str | None = None,
    ) -> tuple[DocumentChunk, ...]:
        if not isinstance(content, str):
            raise TypeError("document content must be text")
        normalized = content.replace("\r\n", "\n").replace("\r", "\n").strip()
        if description and description.strip() not in normalized:
            normalized = f"{description.strip()}\n\n{normalized}"
        if len(normalized) > self.max_document_chars:
            raise ValueError(
                f"document exceeds {self.max_document_chars} characters"
            )
        if not normalized:
            return ()

        chunks: list[DocumentChunk] = []
        for section, text in _section_blocks(normalized):
            for piece in _split_text(text, self.chunk_size, self.overlap):
                if not piece.strip():
                    continue
                normalized_piece = piece.strip()
                fingerprint = hashlib.sha256(
                    normalized_piece.encode("utf-8")
                ).hexdigest()
                chunks.append(
                    DocumentChunk(
                        chunk_index=len(chunks),
                        title=title,
                        section=section,
                        content=normalized_piece,
                        content_hash=fingerprint,
                        metadata={"chunker_profile": self.profile},
                    )
                )
        return tuple(chunks)


def _section_blocks(content: str) -> list[tuple[str | None, str]]:
    blocks: list[tuple[str | None, str]] = []
    section: str | None = None
    lines: list[str] = []

    def flush() -> None:
        text = "\n".join(lines).strip()
        if text:
            blocks.append((section, text))
        lines.clear()

    for line in content.splitlines():
        markdown = _MARKDOWN_HEADING.match(line)
        heading = markdown.group(1).strip() if markdown else None
        if heading is None and _LABEL_HEADING.fullmatch(line.strip()):
            heading = line.strip().rstrip(":")
        if heading is not None:
            flush()
            section = heading
        lines.append(line)
    flush()
    return blocks


def _split_text(text: str, size: int, overlap: int) -> list[str]:
    if len(text) <= size:
        return [text]

    pieces: list[str] = []
    start = 0
    while start < len(text):
        hard_end = min(start + size, len(text))
        end = hard_end
        if hard_end < len(text):
            boundary = max(start + size // 2, start + 1)
            for candidate in range(hard_end, boundary - 1, -1):
                if text[candidate - 1].isspace():
                    end = candidate
                    break
        end = _move_boundary_outside_identifier(text, start, end, size)
        if end <= start:
            end = min(start + size, len(text))
        pieces.append(text[start:end].strip())
        if end >= len(text):
            break
        next_start = max(start + 1, end - overlap)
        next_start = _move_start_outside_identifier(text, next_start, end)
        while next_start < end and text[next_start].isspace():
            next_start += 1
        start = next_start
    return pieces


def _move_boundary_outside_identifier(
    text: str, start: int, end: int, maximum: int
) -> int:
    for match in _SECURITY_IDENTIFIER.finditer(text, start, min(len(text), end + 32)):
        if match.start() < end < match.end():
            if match.start() > start:
                return match.start()
            identifier_end = match.end()
            if identifier_end - start <= maximum:
                return identifier_end
            raise ValueError("security identifier exceeds the chunk size")
    return end


def _move_start_outside_identifier(text: str, start: int, end: int) -> int:
    for match in _SECURITY_IDENTIFIER.finditer(text, max(0, start - 32), end):
        if match.start() < start < match.end():
            return match.end()
    return start
