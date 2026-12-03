from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping


def normalized_content_hash(
    *,
    document_type: str | None,
    title: str | None,
    description: str | None,
    content: str,
    canonical_url: str,
    published_at: str | None,
    modified_at: str | None,
    license: str | None,
    metadata: Mapping[str, Any],
) -> str:
    normalized = {
        "document_type": document_type,
        "title": title,
        "description": description,
        "content": content,
        "canonical_url": canonical_url,
        "published_at": published_at,
        "modified_at": modified_at,
        "license": license,
        "metadata": metadata,
    }
    encoded = json.dumps(
        normalized,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()
