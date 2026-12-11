"""Load and chunk policy documents into retrieval units.

Documents live in policies/source_documents; metadata in
policies/metadata/registry.json. Chunks keep the section heading for
citation. Embedding: ChromaDB default (all-MiniLM-L6-v2 via ONNX, offline
after first download) - no torch required.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from backend.config import POLICY_DIR

SOURCES_DIR = POLICY_DIR / "source_documents"
METADATA_PATH = POLICY_DIR / "metadata" / "registry.json"


@dataclass
class PolicyChunk:
    chunk_id: str
    doc_file: str
    doc_title: str
    heading: str
    text: str
    metadata: dict


def load_registry() -> list[dict]:
    return json.loads(METADATA_PATH.read_text(encoding="utf-8"))["documents"]


def _split_sections(md_text: str) -> list[tuple[str, str]]:
    """Split markdown into (heading, text) sections."""
    sections: list[tuple[str, str]] = []
    current_heading = "Document"
    buf: list[str] = []
    for line in md_text.splitlines():
        if line.startswith("## "):
            if buf:
                sections.append((current_heading, "\n".join(buf).strip()))
            current_heading = line.lstrip("# ").strip()
            buf = []
        else:
            buf.append(line)
    if buf:
        sections.append((current_heading, "\n".join(buf).strip()))
    return [(h, t) for h, t in sections if t]


def _split_long(text: str, max_chars: int = 900) -> list[str]:
    """Split an oversized section on sentence boundaries."""
    if len(text) <= max_chars:
        return [text]
    parts, buf = [], ""
    for sentence in re.split(r"(?<=[.!?])\s+", text):
        if len(buf) + len(sentence) > max_chars and buf:
            parts.append(buf.strip())
            buf = sentence
        else:
            buf += " " + sentence
    if buf.strip():
        parts.append(buf.strip())
    return parts


def load_chunks() -> list[PolicyChunk]:
    registry = {d["file"]: d for d in load_registry()}
    chunks: list[PolicyChunk] = []
    for path in sorted(SOURCES_DIR.glob("*.md")):
        meta = registry.get(path.name, {"title": path.stem})
        raw = path.read_text(encoding="utf-8")
        for heading, body in _split_sections(raw):
            for j, piece in enumerate(_split_long(body)):
                chunks.append(PolicyChunk(
                    chunk_id=f"{path.stem}::{slug(heading)}::{j}",
                    doc_file=path.name,
                    doc_title=meta.get("title", path.stem),
                    heading=heading,
                    text=f"[{meta.get('title', path.stem)} :: {heading}]\n{piece}",
                    metadata={
                        "doc_file": path.name,
                        "doc_title": meta.get("title", path.stem),
                        "heading": heading,
                        "source_url": meta.get("source_url"),
                        "version": meta.get("version"),
                        "publication_date": meta.get("publication_date"),
                        "license": meta.get("license"),
                    }))
    return chunks


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower())[:40].strip("-")
