"""ChromaDB-backed policy retrieval (RAG).

Uses Chroma's default embedding function (all-MiniLM-L6-v2, ONNX runtime,
no torch). Persistent collection at models/chroma. Query returns chunks
with doc metadata for citation.
"""
from __future__ import annotations

import logging

import chromadb
from chromadb.config import Settings as ChromaSettings

from backend.config import get_settings
from backend.rag.document_loader import PolicyChunk, load_chunks

log = logging.getLogger(__name__)
settings = get_settings()


class PolicyRetriever:
    def __init__(self, rebuild: bool = False):
        self.client = chromadb.PersistentClient(
            path=settings.chroma_persist_dir,
            settings=ChromaSettings(anonymized_telemetry=False, allow_reset=True),
        )
        if rebuild:
            try:
                self.client.delete_collection(settings.chroma_collection_name)
            except Exception:
                pass
        self.collection = self.client.get_or_create_collection(
            name=settings.chroma_collection_name,
            metadata={"hnsw:space": "cosine"},
        )
        if self.collection.count() == 0 or rebuild:
            self.index_documents()

    def index_documents(self) -> int:
        chunks: list[PolicyChunk] = load_chunks()
        if not chunks:
            log.warning("No policy documents found under %s", "policies/source_documents")
            return 0
        batch = 100
        for i in range(0, len(chunks), batch):
            part = chunks[i:i + batch]
            self.collection.upsert(
                ids=[c.chunk_id for c in part],
                documents=[c.text for c in part],
                metadatas=[c.metadata for c in part],
            )
        log.info("Indexed %d policy chunks", len(chunks))
        return len(chunks)

    def query(self, query_text: str, top_k: int | None = None) -> list[dict]:
        top_k = top_k or settings.rag_top_k
        n = min(top_k, max(1, self.collection.count()))
        if n == 0:
            return []
        res = self.collection.query(query_texts=[query_text], n_results=n)
        hits = []
        for i in range(len(res["ids"][0])):
            md = res["metadatas"][0][i] or {}
            hits.append({
                "chunk_id": res["ids"][0][i],
                "score": 1.0 - float(res["distances"][0][i]),  # cosine sim
                "doc_title": md.get("doc_title", "?"),
                "heading": md.get("heading", "?"),
                "source_url": md.get("source_url"),
                "version": md.get("version"),
                "snippet": (res["documents"][0][i] or "")[:600],
            })
        return hits

    def list_documents(self) -> list[dict]:
        seen, out = {}, []
        for c in load_chunks():
            m = c.metadata
            if c.doc_file not in seen:
                seen[c.doc_file] = True
                out.append({
                    "doc_file": c.doc_file, "doc_title": m["doc_title"],
                    "source_url": m.get("source_url"), "version": m.get("version"),
                    "publication_date": m.get("publication_date"),
                    "license": m.get("license"),
                })
        return out
