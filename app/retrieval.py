from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from rank_bm25 import BM25Okapi

from app import load_categories_config, load_kb_articles

STOPWORDS = {
    "a", "an", "and", "are", "as", "at", "be", "but", "by", "can", "could",
    "do", "does", "for", "from", "have", "he", "her", "his", "how", "i", "if",
    "in", "is", "it", "its", "me", "my", "no", "not", "of", "on", "or", "our",
    "please", "she", "so", "that", "the", "their", "them", "they", "this", "to",
    "us", "was", "we", "were", "what", "when", "where", "which", "who", "why",
    "will", "with", "would", "you", "your", "very", "just", "again", "every",
    "min", "mins", "today", "yesterday", "am", "im",
}

SYNONYMS = {
    "mic": "microphone",
    "mics": "microphone",
    "macbook": "mac",
    "macos": "mac",
    "disconnects": "disconnect",
    "disconnecting": "disconnect",
    "disconnected": "disconnect",
    "drops": "drop",
    "dropping": "drop",
    "syncing": "sync",
    "synced": "sync",
    "locked": "lock",
    "lockout": "lock",
    "unlock": "lock",
    "printing": "printer",
    "printers": "printer",
    "flickering": "flicker",
    "spilled": "spill",
    "running": "run",
    "dheema": "slow",
    "sluggish": "slow",
    "lagging": "slow",
}


def tokenize(text: str) -> list[str]:
    raw_tokens = re.findall(r"[a-z0-9]+(?:-[a-z0-9]+)*", text.lower())
    tokens: list[str] = []
    for tok in raw_tokens:
        if tok in STOPWORDS:
            continue
        norm = SYNONYMS.get(tok, tok)
        tokens.append(norm)
    return tokens


@dataclass
class RetrievalResult:
    article: dict[str, Any] | None
    score: float
    matched_terms: list[str]
    threshold: float
    min_matched_terms: int
    passed: bool


class KBRetriever:
    def __init__(self) -> None:
        self.articles = load_kb_articles()
        self.doc_tokens: list[list[str]] = []
        self.doc_term_sets: list[set[str]] = []
        for art in self.articles:
            tags_str = " ".join(art.get("tags", []))
            doc_text = f"{art.get('title', '')} {art.get('content', '')} {tags_str}"
            toks = tokenize(doc_text)
            self.doc_tokens.append(toks)
            self.doc_term_sets.append(set(toks))
        self.bm25 = BM25Okapi(self.doc_tokens)

    def retrieve(self, query: str, category: str | None = None) -> RetrievalResult:
        thresholds = load_categories_config().get("thresholds", {})
        min_score = float(thresholds.get("bm25_min_score", 1.8))
        min_terms = int(thresholds.get("min_matched_terms", 2))

        q_tokens = tokenize(query)
        if not q_tokens:
            return RetrievalResult(None, 0.0, [], min_score, min_terms, False)

        scores = self.bm25.get_scores(q_tokens)
        q_set = set(q_tokens)

        best_idx: int | None = None
        best_score = -1.0
        best_overlap: list[str] = []

        for idx, art in enumerate(self.articles):
            # If code classified a specific category, do not cross-match an unrelated category KB
            if category and category != "Other" and art.get("category") != category:
                continue
            score = float(scores[idx])
            overlap = sorted(q_set.intersection(self.doc_term_sets[idx]))
            if score > best_score:
                best_score = score
                best_idx = idx
                best_overlap = overlap

        if best_idx is None:
            return RetrievalResult(None, 0.0, [], min_score, min_terms, False)

        passed = best_score >= min_score and len(best_overlap) >= min_terms
        return RetrievalResult(
            article=self.articles[best_idx] if passed else None,
            score=round(best_score, 3),
            matched_terms=best_overlap,
            threshold=min_score,
            min_matched_terms=min_terms,
            passed=passed,
        )


_retriever: KBRetriever | None = None


def retrieve_kb(query: str, category: str | None = None) -> RetrievalResult:
    global _retriever
    if _retriever is None:
        _retriever = KBRetriever()
    return _retriever.retrieve(query, category=category)
