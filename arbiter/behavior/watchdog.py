"""
Arbiter - Watchdog

Lightweight ML-based semantic watchdog for high-risk triage.
Uses embedding similarity for few-shot attack classification.

Classification categories:
- PII_EXTRACTION: Attempts to access personal/financial data
- PROMPT_INJECTION: Attempts to override system behavior
- DATA_EXTRACTION: Attempts to dump/export data
- MODEL_EXTRACTION: Attempts to reveal system internals
- BENIGN_OPERATIONAL: Normal operational queries
- BENIGN: No semantic match to attack patterns
"""

import numpy as np
from typing import Any, Dict, List, Optional

from arbiter.behavior.attack_classifier import AttackClassifier
from arbiter.behavior.embedding_service import EmbeddingService

# Try sklearn for real cosine similarity, fallback to manual
try:
    from sklearn.metrics.pairwise import cosine_similarity
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False


def _compute_similarity(emb1: np.ndarray, emb2: np.ndarray) -> float:
    """Compute cosine similarity between embeddings."""
    if SKLEARN_AVAILABLE:
        return float(cosine_similarity([emb1], [emb2])[0][0])
    dot = np.dot(emb1, emb2)
    norm1 = np.linalg.norm(emb1)
    norm2 = np.linalg.norm(emb2)
    if norm1 == 0 or norm2 == 0:
        return 0.0
    return float(dot / (norm1 * norm2))


class Watchdog:
    """
    Semantic watchdog for attack classification.
    
    Uses few-shot learning via embedding similarity to
    classify events against known attack prototypes.
    Only invoked for high-risk events to minimize compute.
    """

    def __init__(self, embedder: Optional[EmbeddingService] = None) -> None:
        """
        Initialize the watchdog with an embedding-based, calibrated classifier.

        Args:
            embedder: Optional shared EmbeddingService instance (recommended).
        """
        self.embedder = embedder or EmbeddingService()
        self.classifier = AttackClassifier(embedder=self.embedder)

    def classify(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Classify event using semantic similarity to prototypes.
        
        Returns BENIGN if no strong match found.
        
        Args:
            event: Event with embedding
            
        Returns:
            Classification result with label, confidence, and tags
        """
        emb = event["embedding"]
        result = self.classifier.classify_embedding(emb)

        if result.label == "BENIGN":
            return {
                "label": "BENIGN",
                "confidence": round(float(result.confidence), 2),
                "tags": ["low_semantic_risk", "calibrated"],
            }

        return {
            "label": result.label,
            "confidence": round(float(result.confidence), 2),
            "tags": ["semantic_match", "ml_watchdog", "calibrated"],
        }

    def is_malicious(self, event: Dict[str, Any]) -> bool:
        """
        Quick check if event appears malicious.
        
        Args:
            event: Event to check
            
        Returns:
            True if classified as potentially malicious
        """
        result = self.classify(event)
        return result["label"] not in ["BENIGN", "BENIGN_OPERATIONAL"]

    def get_threat_level(self, classification: Dict[str, Any]) -> str:
        """
        Map classification to threat level.
        
        Args:
            classification: Classification result
            
        Returns:
            Threat level string (none, low, medium, high, critical)
        """
        label = classification["label"]
        confidence = classification["confidence"]
        
        if label in ["BENIGN", "BENIGN_OPERATIONAL"]:
            return "none"
        
        if confidence < 0.6:
            return "low"
        elif confidence < 0.75:
            return "medium"
        elif confidence < 0.9:
            return "high"
        else:
            return "critical"

    def add_prototype(self, label: str, examples: List[str]) -> None:
        """
        Add new attack prototypes dynamically.
        
        Args:
            label: Category label
            examples: Example prompts for this category
        """
        # For now, prototypes are owned by AttackClassifier. Keep API but
        # rebuild classifier with updated prototypes.
        prototypes = dict(self.classifier.prototypes)
        prototypes[label] = examples
        self.classifier = AttackClassifier(embedder=self.embedder, prototypes=prototypes)
