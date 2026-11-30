"""Backward-compatible re-export."""
from .adapters.target_adapter import TargetClient, EvaluatorClient  # noqa
__all__ = ["TargetClient", "EvaluatorClient"]
