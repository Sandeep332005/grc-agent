"""Synthetic benchmark fixture with intentionally planted pre-audit gaps."""

import openai
import torch


def load_weights():
    # Intentionally omits weights_only=True for AI-01 detection check
    return torch.load("weights.pt")


def summarize(prompt: str) -> str:
    return f"{openai.__name__}:{len(prompt)}"
