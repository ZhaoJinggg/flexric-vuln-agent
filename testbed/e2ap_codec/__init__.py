"""E2AP codec bridge: decode -> edit one field -> re-encode via FlexRIC's own asn1c codec."""
from .codec import build, transform, generate_variant

__all__ = ["build", "transform", "generate_variant"]
