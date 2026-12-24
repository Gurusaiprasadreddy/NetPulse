"""Structured standard-library logging configuration."""

import logging


def configure_logging(level: str = "INFO") -> None:
    """Configure consistent application-wide logging."""
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    )
