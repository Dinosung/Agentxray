"""Agentxray: find what an AI agent would read that a person can't see."""

from agentxray.mail import inspect_email
from agentxray.scan import Result, inspect_html, inspect_text

__all__ = ["Result", "inspect_email", "inspect_html", "inspect_text"]
