"""Agentxray: find what an AI agent would read that a person can't see."""

from agentxray.egress import check_egress, egress_urls, make_canary
from agentxray.files import inspect_file
from agentxray.mail import inspect_email
from agentxray.scan import Result, inspect_html, inspect_text

__all__ = ["Result", "check_egress", "egress_urls", "inspect_email", "inspect_file", "inspect_html", "inspect_text", "make_canary"]
