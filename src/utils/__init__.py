"""Utility functions for the Elasticsearch MCP server."""

from .query_sanitizer import sanitize_ip_field_wildcards
from .response_handler import (
    MAX_HITS_DEFAULT,
    MAX_RESPONSE_CHARS,
    is_report_response,
    limit_response_size,
    limit_response_size_if_needed,
    summarize_hits,
    summarize_report_response,
    summarize_search_response,
)

__all__ = [
    "limit_response_size",
    "limit_response_size_if_needed",
    "summarize_search_response",
    "summarize_report_response",
    "is_report_response",
    "summarize_hits",
    "MAX_HITS_DEFAULT",
    "MAX_RESPONSE_CHARS",
    "sanitize_ip_field_wildcards",
]
