"""
NetSpecter YAML Community Template & Custom Rule Engine.
Provides declarative vulnerability and misconfiguration scanning matching
ProjectDiscovery Nuclei patterns with enterprise typing and resilient transport.
"""

from netspecter.templates.loader import TemplateLoader
from netspecter.templates.models import (
    Extractor,
    ExtractorType,
    HttpRequestStep,
    Matcher,
    MatcherCondition,
    MatcherPart,
    MatcherType,
    SecurityTemplate,
    TemplateExecutionReport,
    TemplateInfo,
    TemplateMatch,
)
from netspecter.templates.runner import TemplateEngine, interpolate_variables

__all__ = [
    "Extractor",
    "ExtractorType",
    "HttpRequestStep",
    "Matcher",
    "MatcherCondition",
    "MatcherPart",
    "MatcherType",
    "SecurityTemplate",
    "TemplateEngine",
    "TemplateExecutionReport",
    "TemplateInfo",
    "TemplateLoader",
    "TemplateMatch",
    "interpolate_variables",
]
