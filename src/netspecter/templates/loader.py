"""
NetSpecter Template Loader & Repository Manager.
Discovers, parses, validates, and filters YAML security templates from local
directories, custom file paths, and built-in community rule repositories.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from netspecter.core.models import RiskSeverity
from netspecter.templates.models import SecurityTemplate

logger = logging.getLogger("netspecter.templates.loader")


class TemplateLoader:
    """Discovers, parses, and filters YAML security templates."""

    @staticmethod
    def get_builtin_rules_dir() -> Path:
        """Return the directory containing built-in community vulnerability templates."""
        return Path(__file__).parent / "rules"

    @classmethod
    def load_from_file(cls, file_path: str | Path) -> SecurityTemplate | None:
        """
        Load and validate a single YAML security template file.

        Args:
            file_path: Absolute or relative path to the YAML file.

        Returns:
            Validated SecurityTemplate instance, or None if invalid.
        """
        path = Path(file_path).resolve()
        if not path.is_file():
            logger.warning(f"Template file not found: {path}")
            return None

        if path.suffix.lower() not in (".yaml", ".yml"):
            logger.debug(f"Skipping non-YAML file: {path}")
            return None

        try:
            with open(path, encoding="utf-8") as f:
                raw_data: Any = yaml.safe_load(f)

            if not isinstance(raw_data, dict):
                logger.warning(f"Invalid template format (expected dict) in {path}")
                return None

            raw_data["file_path"] = str(path)
            template = SecurityTemplate.model_validate(raw_data)
            return template

        except yaml.YAMLError as err:
            logger.warning(f"YAML syntax error in template {path}: {err}")
            return None
        except ValidationError as err:
            logger.warning(f"Schema validation error in template {path}: {err}")
            return None
        except Exception as err:
            logger.warning(f"Unexpected error loading template {path}: {err}")
            return None

    @classmethod
    def load_from_directory(
        cls, directory: str | Path, recursive: bool = True
    ) -> list[SecurityTemplate]:
        """
        Scan a directory and load all valid YAML security templates.

        Args:
            directory: Directory path to scan.
            recursive: Whether to scan subdirectories recursively.

        Returns:
            List of successfully loaded and validated SecurityTemplate objects.
        """
        target_dir = Path(directory).resolve()
        if not target_dir.is_dir():
            logger.warning(f"Template directory does not exist: {target_dir}")
            return []

        templates: list[SecurityTemplate] = []
        pattern = "**/*" if recursive else "*"

        for file_path in target_dir.glob(pattern):
            if file_path.is_file() and file_path.suffix.lower() in (".yaml", ".yml"):
                template = cls.load_from_file(file_path)
                if template:
                    templates.append(template)

        logger.debug(f"Loaded {len(templates)} templates from {target_dir}")
        return templates

    @classmethod
    def load_builtin_templates(cls) -> list[SecurityTemplate]:
        """Load all built-in community templates bundled with NetSpecter."""
        builtin_dir = cls.get_builtin_rules_dir()
        if not builtin_dir.is_dir():
            logger.warning(f"Built-in template rules directory missing at {builtin_dir}")
            return []
        return cls.load_from_directory(builtin_dir, recursive=True)

    @classmethod
    def load_templates(
        cls,
        custom_path: str | Path | None = None,
        include_builtin: bool = True,
    ) -> list[SecurityTemplate]:
        """
        Load templates from custom path (file or dir) and optionally include built-in rules.

        Args:
            custom_path: Optional custom template file or directory.
            include_builtin: Whether to bundle built-in community rules.

        Returns:
            Deduplicated list of validated templates by ID.
        """
        template_map: dict[str, SecurityTemplate] = {}

        # Load built-ins first
        if include_builtin:
            for t in cls.load_builtin_templates():
                template_map[t.id] = t

        # Load custom templates (override built-ins if IDs collide)
        if custom_path:
            p = Path(custom_path).resolve()
            if p.is_file():
                cust_t = cls.load_from_file(p)
                if cust_t:
                    template_map[cust_t.id] = cust_t
            elif p.is_dir():
                for t in cls.load_from_directory(p, recursive=True):
                    template_map[t.id] = t

        return list(template_map.values())

    @staticmethod
    def filter_templates(
        templates: list[SecurityTemplate],
        tags: list[str] | None = None,
        severities: list[str | RiskSeverity] | None = None,
        ids: list[str] | None = None,
        exclude_tags: list[str] | None = None,
        exclude_ids: list[str] | None = None,
    ) -> list[SecurityTemplate]:
        """
        Filter a template list by tags, severities, or template IDs.

        Args:
            templates: Initial list of templates.
            tags: Allowed tags (case-insensitive substring or exact match).
            severities: Allowed severity strings or RiskSeverity enum values.
            ids: Exact template IDs to include.
            exclude_tags: Tags to exclude.
            exclude_ids: Exact template IDs to exclude.

        Returns:
            Filtered list of SecurityTemplate instances.
        """
        filtered = list(templates)

        # Normalize filter criteria
        target_tags = {t.strip().lower() for t in tags} if tags else None
        target_exclude_tags = {t.strip().lower() for t in exclude_tags} if exclude_tags else None
        target_ids = {i.strip().lower() for i in ids} if ids else None
        target_exclude_ids = {i.strip().lower() for i in exclude_ids} if exclude_ids else None

        target_severities: set[str] | None = None
        if severities:
            target_severities = set()
            for s in severities:
                if isinstance(s, RiskSeverity):
                    target_severities.add(s.value.upper())
                else:
                    target_severities.add(str(s).strip().upper())

        result: list[SecurityTemplate] = []
        for tmpl in filtered:
            tmpl_id_l = tmpl.id.lower()
            tmpl_tags_l = {t.lower() for t in tmpl.info.tags}
            tmpl_sev_u = tmpl.info.severity.value.upper()

            # ID exclusions
            if target_exclude_ids and tmpl_id_l in target_exclude_ids:
                continue

            # Tag exclusions
            if target_exclude_tags and tmpl_tags_l.intersection(target_exclude_tags):
                continue

            # ID inclusions
            if target_ids and tmpl_id_l not in target_ids:
                continue

            # Severity inclusions
            if target_severities and tmpl_sev_u not in target_severities:
                continue

            # Tag inclusions (at least one tag must match)
            if target_tags and not tmpl_tags_l.intersection(target_tags):
                continue

            result.append(tmpl)

        return result
