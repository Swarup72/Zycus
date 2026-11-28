from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_DIR = BASE_DIR / "config"


@lru_cache(maxsize=1)
def load_categories_config() -> dict[str, Any]:
    with (CONFIG_DIR / "categories.yaml").open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


@lru_cache(maxsize=1)
def load_kb_articles() -> list[dict[str, Any]]:
    with (CONFIG_DIR / "kb.json").open("r", encoding="utf-8") as fh:
        return json.load(fh)


@lru_cache(maxsize=1)
def load_directory_data() -> dict[str, Any]:
    with (CONFIG_DIR / "directory.json").open("r", encoding="utf-8") as fh:
        return json.load(fh)
