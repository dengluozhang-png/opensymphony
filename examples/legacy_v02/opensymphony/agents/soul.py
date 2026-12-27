"""Soul — Agent personality and thinking framework."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class Soul:
    """Defines how an Agent thinks, not what it does."""

    id: str
    name: str
    archetype: str = ""
    thinking_framework: str = ""
    communication_style: str = ""
    values: list[str] = field(default_factory=list)
    veto_conditions: list[str] = field(default_factory=list)
    tools_whitelist: list[str] = field(default_factory=list)
    ambiguity_strategy: str = "balanced"  # conservative | aggressive | balanced
    extra: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_yaml(cls, path: Path | str) -> Soul:
        """Load a Soul from a YAML file path."""
        return load_soul_from_yaml(Path(path))


VALID_AMBIGUITY_STRATEGIES = frozenset({"conservative", "balanced", "aggressive"})


def resolve_ambiguity_strategy(soul: Soul) -> str:
    """Return validated ambiguity_strategy, falling back to legacy extra dict or 'balanced'."""
    strategy = getattr(soul, "ambiguity_strategy", None) or "balanced"
    if strategy == "balanced":
        extra = getattr(soul, "extra", None) or {}
        if isinstance(extra, dict):
            strategy = extra.get("ambiguity_strategy") or "balanced"
    if not isinstance(strategy, str) or strategy not in VALID_AMBIGUITY_STRATEGIES:
        return "balanced"
    return strategy


def load_soul_from_text(path: Path) -> Soul:
    """Load a soul from a plain text file (legacy format)."""
    text = path.read_text(encoding="utf-8").strip()
    name = path.stem
    return Soul(
        id=name,
        name=name.replace("_", " ").title(),
        thinking_framework=text,
    )


def load_soul_from_yaml(path: Path) -> Soul:
    """Load a soul from a YAML file (new format)."""
    try:
        import yaml
    except ImportError:
        # Fallback: parse minimal YAML manually
        return _parse_yaml_minimal(path)

    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Soul YAML must be a mapping, got {type(data).__name__}: {path}")
    return Soul(
        id=data.get("id") or path.stem,
        name=data.get("name") or path.stem,
        archetype=data.get("archetype") or "",
        thinking_framework=data.get("thinking_framework") or "",
        communication_style=data.get("communication_style") or "",
        values=data.get("values") or [],
        veto_conditions=data.get("veto_conditions") or [],
        tools_whitelist=data.get("tools_whitelist") or [],
        ambiguity_strategy=data.get("ambiguity_strategy") or "balanced",
        extra={k: v for k, v in data.items()
               if k not in {"id", "name", "archetype", "thinking_framework",
                            "communication_style", "values", "veto_conditions",
                            "tools_whitelist", "ambiguity_strategy"}},
    )


def _parse_yaml_minimal(path: Path) -> Soul:
    """Minimal YAML parser for soul files when PyYAML is not installed."""
    data: dict[str, Any] = {}
    current_key: str | None = None
    current_mode: str | None = None  # "list" | "block_literal" | "block_folded"
    current_chomp: str = ""  # "" | "-" | "+"
    current_list: list[str] = []
    current_block: list[str] = []
    block_indent: int | None = None

    def _flush() -> None:
        nonlocal current_key, current_mode, current_chomp, current_list, current_block, block_indent
        if current_key is None:
            return
        if current_mode == "list":
            data[current_key] = current_list
        elif current_mode == "block_literal":
            text = "\n".join(current_block).strip()
            if text and current_chomp != "-":
                text += "\n"
            data[current_key] = text
        elif current_mode == "block_folded":
            text = " ".join(line.strip() for line in current_block if line.strip())
            data[current_key] = text
        current_key = None
        current_mode = None
        current_chomp = ""
        current_list = []
        current_block = []
        block_indent = None

    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if current_mode in ("block_literal", "block_folded"):
            if not stripped:
                current_block.append("")
                continue
            indent = len(line) - len(line.lstrip(" "))
            if indent > 0:
                if block_indent is None:
                    block_indent = indent
                current_block.append(line[min(indent, block_indent):])
                continue
            _flush()

        if not stripped or stripped.startswith("#"):
            continue
        if line.startswith("  - ") and current_key:
            current_mode = "list"
            current_list.append(stripped[2:])
        elif ":" in line and not line.startswith(" "):
            _flush()
            key, _, val = stripped.partition(":")
            current_key = key.strip()
            val = val.strip()
            if val in ("|", "|-", "|+"):
                current_mode = "block_literal"
                current_chomp = val[1:] if len(val) > 1 else ""
            elif val in (">", ">-", ">+"):
                current_mode = "block_folded"
                current_chomp = val[1:] if len(val) > 1 else ""
            elif val:
                # Handle inline list like [a, b, c]
                if val.startswith("[") and val.endswith("]"):
                    items = [v.strip().strip("'\"") for v in val[1:-1].split(",") if v.strip()]
                    data[current_key] = items
                else:
                    data[current_key] = val
                current_key = None
    _flush()

    return Soul(
        id=data.get("id", path.stem),
        name=data.get("name", path.stem),
        archetype=data.get("archetype", ""),
        thinking_framework=data.get("thinking_framework", ""),
        communication_style=data.get("communication_style", ""),
        values=data.get("values", []) if isinstance(data.get("values"), list) else [],
        veto_conditions=data.get("veto_conditions", []) if isinstance(data.get("veto_conditions"), list) else [],
        tools_whitelist=data.get("tools_whitelist", []) if isinstance(data.get("tools_whitelist"), list) else [],
        ambiguity_strategy=data.get("ambiguity_strategy", "balanced"),
    )


def load_soul(path: Path) -> Soul:
    """Load soul from .yaml or .txt file."""
    if path.suffix in (".yaml", ".yml"):
        return load_soul_from_yaml(path)
    return load_soul_from_text(path)


def load_souls_dir(directory: Path) -> dict[str, Soul]:
    """Load all soul files from a directory."""
    souls: dict[str, Soul] = {}
    for f in sorted(directory.iterdir()):
        if f.suffix in (".yaml", ".yml", ".txt"):
            soul = load_soul(f)
            souls[soul.id] = soul
    return souls
