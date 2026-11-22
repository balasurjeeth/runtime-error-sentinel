from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote, urlsplit

_BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_FRAME = re.compile(
    r"^(?P<prefix>\s*at\s+)(?P<function>.*?)\s+\("
    r"(?P<file>(?:https?://)?[^)]+):(?P<line>\d+):(?P<column>\d+)\)(?P<suffix>.*)$"
)
_FIREFOX_FRAME = re.compile(
    r"^(?P<function>[^@]*)@(?P<file>https?://\S+):"
    r"(?P<line>\d+):(?P<column>\d+)(?P<suffix>.*)$"
)
_BARE_FRAME = re.compile(
    r"^(?P<prefix>\s*at\s+)(?P<file>(?:https?://)?\S+):"
    r"(?P<line>\d+):(?P<column>\d+)(?P<suffix>.*)$"
)
_RELATIVE_FIREFOX_FRAME = re.compile(
    r"^(?P<function>[^@]*)@(?P<file>[^@\s]+):"
    r"(?P<line>\d+):(?P<column>\d+)(?P<suffix>.*)$"
)


def _decode_vlq(segment: str) -> list[int]:
    values: list[int] = []
    value = shift = 0
    for character in segment:
        digit = _BASE64.find(character)
        if digit < 0:
            raise ValueError("Invalid source map base64 VLQ")
        continuation = digit & 32
        value |= (digit & 31) << shift
        if continuation:
            shift += 5
            if shift > 30:
                raise ValueError("Source map VLQ value is too large")
            continue
        negative = value & 1
        magnitude = value >> 1
        values.append(-magnitude if negative else magnitude)
        value = shift = 0
    if shift:
        raise ValueError("Incomplete source map VLQ value")
    return values


def validate_source_map(source_map: Any) -> dict[str, Any]:
    if not isinstance(source_map, dict) or source_map.get("version") != 3:
        raise ValueError("A version 3 source map JSON object is required")
    if (
        ("file" in source_map and not isinstance(source_map["file"], str))
        or (
            "sourceRoot" in source_map
            and not isinstance(source_map["sourceRoot"], str)
        )
    ):
        raise ValueError("Source map file and sourceRoot must be strings")
    if (
        not isinstance(source_map.get("sources"), list)
        or not all(isinstance(item, str) for item in source_map["sources"])
        or not isinstance(source_map.get("names", []), list)
        or not all(isinstance(item, str) for item in source_map.get("names", []))
        or not isinstance(source_map.get("mappings"), str)
    ):
        raise ValueError("Source map sources, names, or mappings are invalid")
    sources_content = source_map.get("sourcesContent")
    if sources_content is not None and (
        not isinstance(sources_content, list)
        or len(sources_content) != len(source_map["sources"])
        or not all(item is None or isinstance(item, str) for item in sources_content)
    ):
        raise ValueError("Source map sourcesContent must match sources")
    if len(source_map["sources"]) > 50_000 or len(source_map.get("names", [])) > 50_000:
        raise ValueError("Source map contains too many entries")
    for line in source_map["mappings"].split(";"):
        for segment in filter(None, line.split(",")):
            values = _decode_vlq(segment)
            if len(values) not in {1, 4, 5}:
                raise ValueError("Source map segment has an invalid number of fields")
    return source_map


def normalize_generated_file(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("Generated file must be a string")
    value = value.strip().replace("\\", "/")
    if not value or len(value) > 2048 or "?" in value or "#" in value:
        raise ValueError("Generated file must be a relative path without query or fragment")
    if "://" in value or value.startswith("/") or any(part == ".." for part in value.split("/")):
        raise ValueError("Generated file must be a safe relative path")
    normalized = value.lstrip("./")
    if not normalized:
        raise ValueError("Generated file path must not be empty")
    return normalized


def generated_file_for_frame(value: str) -> str | None:
    try:
        parts = urlsplit(value)
    except ValueError:
        return None
    if parts.scheme in {"http", "https"} and parts.netloc:
        path = parts.path
    elif not parts.scheme and not parts.netloc:
        path = parts.path
    else:
        return None
    path = unquote(path).replace("\\", "/").lstrip("/")
    return path or None


def _map_location(
    source_map: dict[str, Any],
    generated_line: int,
    generated_column: int,
) -> tuple[str, int, int, str | None] | None:
    if generated_line < 1:
        return None
    sources = source_map["sources"]
    names = source_map.get("names", [])
    source_index = original_line = original_column = name_index = 0
    lines = source_map["mappings"].split(";")
    if generated_line > len(lines):
        return None
    generated_zero_column = generated_column - 1
    chosen: list[int] | None = None
    generated_zero = 0
    for encoded in filter(None, lines[generated_line - 1].split(",")):
        segment = _decode_vlq(encoded)
        generated_zero += segment[0]
        if generated_zero > generated_zero_column:
            break
        if len(segment) >= 4:
            source_index += segment[1]
            original_line += segment[2]
            original_column += segment[3]
            if len(segment) == 5:
                name_index += segment[4]
            chosen = [source_index, original_line, original_column]
            if len(segment) == 5:
                chosen.append(name_index)
        else:
            chosen = None
    if chosen is None:
        return None
    source_index, original_line, original_column = chosen[:3]
    if not 0 <= source_index < len(sources) or original_line < 0 or original_column < 0:
        return None
    source = sources[source_index]
    source_root = source_map.get("sourceRoot")
    if isinstance(source_root, str) and source_root:
        source = source_root.rstrip("/") + "/" + source.lstrip("/")
    name = None
    if len(chosen) == 4 and 0 <= chosen[3] < len(names):
        name = names[chosen[3]]
    return source, original_line + 1, original_column + 1, name


def resolve_stack(
    stack: str | None,
    source_maps: dict[str, dict[str, Any]],
) -> str | None:
    if not stack or not source_maps:
        return stack
    resolved_lines: list[str] = []
    for line in stack.splitlines():
        match = (
            _FRAME.match(line)
            or _FIREFOX_FRAME.match(line)
            or _BARE_FRAME.match(line)
            or _RELATIVE_FIREFOX_FRAME.match(line)
        )
        if match is None:
            resolved_lines.append(line)
            continue
        generated_file = generated_file_for_frame(match.group("file"))
        selected: dict[str, Any] | None = None
        if generated_file:
            for candidate, source_map in source_maps.items():
                if generated_file == candidate or generated_file.endswith("/" + candidate):
                    if selected is None or len(candidate) > len(
                        selected.get("_generated_file", "")
                    ):
                        selected = {**source_map, "_generated_file": candidate}
        if selected is None:
            resolved_lines.append(line)
            continue
        location = _map_location(
            selected,
            int(match.group("line")),
            int(match.group("column")),
        )
        if location is None:
            resolved_lines.append(line)
            continue
        source, original_line, original_column, mapped_name = location
        function = mapped_name or match.groupdict().get("function")
        suffix = match.groupdict().get("suffix", "")
        if "prefix" in match.groupdict():
            resolved_lines.append(
                f"{match.group('prefix')}{function + ' ' if function else ''}"
                f"({source}:{original_line}:{original_column}){suffix}"
            )
        else:
            resolved_lines.append(
                f"{function or ''}@{source}:{original_line}:{original_column}{suffix}"
            )
    return "\n".join(resolved_lines)
