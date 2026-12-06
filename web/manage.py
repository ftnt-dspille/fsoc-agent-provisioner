"""Pure helpers for the Manage view: schema and config handling.

The rule that matters here: a connector's secret fields are never sent to the
browser. ``public_config`` and ``sanitize_schema`` are the only way config data
leaves the server, and ``build_config`` is the only way it comes back in.
"""
from __future__ import annotations

import re
from typing import Any, Iterator

# A field counts as secret when the schema says "password" or its name looks
# like a credential. Unknown fields with secret-looking names are masked too.
SECRET_NAME_RE = re.compile(r"pass|secret|token|api[_-]?key|credential|private[_-]?key", re.I)
SCALAR = (str, int, float, bool, type(None))


def iter_fields(fields: list | None) -> Iterator[dict]:
    """Every field in a schema, including the sub-fields an ``onchange`` map reveals."""
    for f in fields or []:
        if not isinstance(f, dict):
            continue
        yield f
        onchange = f.get("onchange")
        if isinstance(onchange, dict):
            for subs in onchange.values():
                if isinstance(subs, list):
                    yield from iter_fields(subs)


def is_secret_field(field: dict) -> bool:
    return str(field.get("type") or "").lower() == "password" or bool(
        SECRET_NAME_RE.search(str(field.get("name") or "")))


def secret_names(fields: list | None) -> set[str]:
    return {str(f["name"]) for f in iter_fields(fields) if f.get("name") and is_secret_field(f)}


def field_types(fields: list | None) -> dict[str, str]:
    return {str(f["name"]): str(f.get("type") or "").lower()
            for f in iter_fields(fields) if f.get("name")}


def sanitize_schema(fields: list | None) -> list[dict]:
    """The schema as the browser may see it: no secret defaults, no secret values."""
    out = []
    for f in fields or []:
        if not isinstance(f, dict) or not f.get("name"):
            continue
        secret = is_secret_field(f)
        item: dict[str, Any] = {
            "name": str(f["name"]),
            "type": str(f.get("type") or "text"),
            "title": str(f.get("title") or f["name"]),
            "required": bool(f.get("required")),
            "secret": secret,
        }
        if "visible" in f:
            item["visible"] = bool(f.get("visible"))
        if not secret and "value" in f and isinstance(f["value"], SCALAR):
            item["value"] = f["value"]
        options = f.get("options")
        if isinstance(options, list) and all(isinstance(o, SCALAR) for o in options):
            item["options"] = options
        onchange = f.get("onchange")
        if isinstance(onchange, dict):
            item["onchange"] = {str(k): sanitize_schema(v) for k, v in onchange.items()
                                if isinstance(v, list)}
        out.append(item)
    return out


def public_config(config: dict | None, secrets: set[str]) -> tuple[dict, dict]:
    """(values, secret_set) for a stored configuration.

    ``values`` holds non-secret scalars only. ``secret_set`` maps each secret
    field to whether it has a value, which is all the form needs to show
    "leave blank to keep the stored value"."""
    values: dict[str, Any] = {}
    secret_set: dict[str, bool] = {}
    for k, v in (config or {}).items():
        key = str(k)
        if key in secrets or SECRET_NAME_RE.search(key):
            secret_set[key] = v not in (None, "")
        elif isinstance(v, SCALAR):
            values[key] = v
    return values, secret_set


def defaults_for(fields: list | None) -> dict[str, Any]:
    """Non-secret defaults from the schema (the UI's own pre-fill, server side)."""
    return {str(f["name"]): f["value"] for f in iter_fields(fields)
            if f.get("name") and "value" in f and not is_secret_field(f)
            and isinstance(f["value"], SCALAR)}


def _coerce(ftype: str, value: Any) -> Any:
    if ftype == "checkbox":
        if isinstance(value, str):
            return value.strip().lower() in ("1", "true", "yes", "on")
        return bool(value)
    if ftype in ("integer", "number") and isinstance(value, str) and value.strip():
        try:
            return int(value) if ftype == "integer" else float(value)
        except ValueError:
            raise ValueError(f"{ftype} value expected")
    return value


def build_config(existing: dict | None, submitted: dict, fields: list | None) -> dict:
    """Merge the browser's values into a configuration.

    * a field the schema does not declare is refused (the server would drop it silently);
    * a blank secret keeps the stored value (``existing``) -- the form never had it;
    * any other submitted value replaces the stored one.
    """
    types = field_types(fields)
    secrets = secret_names(fields)
    unknown = sorted(k for k in submitted if k not in types)
    if unknown:
        raise ValueError("unknown configuration field(s): " + ", ".join(unknown))
    out = dict(existing or {})
    for key, value in submitted.items():
        if key in secrets:
            if value in (None, ""):
                continue
            out[key] = value
        elif isinstance(value, SCALAR):
            out[key] = _coerce(types[key], value)
        else:
            raise ValueError(f"field {key!r} must be a single value")
    return out


def missing_required(fields: list | None, config: dict) -> list[str]:
    """Required fields with no value, following the onchange branch that is selected."""
    missing: list[str] = []
    for f in fields or []:
        if not isinstance(f, dict) or not f.get("name"):
            continue
        name = str(f["name"])
        value = config.get(name, f.get("value"))
        if f.get("required") and value in (None, ""):
            missing.append(name)
        onchange = f.get("onchange")
        if isinstance(onchange, dict) and str(value) in onchange and isinstance(onchange[str(value)], list):
            missing += missing_required(onchange[str(value)], config)
    return missing


def redact_values(text: str, secret_values: list[str]) -> str:
    """Scrub any secret value a connector message happens to echo back."""
    out = str(text)
    for s in secret_values:
        if isinstance(s, str) and len(s) >= 4:
            out = out.replace(s, "<redacted>")
    return out[:500]
