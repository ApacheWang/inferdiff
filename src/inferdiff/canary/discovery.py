"""Endpoint URL resolution, auth header builders, and model auto-discovery."""

from __future__ import annotations

import http.client
import os
import ssl
import sys
import urllib.parse
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from ..recorder import RecorderError, validate_and_merge_headers, validate_url
from ..redact import (
    extract_header_secret_values,
    extract_url_secret_values,
    sanitize_url_for_error,
    sanitize_url_for_export,
    scrub_known_secrets,
    scrub_report_text,
)
from ..schema import strict_json_loads
from .models import PROBE_CATALOG, PROFILE_PROBES, _bounded_display


def _get_json(url: str, headers: Dict[str, str], timeout: float) -> Tuple[int, Optional[Any]]:
    canary_pkg = sys.modules.get("inferdiff.canary")
    fn = getattr(canary_pkg, "_http_get_json", _http_get_json) if canary_pkg is not None else _http_get_json
    return fn(url, headers, timeout)


def resolve_api_key(raw_key: Optional[str]) -> Optional[str]:
    """Resolve explicit --api-key (rejecting empty values) or return None for caller fallback."""
    if raw_key is None:
        return None
    cand = raw_key.strip()
    if not cand:
        raise ValueError("Explicit --api-key cannot be empty.")
    if cand.startswith("$"):
        env_name = cand[1:]
        if not env_name:
            raise ValueError("Invalid --api-key environment variable reference '$'.")
        val = (os.environ.get(env_name) or "").strip()
        if not val:
            raise ValueError(f"Environment variable {env_name!r} specified in --api-key is empty or not set.")
        return val
    if cand in os.environ and cand.isupper() and "_" in cand:
        val = (os.environ.get(cand) or "").strip()
        if not val:
            raise ValueError(f"Environment variable {cand!r} specified in --api-key is empty.")
        return val
    return cand


def select_doctor_probes(
    profile: str,
    only: Optional[Sequence[str]] = None,
    *,
    protocol: Optional[str] = None,
    anthropic_version: Optional[str] = None,
) -> Tuple[str, ...]:
    if profile not in PROFILE_PROBES:
        raise ValueError(f"Unknown doctor profile: {profile!r} (valid: quick, full, relay)")
    if protocol not in (None, "openai", "anthropic", "gemini"):
        raise ValueError("Invalid protocol (expected openai, anthropic, or gemini).")
    if anthropic_version is not None and not anthropic_version.strip():
        raise ValueError("--anthropic-version cannot be empty.")
    if protocol in ("openai", "gemini") and anthropic_version is not None:
        raise ValueError(f"--anthropic-version requires Anthropic Messages. Omit --protocol {protocol}.")
    if only is None:
        if protocol == "gemini":
            return ("C10",)
        return ("C9",) if protocol == "anthropic" or anthropic_version is not None else PROFILE_PROBES[profile]
    requested = {probe.strip().upper() for probe in only if probe.strip()}
    if not requested or requested - PROBE_CATALOG.keys():
        raise ValueError(f"Invalid --only value. Valid canary checks are {', '.join(PROBE_CATALOG)}.")
    if protocol == "anthropic" and requested != {"C9"}:
        raise ValueError("--protocol anthropic supports C9. To include OpenAI checks, omit --protocol.")
    if protocol == "gemini" and requested != {"C10"}:
        raise ValueError("--protocol gemini supports C10. To include other checks, omit --protocol.")
    if protocol == "openai" and "C9" in requested:
        raise ValueError("C9 uses Anthropic Messages. To select C9, omit --protocol openai.")
    if protocol == "openai" and "C10" in requested:
        raise ValueError("C10 uses Gemini SSE. To select C10, omit --protocol openai.")
    return tuple(probe for probe in PROBE_CATALOG if probe in requested)


def _doctor_headers(headers: Mapping[str, str], key: Optional[str], *, anthropic: bool = False) -> Dict[str, str]:
    auth_name, env_name = ("x-api-key", "ANTHROPIC_API_KEY") if anthropic else ("Authorization", "OPENAI_API_KEY")
    if key is None and not any(name.lower() in {auth_name.lower(), "authorization"} for name in headers):
        key = (os.environ.get(env_name) or "").strip() or None
    if key is None:
        return dict(headers)
    return validate_and_merge_headers(headers, {auth_name: key if anthropic else f"Bearer {key}"})


def _gemini_headers(headers: Mapping[str, str], key: str | None, query_key: str | None) -> Dict[str, str]:
    auth_name = "x-goog-api-key"
    if key is None:
        if any(name.lower() == auth_name for name in headers):
            return dict(headers)
        key = query_key or os.environ.get("GEMINI_API_KEY", "").strip() or os.environ.get("GOOGLE_API_KEY", "").strip()
    return validate_and_merge_headers(headers, {auth_name: key}) if key else dict(headers)


def _format_origin(parsed: urllib.parse.SplitResult) -> str:
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"{parsed.scheme}://{host}" + (f":{parsed.port}" if parsed.port is not None else "")


def _build_url(parsed: urllib.parse.SplitResult, new_path: str) -> str:
    """Rebuild URL safely from parsed components (preserving IPv6 brackets and query cleanly)."""
    origin = _format_origin(parsed)
    norm_path = "/" + new_path.lstrip("/")
    if parsed.query:
        return f"{origin}{norm_path}?{parsed.query}"
    return f"{origin}{norm_path}"


def _report_url(url: str, known_secrets: Sequence[str]) -> str:
    safe = sanitize_url_for_export(url)
    display = scrub_report_text(safe, known_secrets)
    if display != safe:
        try:
            validate_url(display)
        except RecorderError:
            return ""
    return display


def _resolve_anthropic_urls(base_url: str) -> Tuple[str, str]:
    parsed = validate_url(base_url)
    path = parsed.path.rstrip("/")
    for suffix in ("/messages", "/chat/completions", "/responses", "/api/chat", "/api"):
        if path.lower().endswith(suffix):
            path = path[:-len(suffix)]
            break
    if not path.lower().endswith("/v1"):
        path += "/v1"
    return _build_url(parsed, f"{path}/messages"), _build_url(parsed, f"{path}/models")


def _http_get_json(url: str, headers: Mapping[str, str], timeout: float) -> Tuple[int, Optional[Dict[str, Any]]]:
    max_bytes = 256 * 1024
    parsed = validate_url(url)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    conn: http.client.HTTPConnection
    if parsed.scheme == "https":
        conn = http.client.HTTPSConnection(
            parsed.hostname,
            parsed.port or 443,
            timeout=timeout,
            context=ssl.create_default_context(),
        )
    else:
        conn = http.client.HTTPConnection(parsed.hostname, parsed.port or 80, timeout=timeout)
    try:
        conn.request("GET", path, headers=dict(headers))
        with conn.getresponse() as response:
            if response.status != 200:
                return response.status, None
            raw = response.read(max_bytes + 1)
    except (OSError, http.client.HTTPException, ValueError):
        return 0, None
    finally:
        conn.close()
    if len(raw) > max_bytes:
        return 200, None
    try:
        obj = strict_json_loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        return 200, None
    return 200, obj if isinstance(obj, dict) else None


def _pick_preferred_model(ids: List[str]) -> Optional[str]:
    if not ids:
        return None
    skip_words = ("embed", "embedding", "whisper", "tts-", "dall-e", "moderation", "rerank")
    for mid in ids:
        low = mid.lower()
        if not any(w in low for w in skip_words):
            return mid
    return ids[0]


def _resolve_gemini_target(
    base_url: str, model: str | None, headers: Mapping[str, str], timeout: float,
) -> tuple[str, str]:
    parsed = validate_url(base_url)
    path = parsed.path.rstrip("/")
    prefix, separator, resource = path.rpartition("/v1beta/models")
    model_in_url = ""
    if separator and (not resource or resource.startswith("/")):
        path = f"{prefix}/v1beta"
        if resource.endswith(":streamGenerateContent"):
            model_in_url = urllib.parse.unquote(resource[1:-len(":streamGenerateContent")])
    elif not path.endswith("/v1beta"):
        for suffix in ("/v1/chat/completions", "/v1/responses", "/v1/messages", "/v1"):
            if path.endswith(suffix):
                path = path[:-len(suffix)]
                break
        path += "/v1beta"

    query = [(name, value) for name, value in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
             if name.lower() != "alt"]
    origin = _format_origin(parsed)
    models_path = f"{path}/models"
    resolved_model = (model or "").strip().removeprefix("models/") or model_in_url
    if not resolved_model:
        models_url = origin + models_path
        if query:
            models_url += "?" + urllib.parse.urlencode(query)
        _, models = _http_get_json(models_url, headers, min(timeout, 15.0))
        entries = models.get("models") if models else None
        ids = []
        if isinstance(entries, list):
            for entry in entries:
                name = entry.get("name") if isinstance(entry, dict) else None
                if isinstance(name, str) and name:
                    methods = entry.get("supportedGenerationMethods")
                    if methods is None or isinstance(methods, list) and "generateContent" in methods:
                        ids.append(name.removeprefix("models/"))
        resolved_model = _pick_preferred_model(ids) or "inferdiff-probe"

    stream_path = f"{models_path}/{urllib.parse.quote(resolved_model, safe='')}:streamGenerateContent"
    stream_query = urllib.parse.urlencode([("alt", "sse"), *query])
    return f"{origin}{stream_path}?{stream_query}", resolved_model


def resolve_endpoints_and_model(
    base_url: str,
    *,
    model: Optional[str],
    headers: Mapping[str, str],
    timeout: float,
    known_secrets: Sequence[str] = (),
) -> Tuple[str, Optional[str], str, str]:
    """Return (chat_url, responses_url, dialect, resolved_model) using safe parsed URL components."""
    def request_model(value: str) -> str:
        return _bounded_display(scrub_known_secrets(value, known_secrets), 128)

    parsed = validate_url(base_url)
    base_path = (parsed.path or "").rstrip("/")
    path_low = base_path.lower()

    is_ollama_hint = (
        path_low.endswith("/api/chat")
        or path_low.endswith("/api")
        or (parsed.port == 11434 and not path_low.endswith("/v1") and not path_low.endswith("/chat/completions"))
    )

    if path_low.endswith(("/chat/completions", "/responses", "/v1/messages")):
        suffix = next(s for s in ("/chat/completions", "/responses", "/messages") if path_low.endswith(s))
        prefix = base_path[:-len(suffix)]
        ol_prefix = prefix[:-3] if prefix.lower().endswith("/v1") else prefix
        chat_url = _build_url(parsed, base_path if suffix == "/chat/completions" else f"{prefix}/chat/completions")
        responses_url: Optional[str] = _build_url(parsed, f"{prefix}/responses")
        models_url = _build_url(parsed, f"{prefix}/models")
        tags_url = _build_url(parsed, f"{ol_prefix}/api/tags")
        dialect = "openai-chat"
    elif path_low.endswith("/api/chat"):
        ol_prefix = base_path[: -len("/api/chat")]
        chat_url = _build_url(parsed, base_path)
        responses_url = None
        models_url = _build_url(parsed, f"{ol_prefix}/v1/models")
        tags_url = _build_url(parsed, f"{ol_prefix}/api/tags")
        dialect = "ollama-ndjson"
    elif is_ollama_hint:
        ol_prefix = base_path[: -len("/api")] if path_low.endswith("/api") else base_path
        chat_url = _build_url(parsed, f"{ol_prefix}/api/chat")
        responses_url = None
        models_url = _build_url(parsed, f"{ol_prefix}/v1/models")
        tags_url = _build_url(parsed, f"{ol_prefix}/api/tags")
        dialect = "ollama-ndjson"
    elif path_low.endswith("/v1"):
        ol_prefix = base_path[: -len("/v1")]
        chat_url = _build_url(parsed, f"{base_path}/chat/completions")
        responses_url = _build_url(parsed, f"{base_path}/responses")
        models_url = _build_url(parsed, f"{base_path}/models")
        tags_url = _build_url(parsed, f"{ol_prefix}/api/tags")
        dialect = "openai-chat"
    else:
        ol_prefix = base_path
        chat_url = _build_url(parsed, f"{base_path}/v1/chat/completions")
        responses_url = _build_url(parsed, f"{base_path}/v1/responses")
        models_url = _build_url(parsed, f"{base_path}/v1/models")
        tags_url = _build_url(parsed, f"{base_path}/api/tags")
        dialect = "openai-chat"

    if model and model.strip():
        return chat_url, responses_url, dialect, request_model(model.strip())

    st_models = 0
    st_tags = 0

    if dialect != "ollama-ndjson":
        st_models, obj = _get_json(models_url, headers, min(timeout, 15.0))
        if st_models == 200 and isinstance(obj, dict) and isinstance(obj.get("data"), list):
            ids = [str(item["id"]) for item in obj["data"] if isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"]]
            picked = _pick_preferred_model(ids)
            if picked:
                return chat_url, responses_url, dialect, request_model(picked)

    st_tags, obj_ol = _get_json(tags_url, headers, min(timeout, 15.0))
    if st_tags == 200 and isinstance(obj_ol, dict) and isinstance(obj_ol.get("models"), list):
        ids = [str(item["name"]) for item in obj_ol["models"] if isinstance(item, dict) and isinstance(item.get("name"), str) and item["name"]]
        picked = _pick_preferred_model(ids)
        if picked:
            return _build_url(parsed, f"{ol_prefix}/api/chat"), None, "ollama-ndjson", request_model(picked)

    auth_hint = " and --api-key <KEY>" if (st_models in (401, 403) or st_tags in (401, 403)) else ""
    message = (
        f"Could not auto-discover model from {sanitize_url_for_error(models_url)} (HTTP {st_models}) "
        f"or {sanitize_url_for_error(tags_url)} (HTTP {st_tags}); specify --model <MODEL_ID>{auth_hint}."
    )
    secrets = [*known_secrets, *extract_url_secret_values(base_url),
               *extract_header_secret_values(headers, min_length=1)]
    raise RecorderError(scrub_report_text(message, secrets))
