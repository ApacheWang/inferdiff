"""Shared canary payload builders and wire-level inspection helpers."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..recorder import NDJSONFramer, SSEFramer
from ..schema import TraceDocument, is_strict_int, strict_json_loads

def _doc_tokens(doc: TraceDocument) -> Optional[int]:
    u = doc.summary.assembled.get("reported_usage") or {}
    pt = u.get("prompt_tokens")
    ct = u.get("completion_tokens")
    if is_strict_int(pt) and is_strict_int(ct):
        return pt + ct
    if is_strict_int(ct):
        return ct
    return None


def _has_inband_error(doc: TraceDocument) -> bool:
    return any((f.norm or {}).get("phase") == "ERROR" or (f.norm or {}).get("inband_error") for f in doc.frames)


def _is_thinking_starved(doc: TraceDocument) -> bool:
    """Return True when reasoning tokens consumed the budget leaving no visible content or tool calls."""
    asm = doc.summary.assembled
    content = (asm.get("content_text") or "").strip()
    tcalls = asm.get("tool_calls") or []
    reas = asm.get("reasoning_text") or ""
    return (not content) and (not tcalls) and (bool(reas) or bool(asm.get("has_unclosed_think")))


def _with_thinking_disabled(body: Dict[str, Any], dialect: str) -> Dict[str, Any]:
    """Return a shallow copy of request body with dialect-appropriate non-thinking override."""
    b = dict(body)
    if dialect == "openai-responses":
        b["reasoning"] = {"effort": "none"}
    elif dialect == "ollama-ndjson":
        b["think"] = False
    else:
        kwargs = dict(b.get("chat_template_kwargs") or {})
        kwargs["enable_thinking"] = False
        b["chat_template_kwargs"] = kwargs
    return b


def _build_chat_body(
    dialect: str,
    model: str,
    messages: List[Dict[str, Any]],
    *,
    max_tokens: int,
    temperature: float = 0.0,
    seed: Optional[int] = None,
    tools: Optional[List[Dict[str, Any]]] = None,
    tool_choice: Any = None,
    parallel_tool_calls: Optional[bool] = None,
    include_usage: bool = False,
    ignore_eos: Optional[bool] = None,
    stop: Optional[List[str]] = None,
) -> Dict[str, Any]:
    if dialect == "ollama-ndjson":
        opts: Dict[str, Any] = {"temperature": temperature, "num_predict": max_tokens}
        if seed is not None:
            opts["seed"] = seed
        if ignore_eos is not None:
            opts["ignore_eos"] = ignore_eos
        if stop is not None:
            opts["stop"] = stop
        body: Dict[str, Any] = {"model": model, "stream": True, "messages": messages, "options": opts}
        if tools is not None:
            body["tools"] = tools
        return body

    body = {
        "model": model,
        "stream": True,
        "messages": messages,
        "max_tokens": max_tokens,
        "temperature": temperature,
    }
    if seed is not None:
        body["seed"] = seed
    if tools is not None:
        body["tools"] = tools
    if tool_choice is not None:
        body["tool_choice"] = tool_choice
    if parallel_tool_calls is not None:
        body["parallel_tool_calls"] = parallel_tool_calls
    if include_usage:
        body["stream_options"] = {"include_usage": True}
    if ignore_eos is not None:
        body["ignore_eos"] = ignore_eos
    if stop is not None:
        body["stop"] = stop
    return body


def _c4_large_tool_schema() -> List[Dict[str, Any]]:
    """Standard multi-field function schema (~450-550 tokens) to detect tool-token omission in C4."""
    props: Dict[str, Any] = {}
    for idx in range(1, 13):
        props[f"cluster_storage_policy_field_{idx:02d}"] = {
            "type": "string",
            "description": (
                f"Deterministic configuration selector #{idx:02d} controlling tiered KV-cache placement, "
                "alignment granularity, eviction watermark threshold, and synchronous flush verification."
            ),
        }
    return [
        {
            "type": "function",
            "function": {
                "name": "configure_tiered_kv_storage_cluster",
                "description": (
                    "Validate and configure distributed KV-cache offloading policy across DRAM L1, "
                    "local NVMe O_DIRECT L2, and shared storage tiers with strict quota telemetry."
                ),
                "parameters": {
                    "type": "object",
                    "properties": props,
                    "required": ["cluster_storage_policy_field_01"],
                },
            },
        }
    ]


def _iter_frame_json_objects(doc: TraceDocument) -> List[Dict[str, Any]]:
    objs: List[Dict[str, Any]] = []
    for f in doc.frames:
        raw = f.raw_wire
        if not raw:
            continue
        is_ndjson = doc.header.dialect == "ollama-ndjson" or raw.lstrip().startswith("{")
        framer = NDJSONFramer() if is_ndjson else SSEFramer()
        raw_bytes = raw.encode("utf-8", errors="surrogatepass")
        chunks = [*framer.feed(raw_bytes, 0), *framer.finish(0)]
        for chunk in chunks:
            s = chunk.payload_text.strip()
            if not s or s == "[DONE]" or not s.startswith("{"):
                continue
            try:
                obj = strict_json_loads(s)
            except Exception:
                continue
            if isinstance(obj, dict):
                objs.append(obj)
    return objs


def _extract_wire_metadata(doc: TraceDocument) -> Tuple[Optional[str], Optional[str], Optional[int], bool]:
    """Return (model, system_fingerprint, total_tokens, has_empty_choices_usage_tail)."""
    rep_model: Optional[str] = None
    rep_fp: Optional[str] = None
    rep_total: Optional[int] = None
    has_empty_choices_usage = False
    for obj in _iter_frame_json_objects(doc):
        if isinstance(obj.get("model"), str) and obj["model"]:
            rep_model = obj["model"]
        if isinstance(obj.get("system_fingerprint"), str) and obj["system_fingerprint"]:
            rep_fp = obj["system_fingerprint"]
        u = obj.get("usage")
        if isinstance(u, dict):
            if is_strict_int(u.get("total_tokens")):
                rep_total = u["total_tokens"]
            choices = obj.get("choices")
            if isinstance(choices, list) and len(choices) == 0:
                if is_strict_int(u.get("prompt_tokens")) and is_strict_int(u.get("completion_tokens")):
                    has_empty_choices_usage = True
    return rep_model, rep_fp, rep_total, has_empty_choices_usage


def _inspect_raw_c5_wire(doc: TraceDocument) -> Tuple[bool, List[Any], bool]:
    """Inspect raw wire frames BEFORE dialect fallback normalization.

    Returns (has_initial_role, raw_explicit_indices_seen, any_omitted_index).
    """
    has_role = doc.header.dialect == "ollama-ndjson"
    saw_first_choice = False
    raw_indices: List[Any] = []
    any_omitted = False

    for obj in _iter_frame_json_objects(doc):
        choices = obj.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            continue
        delta = choices[0].get("delta")
        if not isinstance(delta, dict):
            continue
        if not saw_first_choice:
            if delta.get("role") == "assistant":
                has_role = True
                saw_first_choice = True
            elif delta.get("content") or delta.get("tool_calls") or delta.get("reasoning_content"):
                saw_first_choice = True
        tcalls = delta.get("tool_calls")
        if isinstance(tcalls, list):
            for tc in tcalls:
                if not isinstance(tc, dict):
                    continue
                if "index" not in tc or tc["index"] is None:
                    any_omitted = True
                else:
                    raw_indices.append(tc["index"])
    return has_role, raw_indices, any_omitted


def _save_path(save_dir: Optional[Path], name: str) -> Optional[Path]:
    return (save_dir / name) if save_dir is not None else None
