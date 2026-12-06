"""inferdiff doctor: streaming contract canaries for local engines and API relays."""

from __future__ import annotations

import http.client  # Retained on inferdiff.canary for test monkeypatching.

from ..recorder import record_stream
from .discovery import (
    _build_url,
    _http_get_json,
    resolve_api_key,
    resolve_endpoints_and_model,
    select_doctor_probes,
)
from .models import (
    C6_TARGET_TEXT,
    C6_TRAILING_EMOJI,
    C9_MAX_TOKENS,
    C10_MAX_OUTPUT_TOKENS,
    PROBE_CATALOG,
    PROFILE_PROBES,
    DoctorReport,
    ProbeResult,
)
from .probes_contracts import _run_c1
from .runner import compute_wire_grade, render_doctor_terminal, run_doctor
from .wire import _iter_frame_json_objects

__all__ = [
    "http",
    "record_stream",
    "PROFILE_PROBES",
    "PROBE_CATALOG",
    "C6_TARGET_TEXT",
    "C6_TRAILING_EMOJI",
    "C9_MAX_TOKENS",
    "C10_MAX_OUTPUT_TOKENS",
    "ProbeResult",
    "DoctorReport",
    "resolve_api_key",
    "select_doctor_probes",
    "resolve_endpoints_and_model",
    "compute_wire_grade",
    "run_doctor",
    "render_doctor_terminal",
    "_build_url",
    "_http_get_json",
    "_iter_frame_json_objects",
    "_run_c1",
]
