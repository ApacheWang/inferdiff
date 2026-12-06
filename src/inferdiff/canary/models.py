"""Data models, probe catalog, and display helpers for inferdiff doctor."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .. import __version__
from ..detectors import Finding
from ..redact import sanitize_url_for_export, scrub_report_text
from ..schema import TraceDocument

PROFILE_PROBES: Dict[str, Tuple[str, ...]] = {
    "quick": ("C1", "C4", "C5", "C6", "C7"),
    "full": ("C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8"),
    "relay": ("C1", "C2", "C4", "C5", "C6", "C7", "C8"),
}

PROBE_CATALOG: Dict[str, Tuple[str, str, str]] = {
    "C1": ("TOOL_CALL_BUDGET_CLIP", "P0", "https://github.com/ggml-org/llama.cpp/issues/30773"),
    "C2": ("REASONING_STARVATION_GUARD", "P0", "https://github.com/ollama/ollama/issues/17274"),
    "C3": ("FIXED_BUDGET_HONOR", "P1", "https://github.com/sgl-project/sglang/pull/53119"),
    "C4": ("STREAM_INCLUDE_USAGE_CONTRACT", "P1", "https://github.com/BerriAI/litellm/issues/16112"),
    "C5": ("INITIAL_ROLE_AND_TOOL_INDEX", "P1", "https://github.com/BerriAI/litellm/issues/24221"),
    "C6": ("UTF8_MULTIBYTE_INTEGRITY", "P0", "https://github.com/vllm-project/vllm/issues/68324"),
    "C7": ("FAKE_STREAMING_BUFFER", "P1", "https://github.com/BerriAI/litellm/issues/5803"),
    "C8": ("SEED_AND_RELAY_DRIFT", "P2", "https://docs.vllm.ai/en/stable/benchmarking/cli/"),
    "C9": ("anthropic_stream_contract", "P0", "https://platform.claude.com/docs/en/build-with-claude/streaming"),
    "C10": ("gemini_stream_contract", "P0", "https://ai.google.dev/api/generate-content"),
}

C6_TARGET_TEXT = "吞吐量Δ=99.8% [🔥🚀🧪🌊]"
C6_TRAILING_EMOJI = "🌊"
C9_MAX_TOKENS = 32
C10_MAX_OUTPUT_TOKENS = 32


def _clean_display(text: Any, secrets_list: Sequence[str] = (), max_chars: int = 180) -> str:
    """Strip terminal control characters and scrub known/pattern secrets before display or JSON export."""
    return _bounded_display(scrub_report_text(str(text), secrets_list), max_chars)


def _bounded_display(text: str, max_chars: int) -> str:
    out: List[str] = []
    for ch in text:
        code = ord(ch)
        if ch in ("\r", "\n", "\u0085", "\u2028", "\u2029"):
            out.append(" ")
        elif code < 32 or code == 127:
            out.append(f"\\x{code:02x}")
        else:
            out.append(ch)
    s = "".join(out).strip()
    if len(s) > max_chars:
        return s[: max_chars - 3] + "..."
    return s


@dataclass
class ProbeResult:
    probe_id: str
    code: str
    severity: str  # "P0" | "P1" | "P2"
    status: str  # "PASS" | "WARN" | "FAIL" | "SKIP" | "ERROR"
    summary: str
    duration_ms: float
    total_frames: int
    tokens_used: Optional[int]
    reference_url: str
    trace_paths: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    traces: List[TraceDocument] = field(default_factory=list)
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "probe_id": self.probe_id,
            "code": self.code,
            "severity": self.severity,
            "status": self.status,
            "summary": self.summary,
            "duration_ms": round(self.duration_ms, 1),
            "total_frames": self.total_frames,
            "tokens_used": self.tokens_used if self.tokens_used is not None else "unknown",
            "reference_url": self.reference_url,
            "trace_paths": self.trace_paths,
            "findings": [
                {
                    "detector_id": f.detector_id,
                    "code": f.code,
                    "severity": f.severity,
                    "frame_seq": f.frame_seq,
                    "message": _clean_display(f.message, max_chars=240),
                }
                for f in self.findings
            ],
            "details": self.details,
        }


@dataclass
class DoctorReport:
    target_url: str
    chat_url: str
    dialect: str
    model: str
    profile: str
    grade: str  # "A+" | "A" | "B" | "C" | "F"
    exit_code: int
    p0_count: int
    warning_count: int
    error_count: int
    total_tokens: Optional[int]
    save_dir: Optional[str]
    results: List[ProbeResult] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": __version__,
            "target_url": sanitize_url_for_export(self.target_url) if self.target_url else "",
            "dialect": self.dialect,
            "model": self.model,
            "profile": self.profile,
            "grade": self.grade,
            "exit_code": self.exit_code,
            "p0_count": self.p0_count,
            "warning_count": self.warning_count,
            "error_count": self.error_count,
            "total_tokens": self.total_tokens if self.total_tokens is not None else "unknown",
            "save_dir": self.save_dir,
            "results": [r.to_dict() for r in self.results],
        }
