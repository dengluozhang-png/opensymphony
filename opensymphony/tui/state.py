"""Pure state store, event reducer, and terminal escape/markup sanitization for M2 TUI."""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field
from typing import Any

MAX_TIMELINE_EVENTS = 1000
MAX_TOOL_EVENTS = 200
MAX_TRACK_CHARS = 256 * 1024

# 7-bit & 8-bit string sequences (OSC/DCS/SOS/PM/APC), terminated by BEL/ST or unclosed to EOS.
_STRING_SEQ_RE = re.compile(
    r"(?:\x1b[\]PX^_]|[\x90\x98\x9d\x9e\x9f])(?:[^\x07\x1b\x9c]|\x1b(?!\\))*(?:\x07|\x1b\\|\x9c|$)"
)
# 7-bit & 8-bit CSI sequences.
_CSI_SEQ_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
# Remaining 2-character ESC sequences.
_ESC_2CHAR_RE = re.compile(r"\x1b[@-Z\\-_]")
# C0 (incl. \r, excl. \n and \t), DEL, and C1 control bytes.
_CTRL_CHAR_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
# BiDi overrides/isolates & zero-width spoofing characters (Trojan Source defense).
_BIDI_ZW_RE = re.compile(r"[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
# Backslash runs immediately preceding '[' (prevents `\[bold]` -> `\\[bold]` Rich bypass).
_BS_BRACKET_RE = re.compile(r"(\\*)(\[)")

_TERMINAL_APPROVAL_STATUSES = frozenset(
    {"allowed_once", "allowed_run_scope", "denied", "expired", "cancelled"}
)


def sanitize_terminal_text(text: Any) -> str:
    """Strip 7/8-bit ANSI/C1/DCS/OSC/APC/PM/SOS escapes, CR, BiDi, and zero-width chars."""
    s = str(text)
    s = _STRING_SEQ_RE.sub("", s)
    s = _CSI_SEQ_RE.sub("", s)
    s = _ESC_2CHAR_RE.sub("", s)
    s = _CTRL_CHAR_RE.sub("", s)
    return _BIDI_ZW_RE.sub("", s)


def escape_rich_text(text: Any) -> str:
    """Sanitize terminal escapes AND safely escape Rich markup brackets (no backslash bypass)."""
    cleaned = sanitize_terminal_text(text)
    return _BS_BRACKET_RE.sub(lambda m: m.group(1) + m.group(1) + r"\[", cleaned)


@dataclass
class WorkerTrack:
    worker_id: str
    role: str = "worker"
    trust_zone: str = "privileged"
    provider: str = ""
    model: str = ""
    status: str = "running"
    tainted: bool = False
    prefix_hash: str = ""
    chunks: list[str] = field(default_factory=list)
    _total_chars: int = 0
    tool_events: deque[str] = field(default_factory=lambda: deque(maxlen=MAX_TOOL_EVENTS))

    def append_text(self, text: str) -> None:
        if not text:
            return
        if len(text) >= MAX_TRACK_CHARS:
            self.chunks.clear()
            tail = text[-MAX_TRACK_CHARS:]
            self.chunks.append(tail)
            self._total_chars = len(tail)
            return
        self.chunks.append(text)
        self._total_chars += len(text)
        while self._total_chars > MAX_TRACK_CHARS and self.chunks:
            dropped = self.chunks.pop(0)
            self._total_chars -= len(dropped)

    @property
    def text(self) -> str:
        return "".join(self.chunks)


@dataclass
class TUIState:
    """Pure, framework-independent state driven exclusively by M1 /v1 REST + ordered SSE."""

    sessions: list[dict[str, Any]] = field(default_factory=list)
    active_session_id: str = ""
    active_session: dict[str, Any] = field(default_factory=dict)
    history_messages: list[dict[str, Any]] = field(default_factory=list)
    active_run_id: str = ""
    active_run_status: str = "idle"
    active_run_mode: str = "plan"
    run_tainted: bool = False
    taint_ids: list[str] = field(default_factory=list)
    last_event_id: int = 0
    tracks: dict[str, WorkerTrack] = field(default_factory=dict)
    timeline: deque[tuple[str, str]] = field(
        default_factory=lambda: deque(maxlen=MAX_TIMELINE_EVENTS)
    )
    pending_approvals: dict[str, dict[str, Any]] = field(default_factory=dict)
    telemetry: dict[str, Any] = field(default_factory=dict)
    provider_status: dict[str, dict[str, Any]] = field(default_factory=dict)
    honest_boundaries: list[str] = field(default_factory=list)
    status_line: str = "Ready"

    def reset_for_run(self, run_id: str = "", mode: str = "plan") -> None:
        self.active_run_id = run_id
        self.active_run_status = "running" if run_id else "idle"
        self.active_run_mode = mode
        self.last_event_id = 0
        self.tracks.clear()
        self.timeline.clear()
        self.pending_approvals.clear()
        self.telemetry = {}

    def apply_event(self, ev: dict[str, Any]) -> bool:
        """Apply a committed M1 SSE envelope in strict seq order.

        Returns ``False`` if the event is malformed or already applied (duplicate seq).
        """
        seq = ev.get("seq")
        if isinstance(seq, int):
            if seq <= self.last_event_id:
                return False
            self.last_event_id = seq

        etype = sanitize_terminal_text(ev.get("type", ""))
        wid = sanitize_terminal_text(ev.get("worker_id", "") or "system")
        payload = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}

        if etype == "run.started":
            self.active_run_status = "running"
            self.active_run_mode = sanitize_terminal_text(payload.get("mode", self.active_run_mode))
            if payload.get("tainted"):
                self.run_tainted = True
            entry_role = sanitize_terminal_text(payload.get("entry_role", ""))
            self.timeline.append(
                ("run", f"Run started (mode={self.active_run_mode}, role={entry_role})")
            )
            return True

        if etype == "run.mode_downgraded":
            self.active_run_mode = sanitize_terminal_text(payload.get("mode", "plan"))
            self.timeline.append(("warn", f"Mode downgraded -> {self.active_run_mode}"))
            return True

        if etype == "run.completed":
            self.active_run_status = "completed"
            if payload.get("tainted"):
                self.run_tainted = True
            self.timeline.append(("run", "Run completed"))
            return True

        if etype == "run.failed":
            self.active_run_status = "failed"
            err = sanitize_terminal_text(payload.get("error", ""))
            self.timeline.append(("err", f"Run failed: {err}"))
            return True

        if etype == "run.cancelled":
            self.active_run_status = "cancelled"
            self.pending_approvals.clear()
            self.timeline.append(("warn", "Run cancelled"))
            return True

        if etype == "worker.started":
            track = WorkerTrack(
                worker_id=wid,
                role=sanitize_terminal_text(payload.get("role", "worker")),
                trust_zone=sanitize_terminal_text(payload.get("trust_zone", "privileged")),
                provider=sanitize_terminal_text(payload.get("provider", "")),
                model=sanitize_terminal_text(payload.get("model", "")),
                status="running",
                prefix_hash=sanitize_terminal_text(payload.get("prefix_hash", "")),
            )
            self.tracks[wid] = track
            self.timeline.append(
                (
                    "worker",
                    f"[{track.role}:{wid}] started ({track.provider}/{track.model} prefix={track.prefix_hash[:8]})",
                )
            )
            return True

        if etype == "worker.delta":
            track = self.tracks.setdefault(wid, WorkerTrack(worker_id=wid))
            text = sanitize_terminal_text(payload.get("text", ""))
            if text:
                track.append_text(text)
                self.timeline.append(("delta", f"[{track.role}:{wid}] {text}"))
            return True

        if etype == "worker.message_completed":
            track = self.tracks.setdefault(wid, WorkerTrack(worker_id=wid))
            track.status = "completed"
            tids = payload.get("taint_ids") or []
            if tids:
                track.tainted = True
                self.run_tainted = True
                self._merge_taints(tids)
            if not track.chunks and payload.get("text"):
                track.append_text(sanitize_terminal_text(payload["text"]))
            self.timeline.append(("worker", f"[{track.role}:{wid}] completed"))
            return True

        if etype == "worker.cancelled":
            track = self.tracks.setdefault(wid, WorkerTrack(worker_id=wid))
            track.status = "cancelled"
            self.timeline.append(("warn", f"[{track.role}:{wid}] cancelled"))
            return True

        if etype == "tool.started":
            track = self.tracks.setdefault(wid, WorkerTrack(worker_id=wid))
            line = f"-> {sanitize_terminal_text(payload.get('tool_name', ''))}"
            track.tool_events.append(line)
            self.timeline.append(("tool", f"[{track.role}:{wid}] {line}"))
            return True

        if etype == "tool.finished":
            track = self.tracks.setdefault(wid, WorkerTrack(worker_id=wid))
            tname = sanitize_terminal_text(payload.get("tool_name", ""))
            st = sanitize_terminal_text(payload.get("status", ""))
            is_t = bool(payload.get("tainted"))
            if is_t:
                track.tainted = True
                self.run_tainted = True
            line = f"<- {tname} ({st}{', TAINTED' if is_t else ''})"
            track.tool_events.append(line)
            self.timeline.append(("tool", f"[{track.role}:{wid}] {line}"))
            return True

        if etype in ("taint.created", "taint.propagated"):
            self.run_tainted = True
            if payload.get("taint_id"):
                self._merge_taints([sanitize_terminal_text(payload["taint_id"])])
            if payload.get("taint_ids"):
                self._merge_taints([sanitize_terminal_text(x) for x in payload["taint_ids"]])
            if payload.get("run_taint_ids"):
                self._merge_taints([sanitize_terminal_text(x) for x in payload["run_taint_ids"]])
            self.timeline.append(("taint", f"Taint updated ({len(self.taint_ids)} refs)"))
            return True

        if etype == "gate.blocked":
            tool_name = sanitize_terminal_text(payload.get("tool_name", ""))
            decision = sanitize_terminal_text(payload.get("decision", ""))
            reason = sanitize_terminal_text(payload.get("reason", ""))
            self.timeline.append(("err", f"Gate blocked {tool_name}: {decision} ({reason})"))
            return True

        if etype == "approval.required":
            aid = sanitize_terminal_text(payload.get("approval_id", ""))
            if aid:
                self.pending_approvals[aid] = dict(payload)
            if wid in self.tracks:
                self.tracks[wid].status = "waiting_approval"
            self.timeline.append(
                (
                    "approval",
                    (
                        f"Approval required [{aid[:8]}]: tool={sanitize_terminal_text(payload.get('tool_name', ''))} "
                        f"risk={sanitize_terminal_text(payload.get('risk_level', ''))} "
                        f"tainted={bool(payload.get('tainted'))}"
                    ),
                )
            )
            return True

        if etype == "approval.resolved":
            aid = sanitize_terminal_text(payload.get("approval_id", ""))
            st = sanitize_terminal_text(payload.get("status", ""))
            if st in _TERMINAL_APPROVAL_STATUSES:
                self.pending_approvals.pop(aid, None)
                if wid in self.tracks and self.tracks[wid].status == "waiting_approval":
                    self.tracks[wid].status = "running"
            elif aid in self.pending_approvals:
                self.pending_approvals[aid]["status"] = st
            self.timeline.append(("approval", f"Approval {aid[:8]} -> {st}"))
            return True

        if etype == "judge.verdict":
            aid = sanitize_terminal_text(payload.get("approval_id", ""))
            verdict = sanitize_terminal_text(payload.get("verdict", ""))
            next_st = sanitize_terminal_text(payload.get("next_status", "shield_reviewed"))
            judge_role = sanitize_terminal_text(payload.get("judge_role", "shield"))
            if next_st in _TERMINAL_APPROVAL_STATUSES:
                self.pending_approvals.pop(aid, None)
                if wid in self.tracks and self.tracks[wid].status == "waiting_approval":
                    self.tracks[wid].status = "running"
            elif aid in self.pending_approvals:
                self.pending_approvals[aid]["shield_verdict"] = verdict
                self.pending_approvals[aid]["shield_findings"] = payload.get("findings") or []
                self.pending_approvals[aid]["status"] = next_st
            self.timeline.append(("judge", f"Judge ({judge_role}) -> {verdict} ({next_st})"))
            return True

        if etype == "run.method_cards_resolved":
            resolved = [sanitize_terminal_text(x) for x in (payload.get("resolved") or [])]
            missing = [sanitize_terminal_text(x) for x in (payload.get("missing") or [])]
            self.timeline.append(
                ("run", f"Method cards resolved={resolved} missing={missing}")
            )
            return True

        if etype == "run.soft_lint":
            findings = payload.get("findings") or []
            count = len(findings) if isinstance(findings, list) else 0
            self.timeline.append(("warn", f"Soft lint reported {count} finding(s)"))
            return True

        return True

    def _merge_taints(self, tids: list[Any]) -> None:
        existing = set(self.taint_ids)
        for tid in tids:
            s = sanitize_terminal_text(tid)
            if s and s not in existing:
                existing.add(s)
                self.taint_ids.append(s)

    def format_telemetry_summary(self) -> str:
        known_cost = float(self.telemetry.get("known_cost_usd") or 0.0)
        unpriced = int(self.telemetry.get("unpriced_calls") or 0)
        total_prompt = 0
        total_cached = 0
        for row in self.telemetry.get("llm_by_role_model") or []:
            total_prompt += int(row.get("prompt_tokens") or 0)
            total_cached += int(row.get("cached_tokens") or 0)
        hit_pct = (total_cached / total_prompt * 100.0) if total_prompt > 0 else 0.0
        cost_part = f"${known_cost:.4f}" + (f" (+{unpriced} unpriced)" if unpriced else "")
        return f"{cost_part} | cache {hit_pct:.0f}%"


__all__ = [
    "MAX_TIMELINE_EVENTS",
    "MAX_TOOL_EVENTS",
    "MAX_TRACK_CHARS",
    "TUIState",
    "WorkerTrack",
    "escape_rich_text",
    "sanitize_terminal_text",
]
