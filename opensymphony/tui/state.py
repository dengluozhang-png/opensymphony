"""Pure state store, event reducer, and terminal escape/markup sanitization for M2 TUI."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

# Strip ANSI CSI / OSC / single-char ESC sequences so untrusted output cannot spoof or hijack TUI.
_ANSI_ESC_RE = re.compile(
    r"\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-?]*[ -/]*[@-~]|[@-Z\\-_])"
)
_CTRL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sanitize_terminal_text(text: Any) -> str:
    """Strip ANSI escape sequences and non-printable control characters (keep \\n and \\t)."""
    s = str(text)
    s = _ANSI_ESC_RE.sub("", s)
    return _CTRL_CHAR_RE.sub("", s)


def escape_rich_text(text: Any) -> str:
    """Sanitize terminal escapes AND escape Rich markup brackets to prevent UI spoofing."""
    cleaned = sanitize_terminal_text(text)
    # Escape '[' matching Rich's markup syntax even when Rich is optional.
    return cleaned.replace("[", r"\[")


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
    tool_events: list[str] = field(default_factory=list)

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
    timeline: list[tuple[str, str]] = field(default_factory=list)  # (tag, sanitized_line)
    pending_approvals: dict[str, dict[str, Any]] = field(default_factory=dict)
    telemetry: dict[str, Any] = field(default_factory=dict)
    provider_status: dict[str, dict[str, Any]] = field(default_factory=dict)
    honest_boundaries: list[str] = field(default_factory=list)
    status_line: str = "Ready"

    def reset_for_run(self, run_id: str, mode: str) -> None:
        self.active_run_id = run_id
        self.active_run_status = "running"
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

        etype = str(ev.get("type", ""))
        wid = str(ev.get("worker_id", "") or "system")
        payload = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}

        if etype == "run.started":
            self.active_run_status = "running"
            self.active_run_mode = str(payload.get("mode", self.active_run_mode))
            if payload.get("tainted"):
                self.run_tainted = True
            self.timeline.append(
                ("run", f"Run started (mode={self.active_run_mode}, role={payload.get('entry_role', '')})")
            )
            return True

        if etype == "run.mode_downgraded":
            self.active_run_mode = str(payload.get("mode", "plan"))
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
            self.tracks[wid] = WorkerTrack(
                worker_id=wid,
                role=str(payload.get("role", "worker")),
                trust_zone=str(payload.get("trust_zone", "privileged")),
                provider=str(payload.get("provider", "")),
                model=str(payload.get("model", "")),
                status="running",
                prefix_hash=str(payload.get("prefix_hash", "")),
            )
            t = self.tracks[wid]
            self.timeline.append(
                ("worker", f"[{t.role}:{wid}] started ({t.provider}/{t.model} prefix={t.prefix_hash[:8]})")
            )
            return True

        if etype == "worker.delta":
            track = self.tracks.setdefault(wid, WorkerTrack(worker_id=wid))
            text = sanitize_terminal_text(payload.get("text", ""))
            if text:
                track.chunks.append(text)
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
                track.chunks.append(sanitize_terminal_text(payload["text"]))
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
                self._merge_taints([str(payload["taint_id"])])
            if payload.get("taint_ids"):
                self._merge_taints([str(x) for x in payload["taint_ids"]])
            if payload.get("run_taint_ids"):
                self._merge_taints([str(x) for x in payload["run_taint_ids"]])
            self.timeline.append(("taint", f"Taint updated ({len(self.taint_ids)} refs)"))
            return True

        if etype == "gate.blocked":
            tool_name = sanitize_terminal_text(payload.get("tool_name", ""))
            decision = sanitize_terminal_text(payload.get("decision", ""))
            reason = sanitize_terminal_text(payload.get("reason", ""))
            self.timeline.append(("err", f"Gate blocked {tool_name}: {decision} ({reason})"))
            return True

        if etype == "approval.required":
            aid = str(payload.get("approval_id", ""))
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
            aid = str(payload.get("approval_id", ""))
            st = sanitize_terminal_text(payload.get("status", ""))
            if st in ("allowed_once", "allowed_run_scope", "denied", "expired", "cancelled"):
                self.pending_approvals.pop(aid, None)
                if wid in self.tracks and self.tracks[wid].status == "waiting_approval":
                    self.tracks[wid].status = "running"
            elif aid in self.pending_approvals:
                self.pending_approvals[aid]["status"] = st
            self.timeline.append(("approval", f"Approval {aid[:8]} -> {st}"))
            return True

        if etype == "judge.verdict":
            aid = str(payload.get("approval_id", ""))
            verdict = sanitize_terminal_text(payload.get("verdict", ""))
            if aid in self.pending_approvals:
                self.pending_approvals[aid]["shield_verdict"] = verdict
                self.pending_approvals[aid]["shield_findings"] = payload.get("findings") or []
                self.pending_approvals[aid]["status"] = str(payload.get("next_status", "shield_reviewed"))
            self.timeline.append(("judge", f"Judge ({payload.get('judge_role', 'shield')}) -> {verdict}"))
            return True

        return True

    def _merge_taints(self, tids: list[Any]) -> None:
        existing = set(self.taint_ids)
        for tid in tids:
            s = str(tid)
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
    "TUIState",
    "WorkerTrack",
    "escape_rich_text",
    "sanitize_terminal_text",
]
