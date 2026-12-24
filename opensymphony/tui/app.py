"""OpenSymphony M2 multi-track Textual TUI (consumes M1 /v1 REST + ordered SSE strictly)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from typing import Any, ClassVar

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.css.query import NoMatches
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    Footer,
    Input,
    Label,
    ListItem,
    ListView,
    RichLog,
    Static,
    TabbedContent,
    TabPane,
)

from .client import APIClientError, SymphonyAPIClient
from .state import TUIState, escape_rich_text, sanitize_terminal_text

_TRACK_STYLE: dict[str, str] = {
    "run": "bold #58a6ff",
    "worker": "#7ee787",
    "delta": "#e6edf3",
    "tool": "#79c0ff",
    "taint": "bold #ff7b72",
    "approval": "bold #ffa657",
    "judge": "#d2a8ff",
    "warn": "#e3b341",
    "err": "bold #f85149",
}

_TERMINAL_DECISIONS = frozenset({"allow_once", "allow_for_run_scope", "deny"})


class ApprovalScreen(ModalScreen[dict[str, Any] | None]):
    """Modal HITL approval dialog displaying sanitized diff_preview, taint_chain, and Shield verdict."""

    ALLOW_COOLDOWN_S: ClassVar[float] = 0.5
    BINDINGS: ClassVar[list[Binding]] = [
        Binding("ctrl+y", "allow_once", "Allow once"),
        Binding("s", "escalate", "Escalate to Shield"),
        Binding("n", "deny", "Deny"),
        Binding("escape", "cancel", "Close"),
    ]

    def __init__(self, approval: dict[str, Any]) -> None:
        super().__init__()
        self._approval = dict(approval)
        self._opened_at = time.monotonic()
        self._require_shield = bool(self._approval.get("require_shield_approve"))
        self._shield_verdict = sanitize_terminal_text(
            self._approval.get("shield_verdict", "") or ""
        )
        self._ap_status = sanitize_terminal_text(
            self._approval.get("status", "pending") or "pending"
        )
        self._allow_blocked = self._ap_status == "shield_running" or (
            self._require_shield and self._shield_verdict != "approve"
        )
        self._shield_disabled = self._ap_status in ("shield_running", "shield_reviewed")
        tool_name = sanitize_terminal_text(self._approval.get("tool_name", "") or "")
        risk = sanitize_terminal_text(self._approval.get("risk_level", "") or "")
        side_effect = sanitize_terminal_text(self._approval.get("side_effect", "") or "")
        self._can_scope = (
            risk == "P1"
            and not self._require_shield
            and tool_name != "web_fetch"
            and (not side_effect or side_effect == "local_write")
            and self._ap_status != "shield_running"
        )

    def compose(self) -> ComposeResult:
        ap = self._approval
        tool_name = sanitize_terminal_text(ap.get("tool_name", "") or "")
        risk = sanitize_terminal_text(ap.get("risk_level", "") or "")
        tainted = bool(ap.get("tainted"))
        taint_chain = sanitize_terminal_text(
            ap.get("taint_chain") or ap.get("taint_ids") or []
        )
        digest = sanitize_terminal_text(str(ap.get("action_digest", ""))[:16])
        verdict = self._shield_verdict or "none"
        findings = sanitize_terminal_text(
            json.dumps(ap.get("shield_findings") or [], ensure_ascii=False)
        )
        diff_raw = ap.get("diff_preview", "")

        with Vertical(id="approval-dialog"):
            yield Label(
                f"APPROVAL REQUIRED — {tool_name} ({risk})",
                id="approval-title",
                markup=False,
            )
            yield Static(
                f"status={self._ap_status}  digest={digest}…  tainted={tainted}  taints={taint_chain}\n"
                f"require_shield={self._require_shield}  shield_verdict={verdict}  findings={findings}",
                id="approval-meta",
                markup=False,
            )
            log = RichLog(id="approval-diff", markup=False, wrap=True, max_lines=2000)
            log.write(sanitize_terminal_text(diff_raw))
            yield log
            if self._can_scope:
                yield Input(
                    placeholder="Explicit scope_paths CSV (e.g. src/api/,docs/guide.md) for Run Scope",
                    id="scope-input",
                )
            yield Static("", id="approval-error", markup=False)
            with Horizontal(id="approval-actions"):
                yield Button(
                    "Allow Once [ctrl+y]",
                    id="btn-allow",
                    variant="success",
                    disabled=self._allow_blocked,
                )
                if self._can_scope:
                    yield Button("Run Scope", id="btn-scope", variant="primary")
                yield Button(
                    "Escalate Shield [s]",
                    id="btn-shield",
                    variant="warning",
                    disabled=self._shield_disabled,
                )
                yield Button("Deny [n]", id="btn-deny", variant="error")

    def on_mount(self) -> None:
        self._opened_at = time.monotonic()
        self.query_one("#btn-deny", Button).focus()
        if self._allow_blocked:
            reason = (
                "Shield review is currently running; Allow Once is disabled."
                if self._ap_status == "shield_running"
                else "Shield approval is required before allowing this action."
            )
            self._set_error(reason)

    def _set_error(self, msg: str) -> None:
        self.query_one("#approval-error", Static).update(sanitize_terminal_text(msg))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id
        if bid == "btn-allow":
            self.action_allow_once()
        elif bid == "btn-shield":
            self.action_escalate()
        elif bid == "btn-scope":
            if not self._can_scope:
                self._set_error("Run Scope is not permitted for this approval.")
                return
            scope_in = self.query("#scope-input")
            inp = scope_in.first() if scope_in else None
            raw = inp.value if isinstance(inp, Input) else ""
            scopes = [s.strip() for s in raw.split(",") if s.strip()]
            if not scopes:
                self._set_error(
                    "Enter at least one explicit scope path (e.g. src/api/,docs/guide.md)."
                )
                if isinstance(inp, Input):
                    inp.focus()
                return
            self.dismiss({"decision": "allow_for_run_scope", "scope_paths": scopes})
        else:
            self.action_deny()

    def action_allow_once(self) -> None:
        if self._allow_blocked:
            reason = (
                "Shield review is currently running; cannot allow yet."
                if self._ap_status == "shield_running"
                else "Shield approval is required before allowing this action."
            )
            self._set_error(reason)
            return
        elapsed = time.monotonic() - self._opened_at
        if elapsed < self.ALLOW_COOLDOWN_S:
            remaining = self.ALLOW_COOLDOWN_S - elapsed
            self._set_error(f"Review before approving ({remaining:.2f}s cooldown remaining).")
            return
        self.dismiss({"decision": "allow_once"})

    def action_escalate(self) -> None:
        if self._shield_disabled:
            self._set_error(f"Cannot escalate while status={self._ap_status}.")
            return
        self.dismiss({"decision": "escalate_to_shield"})

    def action_deny(self) -> None:
        self.dismiss({"decision": "deny"})

    def action_cancel(self) -> None:
        self.dismiss(None)


class HandoffCleanScreen(ModalScreen[str | None]):
    """Human-only clean session fork dialog (preserves workspace_trust and tainted_artifacts)."""

    BINDINGS: ClassVar[list[Binding]] = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, workspace_trust: str) -> None:
        super().__init__()
        self._trust = sanitize_terminal_text(workspace_trust)

    def compose(self) -> ComposeResult:
        with Vertical(id="handoff-dialog"):
            yield Label(
                "CLEAN HANDOFF (New Session Fork)",
                id="handoff-title",
                markup=False,
            )
            yield Static(
                f"Creates a NEW session inheriting workspace_trust={self._trust}.\n"
                "Does NOT clear parent taint or delete disk tainted_artifacts.",
                id="handoff-warning",
                markup=False,
            )
            yield Input(
                placeholder="Enter reviewed clean prompt (<= 16 KiB)…",
                id="handoff-input",
            )
            with Horizontal(id="handoff-actions"):
                yield Button("Cancel", id="btn-handoff-cancel")
                yield Button("Fork Clean Session", id="btn-handoff-ok", variant="warning")

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "handoff-input":
            val = event.value.strip()
            self.dismiss(val or None)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-handoff-ok":
            val = self.query_one("#handoff-input", Input).value.strip()
            self.dismiss(val or None)
        else:
            self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)


class SymphonyTUI(App[None]):
    """OpenCode-inspired multi-track terminal UI backed by M1 /v1 REST + ordered SSE."""

    CSS_PATH = "app.tcss"
    TITLE = "OpenSymphony"
    BINDINGS: ClassVar[list[Binding]] = [
        Binding("ctrl+m", "toggle_mode", "Plan/Build"),
        Binding("ctrl+x", "cancel_run", "Cancel Run"),
        Binding("ctrl+a", "open_approval", "Approvals"),
        Binding("ctrl+h", "open_handoff", "Clean Handoff"),
        Binding("ctrl+n", "new_session", "New Session"),
        Binding("ctrl+q", "quit", "Quit"),
    ]

    def __init__(
        self,
        client: SymphonyAPIClient,
        *,
        workspace_root: str,
        initial_mode: str = "plan",
        auto_open_approvals: bool = True,
    ) -> None:
        super().__init__()
        self.client = client
        self.workspace_root = workspace_root
        self.initial_mode = initial_mode
        self.auto_open_approvals = auto_open_approvals
        self.state = TUIState()
        self._sse_task: asyncio.Task[None] | None = None
        self._worker_panes: set[str] = set()
        self._worker_dom_ids: dict[str, str] = {}
        self._approval_modal_open = False
        self._inflight_approvals: set[str] = set()

    def _worker_dom_id(self, worker_id: str) -> str:
        dom_id = self._worker_dom_ids.get(worker_id)
        if dom_id is None:
            dom_id = hashlib.sha256(worker_id.encode("utf-8")).hexdigest()[:12]
            self._worker_dom_ids[worker_id] = dom_id
        return dom_id

    def compose(self) -> ComposeResult:
        with Horizontal(id="top-bar"):
            yield Label("OpenSymphony M2", id="top-title", markup=False)
            yield Label("UNTRUSTED", id="badge-trust", classes="badge-tainted", markup=False)
            yield Label("PLAN", id="badge-mode", classes="badge-plan", markup=False)
            yield Label("CLEAN", id="badge-taint", classes="badge-clean", markup=False)
            yield Label("IDLE", id="badge-run", classes="badge-neutral", markup=False)
            yield Label(
                "$0.0000 | cache 0%",
                id="badge-telemetry",
                classes="badge-neutral",
                markup=False,
            )

        with Horizontal(id="workspace-row"):
            with Vertical(id="sidebar"):
                yield Label("SESSIONS", classes="sidebar-heading", markup=False)
                yield ListView(id="session-list")
                yield Label("TRACKS", classes="sidebar-heading", markup=False)
                yield ListView(id="track-list")

            with Vertical(id="main-pane"), TabbedContent(id="track-tabs"):
                with TabPane("All Tracks", id="tab-all"):
                    yield RichLog(id="all-tracks-log", markup=True, wrap=True, max_lines=2000)
                with TabPane("Telemetry", id="tab-telemetry"):
                    yield RichLog(id="telemetry-view", markup=False, wrap=True, max_lines=2000)

        with Horizontal(id="composer-bar"):
            yield Input(
                placeholder="Prompt (or @scout/@plan/@crit/@shield ..., /mode plan|build, /handoff, /cancel)",
                id="prompt-input",
            )
        yield Static("Connecting…", id="status-bar", markup=False)
        yield Footer()

    async def on_mount(self) -> None:
        await self._bootstrap()

    async def on_unmount(self) -> None:
        await self._cancel_sse_task()

    async def _cancel_sse_task(self) -> None:
        task = self._sse_task
        self._sse_task = None
        if task is not None and task is not asyncio.current_task() and not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def _reset_run_view(
        self,
        *,
        run_id: str = "",
        mode: str | None = None,
        clear_all_log: bool = False,
    ) -> None:
        await self._cancel_sse_task()
        self._worker_panes.clear()
        self._worker_dom_ids.clear()
        self._inflight_approvals.clear()
        self.state.reset_for_run(
            run_id,
            self.state.active_run_mode if mode is None else mode,
        )
        if not self.is_mounted:
            return
        try:
            tabs = self.query_one("#track-tabs", TabbedContent)
            tab_ids = [
                pane.id
                for pane in tabs.query(TabPane)
                if pane.id and pane.id.startswith("tab-w-")
            ]
            for tab_id in tab_ids:
                if not self.is_mounted:
                    return
                await tabs.remove_pane(tab_id)
            if not self.is_mounted:
                return
            self.query_one("#telemetry-view", RichLog).clear()
            if clear_all_log:
                self.query_one("#all-tracks-log", RichLog).clear()
        except NoMatches:
            return
        await self._refresh_sidebar()
        if not self.is_mounted:
            return
        self._refresh_header()

    async def _bootstrap(self) -> None:
        try:
            st = await self.client.get_status()
            self.state.provider_status = st.get("providers") or {}
            self.state.honest_boundaries = list(st.get("honest_security_boundaries") or [])
            sessions = await self.client.list_sessions()
            self.state.sessions = sessions
            if sessions:
                await self._select_session(sessions[0]["id"])
            else:
                created = await self.client.create_session(
                    self.workspace_root, mode=self.initial_mode
                )
                self.state.sessions = [created]
                await self._select_session(created["id"])
            self._set_status(f"Connected to {self.client.base_url}")
        except APIClientError as exc:
            self._set_status(f"Connection error: {exc}")
        self._refresh_header()
        await self._refresh_sidebar()

    async def _select_session(self, session_id: str) -> None:
        sess = await self.client.get_session(session_id)
        msgs = await self.client.list_session_messages(session_id)
        await self._reset_run_view(
            run_id="",
            mode=sanitize_terminal_text(sess.get("mode", "plan")),
            clear_all_log=True,
        )
        self.state.active_session_id = session_id
        self.state.active_session = sess
        self.state.active_run_mode = sanitize_terminal_text(sess.get("mode", "plan"))
        self.state.run_tainted = bool(sess.get("tainted"))
        self.state.taint_ids = [sanitize_terminal_text(x) for x in (sess.get("taint_ids") or [])]
        self.state.history_messages = msgs
        if not self.is_mounted:
            return
        try:
            all_log = self.query_one("#all-tracks-log", RichLog)
            for m in msgs:
                role = escape_rich_text(m.get("role", "user"))
                content = m.get("content")
                txt = content.get("text", "") if isinstance(content, dict) else str(content)
                tainted_tag = " [bold #ff7b72]TAINTED[/]" if m.get("taint_ids") else ""
                all_log.write(f"[bold #8b949e]{role}{tainted_tag}:[/] {escape_rich_text(txt)}")
        except NoMatches:
            return
        self._refresh_header()

    async def _refresh_sidebar(self) -> None:
        if not self.is_mounted:
            return
        try:
            sess_list = self.query_one("#session-list", ListView)
            await sess_list.clear()
            for s in self.state.sessions:
                if not self.is_mounted:
                    return
                sid = str(s.get("id", ""))
                mark = "● " if sid == self.state.active_session_id else "  "
                t_flag = " !" if s.get("tainted") else ""
                label = sanitize_terminal_text(
                    f"{mark}{sid[:12]} [{s.get('mode', 'plan')}]{t_flag}"
                )
                await sess_list.append(ListItem(Label(label, markup=False), name=sid))

            if not self.is_mounted:
                return
            track_list = self.query_one("#track-list", ListView)
            await track_list.clear()
            for wid, tr in self.state.tracks.items():
                if not self.is_mounted:
                    return
                t_flag = " !" if tr.tainted else ""
                label = sanitize_terminal_text(f"{tr.role}:{wid[:8]} ({tr.status}){t_flag}")
                await track_list.append(ListItem(Label(label, markup=False), name=wid))
        except NoMatches:
            return

    def _refresh_header(self) -> None:
        if not self.is_mounted:
            return
        try:
            sess = self.state.active_session
            trust = sanitize_terminal_text(sess.get("workspace_trust", "untrusted")).upper()
            badge_trust = self.query_one("#badge-trust", Label)
            badge_trust.update(trust)
            badge_trust.set_classes("badge-clean" if trust == "TRUSTED" else "badge-tainted")

            mode = sanitize_terminal_text(
                self.state.active_run_mode or sess.get("mode", "plan")
            ).upper()
            badge_mode = self.query_one("#badge-mode", Label)
            badge_mode.update(mode)
            badge_mode.set_classes("badge-build" if mode == "BUILD" else "badge-plan")

            badge_taint = self.query_one("#badge-taint", Label)
            if self.state.run_tainted:
                badge_taint.update(f"TAINTED ({len(self.state.taint_ids)})")
                badge_taint.set_classes("badge-tainted")
            else:
                badge_taint.update("CLEAN")
                badge_taint.set_classes("badge-clean")

            self.query_one("#badge-run", Label).update(
                sanitize_terminal_text(self.state.active_run_status).upper()
            )
            self.query_one("#badge-telemetry", Label).update(
                sanitize_terminal_text(self.state.format_telemetry_summary())
            )
        except NoMatches:
            return

    def _set_status(self, text: str) -> None:
        self.state.status_line = sanitize_terminal_text(text)
        if not self.is_mounted:
            return
        try:
            self.query_one("#status-bar", Static).update(self.state.status_line)
        except NoMatches:
            return

    async def _ensure_worker_tab(self, worker_id: str, role: str) -> Static:
        safe_id = self._worker_dom_id(worker_id)
        tab_id = f"tab-w-{safe_id}"
        log_id = f"log-w-{safe_id}"
        if worker_id not in self._worker_panes:
            self._worker_panes.add(worker_id)
            tabs = self.query_one("#track-tabs", TabbedContent)
            clean_role = escape_rich_text(role or "worker")
            clean_wid = escape_rich_text(sanitize_terminal_text(worker_id)[:6])
            pane = TabPane(
                f"{clean_role}:{clean_wid}",
                VerticalScroll(
                    Static("", id=log_id, markup=False, classes="worker-log"),
                    classes="worker-scroll",
                ),
                id=tab_id,
            )
            await tabs.add_pane(pane)
        return self.query_one(f"#{log_id}", Static)

    async def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id != "prompt-input":
            return
        raw = event.value.strip()
        event.input.value = ""
        if not raw:
            return

        if raw == "/cancel":
            await self.action_cancel_run()
            return
        if raw == "/new":
            await self.action_new_session()
            return
        if raw.startswith("/mode "):
            target = raw.split(" ", 1)[1].strip().lower()
            if target in ("plan", "build"):
                await self._set_mode(target)
            else:
                self._set_status("Usage: /mode plan|build")
            return
        if raw.startswith("/handoff"):
            rest = raw[len("/handoff") :].strip()
            if rest:
                await self._do_handoff(rest)
            else:
                await self.action_open_handoff()
            return

        if not self.state.active_session_id:
            self._set_status("No active session")
            return
        try:
            run = await self.client.start_run(
                self.state.active_session_id, kind="single", prompt=raw
            )
            rid = str(run["id"])
            await self._reset_run_view(
                run_id=rid,
                mode=sanitize_terminal_text(run.get("mode", "plan")),
                clear_all_log=False,
            )
            self._set_status(f"Running {rid}…")
            self._sse_task = asyncio.create_task(self._follow_run_events(rid))
        except APIClientError as exc:
            self._set_status(f"Start run failed: {exc}")

    async def _follow_run_events(self, run_id: str) -> None:
        all_log = self.query_one("#all-tracks-log", RichLog)
        try:
            async for ev in self.client.iter_run_events(
                run_id, last_event_id=self.state.last_event_id
            ):
                if run_id != self.state.active_run_id:
                    return
                applied = self.state.apply_event(ev)
                if not applied:
                    continue
                if self.state.timeline:
                    tag, line = self.state.timeline[-1]
                    style = _TRACK_STYLE.get(tag, "#e6edf3")
                    all_log.write(f"[{style}]{escape_rich_text(line)}[/]")
                etype = sanitize_terminal_text(ev.get("type", ""))
                wid = sanitize_terminal_text(ev.get("worker_id", "") or "")
                payload = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}
                if etype == "worker.started" and wid:
                    await self._ensure_worker_tab(wid, str(payload.get("role", "worker")))
                    await self._refresh_sidebar()
                elif etype == "worker.delta" and wid:
                    track = self.state.tracks.get(wid)
                    wlog = await self._ensure_worker_tab(
                        wid, track.role if track is not None else "worker"
                    )
                    if track is not None:
                        wlog.update(track.text)
                elif etype == "worker.message_completed" and wid:
                    track = self.state.tracks.get(wid)
                    if track is not None and track.chunks:
                        wlog = await self._ensure_worker_tab(wid, track.role)
                        wlog.update(track.text)
                    await self._refresh_sidebar()
                elif etype in ("worker.cancelled", "tool.finished"):
                    await self._refresh_sidebar()
                elif self.auto_open_approvals and (
                    etype == "approval.required"
                    or (
                        etype == "judge.verdict"
                        and sanitize_terminal_text(payload.get("next_status", "shield_reviewed"))
                        == "shield_reviewed"
                    )
                ):
                    await self.action_open_approval(manual=False)
                self._refresh_header()

            if run_id != self.state.active_run_id:
                return
            try:
                tel = await self.client.get_run_telemetry(run_id)
                if run_id != self.state.active_run_id:
                    return
                self.state.telemetry = tel
                tel_log = self.query_one("#telemetry-view", RichLog)
                tel_log.clear()
                tel_log.write(
                    sanitize_terminal_text(json.dumps(tel, indent=2, ensure_ascii=False))
                )
                self._refresh_header()
            except APIClientError:
                pass
        except asyncio.CancelledError:
            pass
        except APIClientError as exc:
            if run_id == self.state.active_run_id:
                self._set_status(f"SSE error: {exc}")

    async def _set_mode(self, mode: str) -> None:
        if not self.state.active_session_id:
            return
        try:
            sess = await self.client.set_session_mode(self.state.active_session_id, mode)
            self.state.active_session = sess
            if mode == "plan" or self.state.active_run_status not in (
                "running",
                "waiting_approval",
            ):
                self.state.active_run_mode = mode
            self._refresh_header()
            self._set_status(f"Session mode set to {mode}")
        except APIClientError as exc:
            self._set_status(f"Mode change failed: {exc}")

    async def action_toggle_mode(self) -> None:
        cur = str(self.state.active_session.get("mode", "plan"))
        await self._set_mode("build" if cur == "plan" else "plan")

    async def action_cancel_run(self) -> None:
        if not self.state.active_run_id:
            return
        try:
            await self.client.cancel_run(self.state.active_run_id)
            self._set_status(f"Cancelled {self.state.active_run_id}")
        except APIClientError as exc:
            self._set_status(f"Cancel failed: {exc}")

    async def action_new_session(self) -> None:
        try:
            created = await self.client.create_session(self.workspace_root, mode=self.initial_mode)
            self.state.sessions.insert(0, created)
            await self._select_session(created["id"])
            await self._refresh_sidebar()
            self._set_status(f"Created session {created['id']}")
        except APIClientError as exc:
            self._set_status(f"Create session failed: {exc}")

    async def action_open_approval(self, *, manual: bool = True) -> None:
        if self._approval_modal_open or not self.state.pending_approvals:
            return
        selected: tuple[str, dict[str, Any]] | None = None
        for aid, ap in self.state.pending_approvals.items():
            if aid in self._inflight_approvals:
                continue
            status = sanitize_terminal_text(ap.get("status", "pending") or "pending")
            if not manual and status == "shield_running":
                continue
            selected = (aid, ap)
            break
        if selected is None:
            return

        aid, ap = selected
        run_id_at_open = self.state.active_run_id
        self._approval_modal_open = True
        self._inflight_approvals.add(aid)

        async def _on_dismiss(result: dict[str, Any] | None) -> None:
            self._approval_modal_open = False
            self._inflight_approvals.discard(aid)
            if result is None:
                return
            decision = str(result["decision"])
            progressed = False
            try:
                await self.client.decide_approval(
                    aid,
                    decision=decision,
                    action_digest=str(ap.get("action_digest", "")),
                    scope_paths=result.get("scope_paths"),
                )
                if decision in _TERMINAL_DECISIONS:
                    self.state.pending_approvals.pop(aid, None)
                    progressed = True
                elif decision == "escalate_to_shield" and aid in self.state.pending_approvals:
                    self.state.pending_approvals[aid]["status"] = "shield_running"
                    progressed = True
                self._set_status(f"Approval {aid[:8]} -> {decision}")
            except APIClientError as exc:
                if exc.status_code in (404, 409, 410):
                    self.state.pending_approvals.pop(aid, None)
                    progressed = True
                self._set_status(f"Approval decision failed: {exc}")
            self._refresh_header()
            if (
                progressed
                and self.auto_open_approvals
                and run_id_at_open == self.state.active_run_id
            ):
                await self.action_open_approval(manual=False)

        await self.push_screen(ApprovalScreen(ap), _on_dismiss)

    async def action_open_handoff(self) -> None:
        trust = str(self.state.active_session.get("workspace_trust", "untrusted"))

        async def _on_dismiss(clean_prompt: str | None) -> None:
            if clean_prompt:
                await self._do_handoff(clean_prompt)

        await self.push_screen(HandoffCleanScreen(trust), _on_dismiss)

    async def _do_handoff(self, clean_prompt: str) -> None:
        if not self.state.active_session_id:
            return
        try:
            new_sess = await self.client.handoff_clean(
                self.state.active_session_id, clean_prompt, mode="plan"
            )
            self.state.sessions.insert(0, new_sess)
            await self._select_session(new_sess["id"])
            await self._refresh_sidebar()
            self._set_status(f"Clean handoff -> {new_sess['id']}")
        except APIClientError as exc:
            self._set_status(f"Handoff failed: {exc}")

    async def on_list_view_selected(self, event: ListView.Selected) -> None:
        if event.list_view.id == "session-list" and event.item.name:
            try:
                await self._select_session(event.item.name)
                await self._refresh_sidebar()
            except APIClientError as exc:
                self._set_status(f"Failed loading session: {exc}")
        elif event.list_view.id == "track-list" and event.item.name:
            wid = event.item.name
            if wid in self._worker_panes:
                tabs = self.query_one("#track-tabs", TabbedContent)
                tabs.active = f"tab-w-{self._worker_dom_id(wid)}"


__all__ = ["ApprovalScreen", "HandoffCleanScreen", "SymphonyTUI"]
