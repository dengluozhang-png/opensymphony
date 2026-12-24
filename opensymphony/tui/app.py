"""OpenSymphony M2 multi-track Textual TUI (consumes M1 /v1 REST + ordered SSE strictly)."""

from __future__ import annotations

import asyncio
import json
from typing import Any, ClassVar

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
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


class ApprovalScreen(ModalScreen[dict[str, Any] | None]):
    """Modal HITL approval dialog displaying sanitized diff_preview, taint_chain, and Shield verdict."""

    BINDINGS: ClassVar[list[Binding]] = [
        Binding("y", "allow_once", "Allow once"),
        Binding("s", "escalate", "Escalate to Shield"),
        Binding("n", "deny", "Deny"),
        Binding("escape", "deny", "Deny"),
    ]

    def __init__(self, approval: dict[str, Any]) -> None:
        super().__init__()
        self._approval = approval

    def compose(self) -> ComposeResult:
        ap = self._approval
        tool_name = escape_rich_text(ap.get("tool_name", ""))
        risk = escape_rich_text(ap.get("risk_level", ""))
        tainted = bool(ap.get("tainted"))
        taint_chain = escape_rich_text(ap.get("taint_chain") or ap.get("taint_ids") or [])
        digest = escape_rich_text(str(ap.get("action_digest", ""))[:16])
        verdict = escape_rich_text(ap.get("shield_verdict", "") or "none")
        findings = escape_rich_text(json.dumps(ap.get("shield_findings") or [], ensure_ascii=False))
        diff_raw = ap.get("diff_preview", "")
        can_scope = risk == "P1" and not bool(ap.get("require_shield_approve")) and tool_name != "web_fetch"

        with Vertical(id="approval-dialog"):
            yield Label(f"APPROVAL REQUIRED — {tool_name} ({risk})", id="approval-title")
            yield Static(
                f"digest={digest}…  tainted={tainted}  taints={taint_chain}\n"
                f"shield_verdict={verdict}  findings={findings}",
                id="approval-meta",
            )
            log = RichLog(id="approval-diff", markup=False, wrap=True)
            log.write(sanitize_terminal_text(diff_raw))
            yield log
            if can_scope:
                yield Input(
                    placeholder="Optional explicit scope_paths CSV (e.g. src/api/,docs/guide.md) for Run Scope",
                    id="scope-input",
                )
            with Horizontal(id="approval-actions"):
                yield Button("Allow Once [y]", id="btn-allow", variant="success")
                if can_scope:
                    yield Button("Run Scope", id="btn-scope", variant="primary")
                yield Button("Escalate Shield [s]", id="btn-shield", variant="warning")
                yield Button("Deny [n]", id="btn-deny", variant="error")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id
        if bid == "btn-allow":
            self.action_allow_once()
        elif bid == "btn-shield":
            self.action_escalate()
        elif bid == "btn-scope":
            scope_in = self.query("#scope-input")
            raw = scope_in.first().value if scope_in else ""
            scopes = [s.strip() for s in raw.split(",") if s.strip()]
            self.dismiss({"decision": "allow_for_run_scope", "scope_paths": scopes})
        else:
            self.action_deny()

    def action_allow_once(self) -> None:
        self.dismiss({"decision": "allow_once"})

    def action_escalate(self) -> None:
        self.dismiss({"decision": "escalate_to_shield"})

    def action_deny(self) -> None:
        self.dismiss({"decision": "deny"})


class HandoffCleanScreen(ModalScreen[str | None]):
    """Human-only clean session fork dialog (preserves workspace_trust and tainted_artifacts)."""

    BINDINGS: ClassVar[list[Binding]] = [Binding("escape", "cancel", "Cancel")]

    def __init__(self, workspace_trust: str) -> None:
        super().__init__()
        self._trust = workspace_trust

    def compose(self) -> ComposeResult:
        with Vertical(id="handoff-dialog"):
            yield Label("CLEAN HANDOFF (New Session Fork)", id="handoff-title")
            yield Static(
                f"Creates a NEW session inheriting workspace_trust={escape_rich_text(self._trust)}.\n"
                "Does NOT clear parent taint or delete disk tainted_artifacts.",
                id="handoff-warning",
            )
            yield Input(placeholder="Enter reviewed clean prompt (<= 16 KiB)…", id="handoff-input")
            with Horizontal(id="handoff-actions"):
                yield Button("Cancel", id="btn-handoff-cancel")
                yield Button("Fork Clean Session", id="btn-handoff-ok", variant="warning")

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
        self._approval_modal_open = False

    def compose(self) -> ComposeResult:
        with Horizontal(id="top-bar"):
            yield Label("OpenSymphony M2", id="top-title")
            yield Label("UNTRUSTED", id="badge-trust", classes="badge-tainted")
            yield Label("PLAN", id="badge-mode", classes="badge-plan")
            yield Label("CLEAN", id="badge-taint", classes="badge-clean")
            yield Label("IDLE", id="badge-run", classes="badge-neutral")
            yield Label("$0.0000 | cache 0%", id="badge-telemetry", classes="badge-neutral")

        with Horizontal(id="workspace-row"):
            with Vertical(id="sidebar"):
                yield Label("SESSIONS", classes="sidebar-heading")
                yield ListView(id="session-list")
                yield Label("TRACKS", classes="sidebar-heading")
                yield ListView(id="track-list")

            with Vertical(id="main-pane"), TabbedContent(id="track-tabs"):
                with TabPane("All Tracks", id="tab-all"):
                    yield RichLog(id="all-tracks-log", markup=True, wrap=True)
                with TabPane("Telemetry", id="tab-telemetry"):
                    yield RichLog(id="telemetry-view", markup=False, wrap=True)

        with Horizontal(id="composer-bar"):
            yield Input(
                placeholder="Prompt (or @scout/@plan/@crit/@shield ..., /mode plan|build, /handoff, /cancel)",
                id="prompt-input",
            )
        yield Static("Connecting…", id="status-bar")
        yield Footer()

    async def on_mount(self) -> None:
        await self._bootstrap()

    async def on_unmount(self) -> None:
        if self._sse_task is not None and not self._sse_task.done():
            self._sse_task.cancel()
            await asyncio.gather(self._sse_task, return_exceptions=True)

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
        self.state.active_session_id = session_id
        self.state.active_session = sess
        self.state.active_run_mode = str(sess.get("mode", "plan"))
        self.state.run_tainted = bool(sess.get("tainted"))
        self.state.taint_ids = list(sess.get("taint_ids") or [])
        msgs = await self.client.list_session_messages(session_id)
        self.state.history_messages = msgs
        all_log = self.query_one("#all-tracks-log", RichLog)
        all_log.clear()
        for m in msgs:
            role = escape_rich_text(m.get("role", "user"))
            content = m.get("content")
            txt = content.get("text", "") if isinstance(content, dict) else str(content)
            tainted_tag = " [bold #ff7b72]TAINTED[/]" if m.get("taint_ids") else ""
            all_log.write(f"[bold #8b949e]{role}{tainted_tag}:[/] {escape_rich_text(txt)}")
        self._refresh_header()

    async def _refresh_sidebar(self) -> None:
        sess_list = self.query_one("#session-list", ListView)
        await sess_list.clear()
        for s in self.state.sessions:
            sid = str(s.get("id", ""))
            mark = "● " if sid == self.state.active_session_id else "  "
            t_flag = " !" if s.get("tainted") else ""
            label = f"{mark}{sid[:12]} [{s.get('mode', 'plan')}]{t_flag}"
            await sess_list.append(ListItem(Label(escape_rich_text(label)), name=sid))

        track_list = self.query_one("#track-list", ListView)
        await track_list.clear()
        for wid, tr in self.state.tracks.items():
            t_flag = " !" if tr.tainted else ""
            label = f"{tr.role}:{wid[:8]} ({tr.status}){t_flag}"
            await track_list.append(ListItem(Label(escape_rich_text(label)), name=wid))

    def _refresh_header(self) -> None:
        sess = self.state.active_session
        trust = str(sess.get("workspace_trust", "untrusted")).upper()
        badge_trust = self.query_one("#badge-trust", Label)
        badge_trust.update(trust)
        badge_trust.set_classes("badge-clean" if trust == "TRUSTED" else "badge-tainted")

        mode = str(self.state.active_run_mode or sess.get("mode", "plan")).upper()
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

        self.query_one("#badge-run", Label).update(self.state.active_run_status.upper())
        self.query_one("#badge-telemetry", Label).update(self.state.format_telemetry_summary())

    def _set_status(self, text: str) -> None:
        self.state.status_line = sanitize_terminal_text(text)
        self.query_one("#status-bar", Static).update(self.state.status_line)

    async def _ensure_worker_tab(self, worker_id: str, role: str) -> RichLog:
        tab_id = f"tab-w-{worker_id}"
        log_id = f"log-w-{worker_id}"
        if worker_id not in self._worker_panes:
            self._worker_panes.add(worker_id)
            tabs = self.query_one("#track-tabs", TabbedContent)
            pane = TabPane(
                escape_rich_text(f"{role}:{worker_id[:6]}"),
                RichLog(id=log_id, markup=False, wrap=True, classes="worker-log"),
                id=tab_id,
            )
            await tabs.add_pane(pane)
        return self.query_one(f"#{log_id}", RichLog)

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
            self.state.reset_for_run(rid, str(run.get("mode", "plan")))
            self._refresh_header()
            self._set_status(f"Running {rid}…")
            if self._sse_task is not None and not self._sse_task.done():
                self._sse_task.cancel()
            self._sse_task = asyncio.create_task(self._follow_run_events(rid))
        except APIClientError as exc:
            self._set_status(f"Start run failed: {exc}")

    async def _follow_run_events(self, run_id: str) -> None:
        all_log = self.query_one("#all-tracks-log", RichLog)
        try:
            async for ev in self.client.iter_run_events(
                run_id, last_event_id=self.state.last_event_id
            ):
                applied = self.state.apply_event(ev)
                if not applied:
                    continue
                if self.state.timeline:
                    tag, line = self.state.timeline[-1]
                    style = _TRACK_STYLE.get(tag, "#e6edf3")
                    all_log.write(f"[{style}]{escape_rich_text(line)}[/]")
                etype = str(ev.get("type", ""))
                wid = str(ev.get("worker_id", "") or "")
                payload = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}
                if etype == "worker.started" and wid:
                    await self._ensure_worker_tab(wid, str(payload.get("role", "worker")))
                    await self._refresh_sidebar()
                elif etype == "worker.delta" and wid:
                    wlog = await self._ensure_worker_tab(
                        wid, self.state.tracks[wid].role if wid in self.state.tracks else "worker"
                    )
                    wlog.write(sanitize_terminal_text(payload.get("text", "")))
                elif etype in ("worker.message_completed", "worker.cancelled", "tool.finished"):
                    await self._refresh_sidebar()
                elif etype == "approval.required" and self.auto_open_approvals:
                    await self.action_open_approval()
                self._refresh_header()

            # Fetch final telemetry once the stream closes.
            try:
                self.state.telemetry = await self.client.get_run_telemetry(run_id)
                tel_log = self.query_one("#telemetry-view", RichLog)
                tel_log.clear()
                tel_log.write(json.dumps(self.state.telemetry, indent=2, ensure_ascii=False))
                self._refresh_header()
            except APIClientError:
                pass
        except asyncio.CancelledError:
            pass
        except APIClientError as exc:
            self._set_status(f"SSE error: {exc}")

    async def _set_mode(self, mode: str) -> None:
        if not self.state.active_session_id:
            return
        try:
            sess = await self.client.set_session_mode(self.state.active_session_id, mode)
            self.state.active_session = sess
            if mode == "plan" or self.state.active_run_status not in ("running", "waiting_approval"):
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

    async def action_open_approval(self) -> None:
        if self._approval_modal_open or not self.state.pending_approvals:
            return
        aid, ap = next(iter(self.state.pending_approvals.items()))
        self._approval_modal_open = True

        async def _on_dismiss(result: dict[str, Any] | None) -> None:
            self._approval_modal_open = False
            if result is None:
                return
            try:
                await self.client.decide_approval(
                    aid,
                    decision=str(result["decision"]),
                    action_digest=str(ap.get("action_digest", "")),
                    scope_paths=result.get("scope_paths"),
                )
                self._set_status(f"Approval {aid[:8]} -> {result['decision']}")
            except APIClientError as exc:
                self._set_status(f"Approval decision failed: {exc}")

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
            tabs = self.query_one("#track-tabs", TabbedContent)
            if wid in self._worker_panes:
                tabs.active = f"tab-w-{wid}"


__all__ = ["ApprovalScreen", "HandoffCleanScreen", "SymphonyTUI"]
