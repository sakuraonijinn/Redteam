"""Textual TUI that streams progress from the gRPC scan worker."""

from __future__ import annotations

from textual.app import App, ComposeResult
from textual.containers import Horizontal
from textual.widgets import Button, Checkbox, Footer, Header, Input, Label, RichLog

from plugins.scannerplug.client import stream_scan


class ScanApp(App):
    CSS = """
    Screen { layout: vertical; }
    #targets { width: 1fr; }
    #rps { width: 12; }
    #log { height: 1fr; border: round $accent; }
    Horizontal { height: auto; }
    """

    TITLE = "redteam-lab scanner"

    def compose(self) -> ComposeResult:
        yield Header()
        yield Label("Targets (comma separated — clearlist enforced)")
        yield Input(placeholder="127.0.0.1:8765, 192.168.56.0/24", id="targets")
        yield Input(placeholder="engagement id (required for live scans)", id="engagement")
        with Horizontal():
            yield Input(value="5", id="rps", placeholder="req/s")
            yield Checkbox("Dry run", value=True, id="dry")
            yield Button("Start scan", id="start", variant="primary")
        yield RichLog(id="log", wrap=True, highlight=True)
        yield Footer()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id != "start":
            return
        raw = self.query_one("#targets", Input).value
        targets = [t.strip() for t in raw.split(",") if t.strip()]
        if not targets:
            self.query_one("#log", RichLog).write("enter at least one target")
            return
        try:
            rps = float(self.query_one("#rps", Input).value or "5")
        except ValueError:
            rps = 5.0
        dry = self.query_one("#dry", Checkbox).value
        engagement = self.query_one("#engagement", Input).value.strip() or None
        log = self.query_one("#log", RichLog)
        log.clear()
        log.write(f"starting scan: {targets} (dry_run={dry}, rps={rps}, engagement={engagement})")
        # Pass a callable, not self._scan(...): calling it here would run the
        # whole scan on the UI thread and make call_from_thread raise.
        self.run_worker(
            lambda: self._scan(targets, dry, rps, engagement),
            thread=True,
            exit_on_error=False,
        )

    def _scan(
        self, targets: list[str], dry: bool, rps: float, engagement: str | None
    ) -> None:
        log = self.query_one("#log", RichLog)
        try:
            for event in stream_scan(
                targets, dry_run=dry, rate_limit_rps=rps, engagement_id=engagement
            ):
                parts = [
                    event.get("stage", ""),
                    event.get("status", ""),
                    event.get("target", ""),
                    event.get("severity", ""),
                    event.get("kind", ""),
                    event.get("evidence", ""),
                ]
                self.call_from_thread(log.write, " | ".join(p for p in parts if p))
        except Exception as exc:  # surface gRPC/config errors in the tile
            self.call_from_thread(log.write, f"ERROR {type(exc).__name__}: {exc}")


if __name__ == "__main__":
    ScanApp().run()
