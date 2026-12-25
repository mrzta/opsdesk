// One crash boundary for every page, screen, side pane and dialog: a part that fails while drawing
// shows a short message in its place, and the menu and the other parts keep working.
import { Component, type ComponentChildren } from "preact";
import { missingPart, reloadOnce, reportProblem } from "./crash";

type Props = {
  /** Which part this is, for the report ("page", "dialog", "files pane"...). */
  name: string;
  /** When this changes (another page was opened), the message goes and the part is drawn again. */
  reset?: unknown;
  /** Called once when the part fails, for example to unlock a dialog so it can be closed. */
  onError?: () => void;
  /** For a part that can be closed (a side pane): a Close button next to the others. */
  close?: () => void;
  children?: ComponentChildren;
};

export class Boundary extends Component<Props, { failed: boolean; tried: boolean }> {
  state = { failed: false, tried: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  componentDidCatch(error: unknown) {
    if (missingPart(error) && reloadOnce()) return; // the page was updated: load the new version, once
    reportProblem(`boundary:${this.props.name}`, error);
    try {
      this.props.onError?.();
    } catch (e) {
      console.error("[opsdesk] boundary onError failed", e);
    }
  }

  componentDidUpdate(before: Props) {
    if (this.state.failed && before.reset !== this.props.reset) this.setState({ failed: false, tried: false });
  }

  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div class="crash" role="alert">
        <p>
          {this.state.tried // the page may still hold what broke it: only loading it again helps then
            ? <><strong>It failed again.</strong> Reload the page. The rest of OpsDesk still works.</>
            : <><strong>This part could not be shown.</strong> Try again, or reload the page. The rest of OpsDesk still works.</>}
        </p>
        <div class="crash-acts">
          {!this.state.tried && <button type="button" class="btn primary" onClick={() => this.setState({ failed: false, tried: true })}>Try again</button>}
          <button type="button" class={`btn ${this.state.tried ? "primary" : "secondary"}`} onClick={() => location.reload()}>Reload</button>
          {this.props.close && <button type="button" class="btn secondary" onClick={this.props.close}>Close</button>}
        </div>
      </div>
    );
  }
}
