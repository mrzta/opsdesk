// A yes/no question in OpsDesk's own window: the Windows app switches the browser's window.confirm off.
import { ask } from "../../modal";

export function confirmAction(
  title: string,
  message: string,
  confirmLabel: string,
  danger = false,
): Promise<boolean> {
  return ask<boolean>(title, (close) => (
    <>
      <p>{message}</p>
      <div class="btn-row dk-actions">
        <button type="button" class={`btn${danger ? " danger" : ""}`} onClick={() => close(true)}>
          {confirmLabel}
        </button>
        <button type="button" class="btn secondary" onClick={() => close(false)}>
          Cancel
        </button>
      </div>
    </>
  )).then((yes) => !!yes);
}
