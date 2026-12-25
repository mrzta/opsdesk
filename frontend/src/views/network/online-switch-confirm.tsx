// The public-access switch confirmation and its keyboard Escape handling.

export function OnlineSwitchConfirm({
  on,
  switching,
  error,
  text,
  apply,
  cancel,
}: {
  on: boolean;
  switching: boolean;
  error: string;
  text: string;
  apply: () => void;
  cancel: () => void;
}) {
  return (
    <div
      class="confirm on-switch-confirm"
      role="group"
      aria-label={on ? "Turn public access on" : "Take everything offline"}
      onKeyDown={(e) => {
        if (e.key === "Escape" && !switching) cancel();
      }}
    >
      <strong>{on ? "Turn public access on?" : "Take everything offline?"}</strong>
      <p class="muted">{text}</p>
      {error && <p class="error" role="alert">{error}</p>}
      <div class="btn-row">
        <button type="button" class="btn" disabled={switching} autoFocus onClick={apply}>
          {switching ? "Working…" : on ? "Turn on" : "Take offline"}
        </button>
        <button type="button" class="btn secondary" disabled={switching} onClick={cancel}>Cancel</button>
      </div>
    </div>
  );
}
