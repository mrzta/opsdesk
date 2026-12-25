// One question in the conversation: what it is doing, what it answered, and the changes it offers.
import { useState } from "preact/hooks";
import { call } from "../../../src/api";
import { ask } from "../../../src/modal";
import type { Turn } from "../../../src/views/ask/bits";
import { errText } from "../../pieces";
import { Problem } from "./explain";
import { Prose } from "./prose";

export function TurnView({ chat, t, step, reload }: { chat: string; t: Turn; step: string; reload: () => Promise<void> }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function run(fn: () => Promise<unknown>) {
    setBusy(true);
    setError("");
    try {
      await fn();
      await reload();
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  }

  async function fix(n: number) {
    const f = t.fixes[n];
    const yes = await ask<boolean>(f.label, (close) => (
      <div class="ak-confirm">
        {(f.lines ?? [f.ask]).map((line) => <p key={line}>{line}</p>)}
        <div class="dk-actions">
          <button type="button" class="dk-btn primary" onClick={() => close(true)}>{f.label}</button>
          <button type="button" class="dk-btn" onClick={() => close()}>Cancel</button>
        </div>
      </div>
    ));
    if (yes) void run(() => call("ask.fix", { id: chat, turn: t.id, n }));
  }

  return (
    <article class="ak-turn" aria-label={t.question}>
      <h3 class="ak-q">{t.question}</h3>
      {t.running && (
        <div class="ak-running" role="status">
          <p>{step ? `Looking at: ${step}` : "Reading your question"}</p>
          <span class="ak-bar" role="progressbar" aria-label="Looking for the answer" />
          <div>
            <button type="button" class="dk-btn" disabled={busy} onClick={() => void run(() => call("ask.stop", { id: chat, turn: t.id }))}>
              Stop
            </button>
          </div>
        </div>
      )}
      {t.error && <p class="ak-err" role="alert">{t.error}</p>}
      {t.answer && (
        <div class="ak-answer">
          <Prose text={t.answer} />
          {(t.fixes.length > 0 || !!t.pages?.length) && (
            <div class="ak-row">
              {t.fixes.map(
                (f, n) =>
                  !f.done && (
                    <button type="button" class="dk-btn" key={f.label} disabled={busy} onClick={() => void fix(n)}>
                      {busy ? "Working…" : f.label}
                    </button>
                  ),
              )}
              {t.pages?.map((p) => (
                <a class="dk-btn" key={p.href} href={p.href}>Open {p.label}</a>
              ))}
            </div>
          )}
          {t.fixes.map((f) => f.done && <p class="ak-ok" role="status" key={f.label}>{f.done}</p>)}
        </div>
      )}
      <Problem text={error} />
      {!!t.steps?.length && !t.running && (
        <p class="ak-foot">
          Looked at: {t.steps.join(" · ")}. {t.secs ? `${t.secs} s` : ""}
          {t.tokens ? `, ${t.tokens.toLocaleString()} tokens` : ""}
        </p>
      )}
    </article>
  );
}
