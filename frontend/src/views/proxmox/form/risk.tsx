import { useEffect, useRef } from "preact/hooks";
import { ApiFailure } from "../../../api";
import { ask } from "../../../modal";

/** Send a change; when the server names risks, show them and send it again only once they are accepted. */
export async function acceptingRisks<T>(send: (accept: string[]) => Promise<T>): Promise<T> {
  try {
    return await send([]);
  } catch (e) {
    const risks = e instanceof ApiFailure && e.error.code === "risks_not_accepted" ? (e.error as { risks?: string[] }).risks : undefined;
    if (!risks?.length) throw e;
    const yes = await ask<boolean>("Read this first", (close) => <RiskWindow risks={risks} onAccept={() => close(true)} onClose={() => close(false)} />);
    if (!yes) throw new Error("Nothing was changed: the warnings were not accepted.");
    return send(risks);
  }
}

export function RiskWindow({
  risks,
  onAccept,
  onClose,
}: {
  risks: string[];
  onAccept(risks: string[]): void;
  onClose(): void;
}) {
  const here = useRef<HTMLElement>(null);
  useEffect(() => here.current?.scrollIntoView({ block: "nearest" }), []);
  const unique = [...new Set(risks)];
  return (
    <section ref={here} class="px-risk" role="alertdialog" aria-modal="true" aria-label="Review risks">
      <p>Review these risks before continuing:</p>
      {unique.length ? (
        <ul>
          {unique.map((risk) => <li key={risk}>{risk}</li>)}
        </ul>
      ) : (
        <p class="dk-muted">No risks are listed.</p>
      )}
      <div class="dk-actions">
        <button type="button" class="dk-btn primary" onClick={() => onAccept(risks)}>Accept and continue</button>
        <button type="button" class="dk-btn" onClick={onClose}>Cancel</button>
      </div>
    </section>
  );
}
