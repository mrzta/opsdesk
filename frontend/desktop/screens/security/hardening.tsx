// Container hardening: what needs attention first, and the checks that are already fine folded away.
import { ErrorLine, Loading, StateTag, rowKeys } from "./ui";

export type Check = { id: string; label: string; state: "ok" | "warn" | "info"; detail: string };
export type Hardening = { applicable: boolean; state: string; checks: Check[] };

function CheckRow({ c }: { c: Check }) {
  return (
    <div class="se-row" data-se-row tabIndex={0} role="listitem" onKeyDown={(e) => rowKeys(e)}>
      <div class="se-rowmain">
        <strong>{c.label}</strong>
        <small class="se-detail">{c.detail}</small>
      </div>
      <StateTag tone={c.state === "warn" ? "bad" : c.state === "ok" ? "ok" : "idle"}>
        {c.state === "ok" ? "On" : c.state === "warn" ? "Needs attention" : "Optional"}
      </StateTag>
    </div>
  );
}

export function HardeningPane({
  data,
  error,
  reload,
}: {
  data: Hardening | null;
  error: string;
  reload: () => Promise<void>;
}) {
  if (!data && !error) return <Loading />;
  if (!data) {
    return (
      <section class="se-pane" aria-labelledby="se-hardening">
        <h2 id="se-hardening">Container hardening</h2>
        <ErrorLine text={error} retry={() => void reload()} />
      </section>
    );
  }
  if (!data.applicable) {
    return (
      <section class="se-pane" aria-labelledby="se-hardening">
        <h2 id="se-hardening">Container hardening</h2>
        <p class="se-empty">Container hardening is not part of this setup.</p>
      </section>
    );
  }
  const weak = data.checks.filter((c) => c.state === "warn").length;
  const needs = data.checks
    .filter((c) => c.state !== "ok")
    .sort((a, b) => (a.state === "warn" ? 0 : 1) - (b.state === "warn" ? 0 : 1));
  const fine = data.checks.filter((c) => c.state === "ok");
  return (
    <section class="se-pane" aria-labelledby="se-hardening">
      <div class="se-panehead">
        <h2 id="se-hardening">Container hardening</h2>
      </div>
      <p class="se-note">
        {weak
          ? `${weak} setting${weak === 1 ? "" : "s"} below could be tighter.`
          : "The container is confined as designed."}
      </p>
      {needs.length > 0 && (
        <div class="se-rows" data-se-rows role="list" aria-label="Container hardening">
          {needs.map((c) => (
            <CheckRow c={c} key={c.id} />
          ))}
        </div>
      )}
      {fine.length > 0 && (
        <details class="se-details">
          <summary>
            {needs.length ? `${fine.length} more` : `${fine.length}`} {fine.length === 1 ? "is" : "are"} fine
          </summary>
          <div class="se-rows" data-se-rows role="list" aria-label="Container hardening, fine checks">
            {fine.map((c) => (
              <CheckRow c={c} key={c.id} />
            ))}
          </div>
        </details>
      )}
    </section>
  );
}
