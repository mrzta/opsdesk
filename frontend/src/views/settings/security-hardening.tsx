// Container hardening: what needs attention first, and the checks that are already fine folded away.
import { read } from "../../api";
import { useLoader } from "./common";

type Check = { id: string; label: string; state: "ok" | "warn" | "info"; detail: string };
type Hardening = { applicable: boolean; state: string; checks: Check[] };

function CheckRow({ c }: { c: Check }) {
  return (
    <li>
      <span class="two">
        <strong>{c.label}</strong>
        <small>{c.detail}</small>
      </span>
      <span class={c.state === "warn" ? "error" : c.state === "ok" ? "ok-note" : "muted"}>
        {c.state === "ok" ? "On" : c.state === "warn" ? "Needs attention" : "Optional"}
      </span>
    </li>
  );
}

/** How the container is confined (privileges, capabilities, filesystem, key). Shown only in Docker. */
export function HardeningSection() {
  const { data } = useLoader<Hardening>(() => read<Hardening>("security.hardening"), []);
  if (!data || !data.applicable) return null;
  const weak = data.checks.filter((c) => c.state === "warn").length;
  const needs = data.checks
    .filter((c) => c.state !== "ok")
    .sort((a, b) => (a.state === "warn" ? 0 : 1) - (b.state === "warn" ? 0 : 1));
  const fine = data.checks.filter((c) => c.state === "ok");
  return (
    <section class="pn" aria-labelledby="sec-hardening">
      <div class="pn-h">
        <h2 id="sec-hardening">Container hardening</h2>
      </div>
      <div class="pb sec-panel">
        <p class="s">
          {weak
            ? `${weak} setting${weak === 1 ? "" : "s"} below could be tighter.`
            : "The container is confined as designed."}
        </p>
        {needs.length > 0 && (
          <ul class="sec-list" aria-label="Container hardening">
            {needs.map((c) => (
              <CheckRow c={c} key={c.id} />
            ))}
          </ul>
        )}
        {fine.length > 0 && (
          <details class="sec-fine">
            <summary>
              {needs.length ? `${fine.length} more` : `${fine.length}`} {fine.length === 1 ? "is" : "are"} fine
            </summary>
            <ul class="sec-list" aria-label="Container hardening, fine checks">
              {fine.map((c) => (
                <CheckRow c={c} key={c.id} />
              ))}
            </ul>
          </details>
        )}
      </div>
    </section>
  );
}
