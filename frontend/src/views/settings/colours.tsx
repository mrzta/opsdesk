// Settings → Colours: the shared ten-scheme picker, on the website and in the apps.
// A press applies at once; the server keeps the signed-in person's choice.
import { useEffect, useState } from "preact/hooks";
import { applyScheme, currentScheme, onSchemeChange, saveScheme, SCHEMES } from "../../scheme";
import { failText } from "../../crash";
import { Crumbs } from "./common";
import "../../schemes-ui.css";

export function ColourSchemes() {
  const [scheme, setScheme] = useState(currentScheme());
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => onSchemeChange(setScheme), []);

  async function pick(id: string) {
    if (id === scheme && !error) return;
    const before = currentScheme();
    applyScheme(id);
    setScheme(id);
    setError("");
    setBusy(true);
    try {
      const kept = await saveScheme(id);
      applyScheme(kept);
      setScheme(kept);
    } catch (e) {
      applyScheme(before);
      setScheme(before);
      setError(failText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <fieldset class="scheme-picker" aria-label="Colours" disabled={busy}>
      <legend class="sr-only">Colours</legend>
      <p class="scheme-picker-lead">All ten are dark. Choose the one that is easiest on your eyes; it is used in the website and the apps.</p>
      {error && <p class="error" role="alert">{error}</p>}
      <div class="scheme-grid">
        {SCHEMES.map((s) => (
          <label class="scheme-tile" key={s.id} data-scheme={s.id}>
            <input
              type="radio"
              name="colour-scheme"
              value={s.id}
              checked={scheme === s.id}
              onChange={() => void pick(s.id)}
            />
            <span class="scheme-pv" data-scheme={s.id} aria-hidden="true">
              <span class="scheme-pv-text">{s.name}</span>
              <span class="scheme-pv-line" />
              <span class="scheme-pv-accent" />
              <span class="scheme-pv-btn">Aa</span>
            </span>
            <span class="scheme-name">{s.name}</span>
          </label>
        ))}
      </div>
    </fieldset>
  );
}

export function ColoursView() {
  return (
    <>
      <Crumbs here="Colours" />
      <h2 class="ph-section">Colours</h2>
      <ColourSchemes />
    </>
  );
}
