import { useEffect, useState } from "preact/hooks";
import { Check, Copy, RefreshCw, X } from "lucide-preact";
import { copyWithAutoClear, generatePassword, type GenOptions } from "./crypto";

export function GeneratorModal({
  onClose,
  onUse,
  onCopied,
}: {
  onClose: () => void;
  onUse?: (password: string) => void;
  onCopied?: () => void;
}) {
  const [opts, setOpts] = useState<GenOptions>({
    length: 24,
    upper: true,
    lower: true,
    digits: true,
    symbols: true,
    avoidAmbiguous: true,
  });
  const [res, setRes] = useState(() => generatePassword(opts));
  const [copied, setCopied] = useState(false);
  const [err, setErr] = useState("");

  useEffect(() => {
    setRes(generatePassword(opts));
    setCopied(false);
  }, [opts]);

  const regenerate = () => {
    setRes(generatePassword(opts));
    setCopied(false);
  };

  const copy = async () => {
    setErr("");
    const ok = await copyWithAutoClear(res.password, 30);
    if (ok) {
      setCopied(true);
      onCopied?.();
      setTimeout(() => setCopied(false), 2000);
    } else {
      setErr("Could not copy to the clipboard. Check the phone's clipboard permission.");
    }
  };

  return (
    <div class="vault-modal-backdrop" role="dialog" aria-modal="true" aria-label="Password generator">
      <div class="vault-modal">
        <div class="vault-modal-head">
          <h2>Password generator</h2>
          <button type="button" class="btn sm secondary" onClick={onClose} aria-label="Close">
            <X size={16} />
          </button>
        </div>
        <div class="vault-gen-out">
          <span>{res.password}</span>
        </div>
        <div class="vault-row-actions">
          <span class={`vault-chip ${res.entropy >= 75 ? "ok" : res.entropy >= 52 ? "warn" : "bad"}`}>
            {res.entropy >= 75 ? "Strong" : res.entropy >= 52 ? "Good" : "Weak"} ({res.entropy} bits)
          </span>
          <span class="vault-chip">Generated on this device</span>
        </div>
        {err && <div class="vault-error" role="alert">{err}</div>}
        <div class="vault-field">
          <label for="vault-gen-len">Length: {opts.length}</label>
          <input
            id="vault-gen-len"
            type="range"
            min={8}
            max={64}
            value={opts.length}
            onInput={(e) => setOpts({ ...opts, length: Number((e.currentTarget as HTMLInputElement).value) })}
          />
        </div>
        <div class="vault-checks">
          <label>
            <input
              type="checkbox"
              checked={opts.upper}
              onChange={(e) => setOpts({ ...opts, upper: (e.currentTarget as HTMLInputElement).checked })}
            />
            Uppercase (A–Z)
          </label>
          <label>
            <input
              type="checkbox"
              checked={opts.lower}
              onChange={(e) => setOpts({ ...opts, lower: (e.currentTarget as HTMLInputElement).checked })}
            />
            Lowercase (a–z)
          </label>
          <label>
            <input
              type="checkbox"
              checked={opts.digits}
              onChange={(e) => setOpts({ ...opts, digits: (e.currentTarget as HTMLInputElement).checked })}
            />
            Digits (0–9)
          </label>
          <label>
            <input
              type="checkbox"
              checked={opts.symbols}
              onChange={(e) => setOpts({ ...opts, symbols: (e.currentTarget as HTMLInputElement).checked })}
            />
            Symbols (!@#$…)
          </label>
          <label>
            <input
              type="checkbox"
              checked={opts.avoidAmbiguous}
              onChange={(e) => setOpts({ ...opts, avoidAmbiguous: (e.currentTarget as HTMLInputElement).checked })}
            />
            Skip look-alike characters (0/O/1/l/I)
          </label>
        </div>
        <div class="vault-modal-foot">
          <button type="button" class="btn secondary" onClick={regenerate}>
            <RefreshCw size={14} /> New password
          </button>
          <button type="button" class="btn secondary" onClick={copy}>
            {copied ? <Check size={14} /> : <Copy size={14} />} {copied ? "Copied (clears in 30s)" : "Copy"}
          </button>
          {onUse && (
            <button
              type="button"
              class="btn primary"
              onClick={() => {
                onUse(res.password);
                onClose();
              }}
            >
              Use password
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
