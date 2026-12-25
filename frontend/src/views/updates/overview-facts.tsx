// Facts strip and Needs attention: the first two sections of the Updates overview.
import { ChevronRight } from "lucide-preact";
import { ago } from "../../format";
import { dayLabel, type OvAttention, type OvFacts, timeLabel, waitSince } from "./overview-types";

export type FactKey = "security" | "other" | "containers" | "restart" | "last_failure" | "next_install" | "cves";

export function FactsStrip({
  facts,
  onFact,
  cves,
}: {
  facts: OvFacts;
  onFact: (key: FactKey) => void;
  cves?: { open: number; fixable: number; attacked: number; no_fix?: number } | null;
}) {
  const cv = cves ?? facts.cves ?? { open: 0, fixable: 0, attacked: 0, no_fix: 0 };
  const noFix = cv.no_fix ?? 0;
  const items: { key: FactKey; label: string; value: string; sub: string; tone: string; zero: boolean }[] = [
    {
      key: "security",
      label: "Security updates",
      value: String(facts.security.count),
      sub: facts.security.count ? `oldest for ${waitSince(facts.security.oldest)}` : "none waiting",
      tone: facts.security.count ? "bad" : "",
      zero: facts.security.count === 0,
    },
    {
      key: "other",
      label: "Other updates",
      value: String(facts.other.count),
      sub: facts.other.count ? "packages waiting" : "none waiting",
      tone: "",
      zero: facts.other.count === 0,
    },
    {
      key: "containers",
      label: "Containers",
      value: String(facts.containers.count),
      sub: facts.containers.count ? "newer images" : "all current",
      tone: "",
      zero: facts.containers.count === 0,
    },
    {
      key: "restart",
      label: "Restarts",
      value: String(facts.restarts.count),
      sub: facts.restarts.count ? `longest ${waitSince(facts.restarts.longest)}` : "none needed",
      tone: facts.restarts.count ? "warn" : "",
      zero: facts.restarts.count === 0,
    },
    {
      key: "last_failure",
      label: "Last failure",
      value: facts.last_failure ? facts.last_failure.host_name : "None",
      sub: facts.last_failure ? ago(facts.last_failure.at) : "nothing open",
      tone: facts.last_failure ? "bad" : "",
      zero: !facts.last_failure,
    },
    {
      key: "next_install",
      label: "Next automatic install",
      value: facts.next_install ? facts.next_install.host_name : "None",
      sub: facts.next_install
        ? `${dayLabel(facts.next_install.at)} ${timeLabel(facts.next_install.at)}`
        : "nothing scheduled",
      tone: "",
      zero: !facts.next_install,
    },
    {
      key: "cves",
      label: "CVEs you can fix",
      value: String(cv.fixable),
      sub: `${noFix} without a fix`,
      tone: cv.attacked ? "bad" : "",
      zero: cv.fixable === 0 && noFix === 0,
    },
  ];
  return (
    <section class="uo-facts-wrap" aria-label="Updates at a glance">
      <ul class="uo-facts">
        {items.map((it) => (
          <li key={it.key} class={it.zero ? "is-zero" : it.tone ? `is-${it.tone}` : ""}>
            {it.zero ? (
              <span class="uo-fact">
                <small>{it.label}</small>
                <strong>{it.value}</strong>
                <span>{it.sub}</span>
              </span>
            ) : <a
              href={it.key === "last_failure" ? "/app/updates/history?failed=1" : `#uo-${it.key}`}
              class="uo-fact"
              onClick={(e) => {
                e.preventDefault();
                onFact(it.key);
              }}
            >
              <small>{it.label}</small>
              <strong>{it.value}</strong>
              <span>{it.sub}</span>
            </a>}
          </li>
        ))}
      </ul>
    </section>
  );
}

export function AttentionPanel({
  items,
  onAction,
  busyId,
}: {
  items: OvAttention[];
  onAction: (item: OvAttention) => void;
  busyId?: string;
}) {
  if (!items.length) return null;
  return (
    <section class="pn uo-attn" aria-label="Needs attention">
      <div class="pn-h">
        <h2 class="ph-section">Needs attention</h2>
        <span class="s">{items.length} {items.length === 1 ? "thing" : "things"}</span>
      </div>
      <ul class="rows uo-attn-list">
        {items.map((a) => (
          <li key={a.id}>
            <span class={`sevdot ${a.tone === "bad" ? "bad" : "warn"}`} aria-hidden="true" />
            <span class="two">
              <strong title={a.text}>{a.text}</strong>
            </span>
            <button
              type="button"
              class="bt"
              disabled={busyId === a.id}
              onClick={() => onAction(a)}
              aria-label={a.action.label}
            >
              {busyId === a.id ? "Working…" : a.action.label} <ChevronRight size={15} aria-hidden="true" />
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}
