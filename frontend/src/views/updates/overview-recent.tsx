// Coming up (next 7 days, pauses shown) and Lately (the last 10 runs).
import { dur } from "../../format";
import { clock } from "./common";
import { dayLabel, type OvComing, type OvRun, timeLabel } from "./overview-types";

export function ComingUpPanel({ events, phone = false }: { events: OvComing[]; phone?: boolean }) {
  return (
    <section class="pn uo-coming" id="uo-upcoming" aria-label="Coming up in the next 7 days">
      <div class="pn-h">
        <h2 class="ph-section">Coming up</h2>
        <span class="s">Next 7 days</span>
      </div>
      {!events.length ? (
        <p class="s err inline">Nothing automatic is planned in the next 7 days.</p>
      ) : phone ? (
        <ul class="uo-phone-list uo-coming-list">
          {events.map((e) => (
            <li key={`${e.ts}-${e.kind}-${e.what}`} class={e.paused ? "uo-paused-row" : ""}>
              <div>
                <strong>{e.days || dayLabel(e.ts)}</strong> {e.time || timeLabel(e.ts)} · {e.server || "All servers"}
              </div>
              <div>
                {e.paused && <span class="up-t bad">Paused</span>} {e.what}
              </div>
            </li>
          ))}
        </ul>
      ) : (
        <div class="uo-table-wrap">
          <table class="uo-table uo-coming-table">
            <thead>
              <tr><th scope="col">Day</th><th scope="col">Time</th><th scope="col">Server</th><th scope="col">What</th></tr>
            </thead>
            <tbody>
              {events.map((e) => (
                <tr key={`${e.ts}-${e.kind}-${e.what}`} class={e.paused ? "uo-paused-row" : ""}>
                  <td data-label="Day">{e.days || dayLabel(e.ts)}</td>
                  <td data-label="Time" class="uo-nowrap">{e.time || timeLabel(e.ts)}</td>
                  <td data-label="Server">{e.server || "All servers"}</td>
                  <td data-label="What">
                    {e.paused && <span class="up-t bad">Paused</span>} {e.what}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

export function LatelyPanel({ runs, phone = false }: { runs: OvRun[]; phone?: boolean }) {
  const shown = phone ? runs.slice(0, 4) : runs;
  return (
    <section class="pn uo-lately" id="uo-lately" aria-label="Latest update runs">
      <div class="pn-h">
        <h2 class="ph-section">Lately</h2>
        <a class="more" href="/app/updates/history">History →</a>
      </div>
      {!shown.length ? (
        <p class="s err inline">Nothing has been installed yet.</p>
      ) : phone ? (
        <ul class="uo-phone-list uo-lately-list">
          {shown.map((r) => (
            <li key={`${r.host_id}-${r.ts}-${r.what}`} class={r.bad ? "uo-fail-row" : ""}>
              <div class="uo-run-head">
                <strong>{r.host_name}</strong> <span>{r.what}</span>{" "}
                <span class={`up-t ${r.bad ? "bad" : r.result === "ok" ? "good" : ""}`}>{r.result || "unknown"}</span>
              </div>
              <small>
                {clock(r.ts)}
                {r.packages !== null ? ` · ${r.packages} packages` : ""}
                {r.took ? ` · ${dur(r.took)}` : ""}
                {r.who ? ` · ${r.who}` : ""}
              </small>
              {r.bad && (
                <small class="bad-text">
                  {r.failed_why || "No reason was recorded."} <a href="/app/updates/history">History →</a>
                </small>
              )}
            </li>
          ))}
        </ul>
      ) : (
        <div class="uo-table-wrap">
          <table class="uo-table uo-lately-table">
            <thead>
              <tr>
                <th scope="col">Server</th><th scope="col">What</th><th scope="col">Packages</th>
                <th scope="col">Took</th><th scope="col">Result</th><th scope="col">Who</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((r) => (
                <FragmentRow key={`${r.host_id}-${r.ts}-${r.what}`} r={r} />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function FragmentRow({ r }: { r: OvRun }) {
  return (
    <>
      <tr class={r.bad ? "uo-fail-row" : ""}>
        <td data-label="Server"><strong>{r.host_name}</strong><small>{clock(r.ts)}</small></td>
        <td data-label="What">{r.what}</td>
        <td data-label="Packages" class="uo-num">{r.packages !== null ? r.packages : ""}</td>
        <td data-label="Took" class="uo-nowrap">{r.took ? dur(r.took) : ""}</td>
        <td data-label="Result">
          <span class={`up-t ${r.bad ? "bad" : r.result === "ok" ? "good" : ""}`}>{r.result || "unknown"}</span>
        </td>
        <td data-label="Who">{r.who || "automatic"}</td>
      </tr>
      {r.bad && (
        <tr class="uo-fail-why">
          <td colSpan={6}>
            {r.failed_why || "No reason was recorded."}{" "}
            <a href="/app/updates/history">History →</a>
          </td>
        </tr>
      )}
    </>
  );
}
