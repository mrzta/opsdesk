// The security check-up: fix first, one server's findings and ways in, CrowdSec and CVEs.
import { useState } from "preact/hooks";
import { call } from "../../../src/api";
import { ago } from "../../../src/format";
import { useDevices } from "../../../src/store";
import { errText } from "../../pieces";
import {
  isSelfId,
  stateOf,
  toFixRows,
  type Finding,
  type Overview,
  type ServerEntry,
} from "../../../src/views/security/data";
import { AccessPanel } from "./access";
import { openAiServer } from "./ai";
import { Blocked } from "./crowdsec";
import { CvesPanel } from "./cves";
import { openFinding } from "./finding";
import { ErrorLine, Loading, StateTag, rowKeys, useMenu } from "./ui";

type Reload = () => Promise<void> | void;
type GoPart = (part: string) => void;

function FindingRow({
  finding,
  hostId,
  hostName,
  reload,
  onServer,
  onCountAgain,
  action,
}: {
  finding: Finding;
  hostId: string;
  hostName: string;
  reload: Reload;
  onServer?: () => void;
  onCountAgain?: () => void;
  action?: preact.ComponentChildren;
}) {
  const menu = useMenu();
  const open = () => openFinding({ finding, hostId, hostName, reload });
  const fixLabel = (finding.fix || "").startsWith("host_tools_remove") ? "Remove" : "Fix";
  return (
    <div
      class="se-row se-rowtop"
      data-se-row
      role="listitem"
      tabIndex={0}
      onKeyDown={(e) => rowKeys(e, { open })}
      onContextMenu={(e) =>
        menu.open(
          e,
          [
            { label: "Open", run: open },
            ...(finding.fix ? [{ label: fixLabel, run: open }] : []),
            ...(onCountAgain ? [{ label: "Count it again", run: onCountAgain }] : []),
            ...(onServer ? [{ label: "Open server", run: onServer }] : []),
          ],
          finding.title,
        )
      }
    >
      <button type="button" class="se-rowmain se-rowbtn" onClick={open}>
        <strong>{finding.title}</strong>
        <small class="se-detail">{onServer && <b class="se-where">{hostName}</b>}{finding.detail}</small>
      </button>
      <div class="se-rowacts">
        {action}
      </div>
      {menu.node}
    </div>
  );
}

export function FixFirstPane({
  data,
  error,
  reload,
  goPart,
}: {
  data: Overview | null;
  error: string;
  reload: () => Promise<void>;
  goPart: GoPart;
}) {
  const [expanded, setExpanded] = useState(false);
  if (!data && !error) return <Loading />;
  if (!data) {
    return (
      <section class="se-pane" aria-labelledby="se-fixes">
        <h2 id="se-fixes">Fix first</h2>
        <ErrorLine text={error} retry={() => void reload()} />
      </section>
    );
  }
  const rows = toFixRows(data);
  const shown = expanded ? rows : rows.slice(0, 8);
  return (
    <section class="se-pane" aria-labelledby="se-fixes">
      <div class="se-panehead">
        <h2 id="se-fixes" class="ph-section">Fix first</h2>
        <span class="se-spacer" />
        {rows.length > 0 && (
          <span class="se-note se-twice">
            {rows.length} thing{rows.length === 1 ? "" : "s"}
          </span>
        )}
      </div>
      {error && <ErrorLine text={error} retry={() => void reload()} />}
      {rows.length === 0 ? (
        <p class="se-empty">Nothing needs fixing.</p>
      ) : (
        <div class="se-rows" data-se-rows role="list" aria-label="Fix first">
          {shown.map((row) => (
            <FindingRow
              key={row.key}
              finding={row.finding}
              hostId={row.host_id}
              hostName={row.host_name}
              reload={reload}
              onServer={() => goPart(row.host_id === "opsdesk" ? "opsdesk" : row.host_id)}
              action={
                <button
                  type="button"
                  class="dk-btn"
                  onClick={() => openFinding({ finding: row.finding, hostId: row.host_id, hostName: row.host_name, reload })}
                >
                  {row.finding.fix ? "Fix" : "How to fix"}
                </button>
              }
            />
          ))}
        </div>
      )}
      {rows.length > 8 && (
        <div class="se-inline">
          <button type="button" class="dk-btn" onClick={() => setExpanded((v) => !v)}>
            {expanded ? "Show fewer" : `Show all ${rows.length}`}
          </button>
        </div>
      )}
    </section>
  );
}

function entryFor(data: Overview | null, hostId: string): { entry: ServerEntry | null; isSelf: boolean } {
  const isSelf = isSelfId(hostId);
  if (!data) return { entry: null, isSelf };
  if (isSelf) {
    return {
      isSelf: true,
      entry: {
        host_id: "opsdesk",
        name: "OpsDesk itself",
        findings: data.opsdesk,
        counts: data.opsdesk_counts,
        checked_at: data.updated_at,
        crowdsec: null,
        reachable: true,
        error: "",
      },
    };
  }
  return { entry: data.servers.find((s) => s.host_id === hostId) ?? null, isSelf: false };
}

export function ServerDetail({
  hostId,
  data,
  error,
  reload,
  goPart,
}: {
  hostId: string;
  data: Overview | null;
  error: string;
  reload: () => Promise<void>;
  goPart: GoPart;
}) {
  const { devices } = useDevices();
  const [csToken, setCsToken] = useState(0);
  const [busyFinding, setBusyFinding] = useState("");
  const [actionError, setActionError] = useState("");
  const { entry, isSelf } = entryFor(data, hostId);

  function refreshAll() {
    void reload();
    setCsToken((n) => n + 1);
  }

  async function countAgain(findingId: string) {
    if (!entry) return;
    setBusyFinding(findingId);
    setActionError("");
    try {
      await call("security.unignore", { host_id: entry.host_id, finding: findingId });
      await reload();
    } catch (e) {
      setActionError(errText(e));
    } finally {
      setBusyFinding("");
    }
  }

  if (!data && !error) return <Loading />;
  if (!data) {
    return (
      <section class="se-pane">
        <ErrorLine text={error} retry={() => void reload()} />
      </section>
    );
  }
  if (!entry) {
    return (
      <section class="se-pane">
        <h2>That server is not listed</h2>
        <p class="se-empty">It may have been removed from management.</p>
        <div class="se-inline">
          <button type="button" class="dk-btn" onClick={() => goPart("fixes")}>
            All servers
          </button>
        </div>
      </section>
    );
  }

  const st = stateOf(entry);
  const toFix = entry.findings
    .filter((f) => !f.ignored && (f.tone === "bad" || f.tone === "warn"))
    .sort((a, b) => (a.tone === "bad" ? 0 : 1) - (b.tone === "bad" ? 0 : 1));
  const good = entry.findings.filter((f) => !f.ignored && f.tone === "ok");
  const unknown = entry.findings.filter((f) => !f.ignored && f.tone === "unknown");
  const ignored = entry.findings.filter((f) => f.ignored);
  const rowProps = { hostId: entry.host_id, hostName: entry.name, reload: refreshAll };
  const matchedDevice = devices.find((d) => d.host_id === entry.host_id);

  return (
    <div class="se-pane se-stack">
      <section class="se-pane" aria-labelledby="se-server">
        <div class="se-panehead">
          <h2 id="se-server">{entry.name}</h2>
          <span class="se-twice"><StateTag tone={st.tone}>{st.label}</StateTag></span>
          <span class="se-note">{entry.checked_at ? `Checked ${ago(entry.checked_at)}` : "Not checked yet"}</span>
          <span class="se-spacer" />
          {!isSelf && (
            <button type="button" class="dk-btn se-twice" onClick={() => goPart("fixes")}>
              All servers
            </button>
          )}
        </div>
        {error && <ErrorLine text={error} retry={() => void reload()} />}
        {entry.error && <p class="se-warnline" role="status">{entry.error}</p>}
        {actionError && <p class="se-errline" role="alert">{actionError}</p>}

        <div class="se-panehead">
          <h3 class="se-h3">To fix</h3>
          <span class="se-note">{toFix.length ? `${toFix.length} to fix` : ""}</span>
          <span class="se-spacer" />
          {!!data.ai_ready && !isSelf && toFix.some((f) => !!f.fix) && (
            <button
              type="button"
              class="dk-btn primary"
              onClick={() => openAiServer({ hostId: entry.host_id, hostName: entry.name, reload: refreshAll })}
            >
              Fix with AI
            </button>
          )}
        </div>
        {toFix.length ? (
          <div class="se-rows" data-se-rows role="list" aria-label="To fix">
            {toFix.map((f) => (
              <FindingRow
                key={f.id}
                finding={f}
                {...rowProps}
                action={
                  f.fix ? (
                    <button
                      type="button"
                      class="dk-btn"
                      onClick={() => openFinding({ finding: f, hostId: entry.host_id, hostName: entry.name, reload: refreshAll })}
                    >
                      {f.fix === "host_tools_remove" || f.fix.startsWith("host_tools_remove:") ? "Remove" : "Fix"}
                    </button>
                  ) : undefined
                }
              />
            ))}
          </div>
        ) : (
          <p class="se-empty">Nothing to fix.</p>
        )}
        <details class="se-details">
          <summary>Good ({good.length})</summary>
          {good.length ? (
            <div class="se-rows" data-se-rows role="list" aria-label="Good checks">
              {good.map((f) => (
                <FindingRow key={f.id} finding={f} {...rowProps} />
              ))}
            </div>
          ) : (
            <p class="se-empty">None.</p>
          )}
        </details>
        <details class="se-details">
          <summary>Could not check ({unknown.length})</summary>
          {unknown.length ? (
            <div class="se-rows" data-se-rows role="list" aria-label="Checks not done">
              {unknown.map((f) => (
                <FindingRow key={f.id} finding={f} {...rowProps} />
              ))}
            </div>
          ) : (
            <p class="se-empty">Nothing was missed.</p>
          )}
        </details>
        <details class="se-details">
          <summary>Ignored ({ignored.length})</summary>
          {ignored.length ? (
            <div class="se-rows" data-se-rows role="list" aria-label="Ignored checks">
              {ignored.map((f) => (
                <FindingRow
                  key={f.id}
                  finding={f}
                  {...rowProps}
                  onCountAgain={() => void countAgain(f.id)}
                  action={
                    <button
                      type="button"
                      class="dk-btn"
                      disabled={busyFinding === f.id}
                      onClick={() => void countAgain(f.id)}
                    >
                      {busyFinding === f.id ? "Saving…" : "Count it again"}
                    </button>
                  }
                />
              ))}
            </div>
          ) : (
            <p class="se-empty">No findings are ignored.</p>
          )}
        </details>
      </section>

      {!isSelf && (
        <section class="se-pane" aria-labelledby="se-access">
          <div class="se-panehead">
            <h2 id="se-access">Ways into this server</h2>
          </div>
          <AccessPanel hostId={entry.host_id} onChanged={() => void reload()} />
        </section>
      )}

      {!isSelf && entry.crowdsec && (
        <section class="se-pane" aria-labelledby="se-server-cs">
          <div class="se-panehead">
            <h2 id="se-server-cs">CrowdSec</h2>
            {entry.crowdsec.version && <span class="se-note">{entry.crowdsec.version}</span>}
          </div>
          <Blocked
            key={entry.host_id}
            machines={[{ host_id: entry.host_id, name: entry.name }]}
            single
            token={csToken}
            onChanged={() => void reload()}
          />
        </section>
      )}

      <CvesPanel
        server={{
          id: matchedDevice?.id ?? entry.host_id,
          host_id: entry.host_id,
          name: entry.name,
        }}
      />
    </div>
  );
}
