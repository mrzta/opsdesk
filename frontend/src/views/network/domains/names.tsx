// The names in one private domain, and the form for one name. Names made by OpsDesk for devices and
// apps are labelled and fixed; yours can be changed or deleted.
import { useEffect, useState } from "preact/hooks";
import { ask } from "../../../modal";
import { loadNetwork, useDevices, useNetwork } from "../../../store";
import type { DnsRecord } from "../../../types";
import { Skeleton } from "../../../ui";
import { Confirm, errMessage, op, Status, useAction } from "../common";
import { openAdd } from "./add-window";
import { fullName, ownerZone, relName, type DomainInfo } from "./data";
import { clean, machineAddress, machineAt, madeBy, recordType } from "./kinds";
import { domainsChanged } from "./use-domains";

export function NameForm({
  zone,
  zones,
  record,
  close,
  onSaved,
}: {
  zone: string; // the private domain chosen already
  zones: string[];
  record?: DnsRecord;
  close: (v?: void) => void;
  onSaved: (message: string, zone: string) => void | Promise<void>;
}) {
  const { devices } = useDevices();
  const [inZone, setInZone] = useState(zone || zones[0] || "");
  const [name, setName] = useState(record ? relName(record.domain, zone) || zone : "");
  const [answer, setAnswer] = useState(record?.answer ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const machines = devices.filter(machineAddress).sort((a, b) => a.name.localeCompare(b.name));
  const picked = machines.find((d) => machineAddress(d) === answer.trim());
  // A full name in one of your private domains is taken as it is; anything else goes in the chosen one.
  const typed = clean(name);
  const full = !typed ? "" : ownerZone(typed, zones) ? typed : fullName(typed, inZone);

  async function submit(e: Event) {
    e.preventDefault();
    setBusy(true);
    setError("");
    const target = answer.trim();
    const rtype = recordType(target);
    try {
      if (record) {
        await op("dns.zone_update_record", { name: record.domain, answer: record.answer, new_name: full, new_answer: target, rtype });
      } else {
        await op("dns.zone_add_record", { name: full, answer: target, rtype });
      }
      await onSaved(record ? `Saved ${full}.` : `Added ${full}.`, ownerZone(full, zones) || inZone);
      close();
    } catch (x) {
      setError(errMessage(x));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div class="dom-win">
      <form class="net-form" onSubmit={submit} autoComplete="off">
        {!record && zones.length > 1 && (
          <label class="field">
            <span>Private domain</span>
            <select value={inZone} onChange={(e) => setInZone(e.currentTarget.value)}>
              {zones.map((z) => <option key={z} value={z}>{z}</option>)}
            </select>
          </label>
        )}
        <label class="field">
          <span>Name</span>
          <input required autoCapitalize="none" autoComplete="off" spellcheck={false} value={name} placeholder="nas" onInput={(e) => setName(e.currentTarget.value)} />
          <small class="muted">{full ? `${full}, on your VPN only.` : `For example nas, which becomes nas.${inZone}.`}</small>
        </label>
        {machines.length > 0 && (
          <label class="field">
            <span>Points to</span>
            <select value={picked ? machineAddress(picked) : ""} onChange={(e) => setAnswer(e.currentTarget.value)}>
              <option value="">An address I type</option>
              {machines.map((d) => <option key={d.id} value={machineAddress(d)}>{d.name} ({machineAddress(d)})</option>)}
            </select>
          </label>
        )}
        <label class="field">
          <span>{machines.length ? "Address" : "Points to"}</span>
          <input required autoCapitalize="none" autoComplete="off" spellcheck={false} value={answer} placeholder="10.8.0.20" onInput={(e) => setAnswer(e.currentTarget.value)} />
          <small class="muted">An address on the VPN or your home network, or another of your private names.</small>
        </label>
        {error && <p class="error" role="alert">{error}</p>}
        <div class="btn-row">
          <button type="button" class="btn secondary" disabled={busy} onClick={() => close()}>Cancel</button>
          <button type="submit" class="btn" disabled={busy || !full || !answer.trim()}>{busy ? "Saving…" : record ? "Save name" : "Add name"}</button>
        </div>
      </form>
    </div>
  );
}

export function NamesTab({ domain, enabled }: { domain: DomainInfo; enabled: boolean }) {
  const { network, error, timedOut } = useNetwork();
  const { devices } = useDevices();
  const internal = network?.dns.internal;
  const act = useAction();
  const [saved, setSaved] = useState("");
  useEffect(() => void loadNetwork(), []);

  if (!internal) {
    const failed = error || (timedOut ? "The server did not answer." : "");
    return (
      <section class="pn dom-panel" aria-label="Names">
        {failed ? (
          <p class="error" role="alert">
            {failed}{" "}
            <button type="button" class="btn-link" onClick={() => void loadNetwork()}>Try again</button>
          </p>
        ) : (
          <Skeleton rows={4} label="Reading names" />
        )}
      </section>
    );
  }
  const zones = internal.zones;
  const records = zones.length ? internal.records.filter((r) => ownerZone(r.domain, zones) === domain.zone) : internal.records;

  const edit = (r: DnsRecord) => {
    setSaved("");
    void ask<void>(`Edit ${r.domain}`, (close) => (
      <div class="web">
        <NameForm
          zone={domain.zone}
          zones={zones}
          record={r}
          close={close}
          onSaved={(message) => {
            setSaved(message);
            domainsChanged();
          }}
        />
      </div>
    ));
  };
  const change = async (fn: () => Promise<unknown>, done: string) => {
    setSaved("");
    await act.run(fn, () => done);
    domainsChanged();
  };

  return (
    <section class="pn dom-panel" aria-label="Names">
      <div class="pn-h">
        <h2 class="ph-section">Names</h2>
        <button type="button" class="btn dom-add-one" onClick={() => void openAdd("name", domain.zone)}>Add a name</button>
      </div>
      {!enabled && (
        <p class="pad muted">
          Private names are turned off, so these names don't answer.{" "}
          <button
            type="button"
            class="btn-link"
            disabled={act.busy}
            onClick={() => void change(() => op("dns.zone_enable", { zone: internal.zone || domain.zone }), "Private names are on.")}
          >
            Turn them on
          </button>
        </p>
      )}
      {enabled && (internal.drift_add > 0 || internal.drift_remove > 0) && (
        <p class="pad muted">
          The server's list is out of step ({internal.drift_add} to add, {internal.drift_remove} to remove).{" "}
          <button type="button" class="btn-link" disabled={act.busy} onClick={() => void change(() => op("dns.zone_reconcile"), "Names brought up to date.")}>
            Bring it up to date
          </button>
        </p>
      )}
      <Status error={act.error} note={act.note || saved} />
      {!records.length ? (
        <p class="pad muted">No names in this domain yet.</p>
      ) : (
        <div class="dom-tw">
          <table class="dom-table dom-names" aria-label={`Names in ${domain.zone}`}>
            <thead>
              <tr>
                <th>Name</th>
                <th>Goes to</th>
                <th>Made by</th>
                <th><span class="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              {records.map((r) => {
                const by = madeBy(r, devices);
                const machine = machineAt(r.answer, devices);
                return (
                  <tr key={`${r.domain}|${r.answer}|${r.kind}|${r.source}`} class="dom-row">
                    <td class="dom-nm"><strong>{r.domain}</strong></td>
                    <td class="dom-val">
                      <span class="mono">{r.answer}</span>
                      {machine && <span class="dom-note">{machine}</span>}
                    </td>
                    <td>
                      {by.who}
                      {by.why && <span class="dom-note">{by.why}</span>}
                    </td>
                    <td class="dom-acts">
                      {r.source === "manual" && (
                        <span class="dom-rowacts">
                          <button type="button" class="bt" disabled={act.busy} onClick={() => edit(r)}>Edit</button>
                          <Confirm
                            label="Delete"
                            title={`Delete ${r.domain}?`}
                            confirmLabel="Delete"
                            secondary
                            busy={act.busy}
                            onConfirm={() => change(() => op("dns.zone_delete_record", { name: r.domain, answer: r.answer }), "Deleted.")}
                          >
                            Devices will stop finding this name.
                          </Confirm>
                        </span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
