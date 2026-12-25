// A private domain's settings: device names in it, private names on or off, and removing it.
import { navigate } from "../../../router";
import { useNetwork } from "../../../store";
import { Confirm, op, Status, useAction } from "../common";
import type { DomainInfo } from "./data";
import { domainsChanged } from "./use-domains";

export function SettingsTab({ domain: d, enabled, onReload }: { domain: DomainInfo; enabled: boolean; onReload: () => Promise<void> | void }) {
  const { network } = useNetwork();
  const act = useAction();
  const run = (fn: () => Promise<unknown>, done: string) =>
    act.run(
      async () => {
        await fn();
        await onReload();
        return true;
      },
      () => done,
    );

  return (
    <section class="pn dom-panel" aria-label={`Settings for ${d.zone}`}>
      <Status error={act.error} note={act.note} />
      <div class="dom-setting">
        <div>
          <strong>Device names</strong>
          <p class="muted">
            {d.main
              ? "This is your main domain: your VPN devices have names in it, and OpsDesk's own address is here."
              : d.devices
                ? "Your VPN devices have names in this domain."
                : "Your VPN devices have no names in this domain."}
          </p>
        </div>
        {!d.main && (
          <button
            type="button"
            class="btn secondary"
            disabled={act.busy}
            onClick={() =>
              void run(() => op("domains.set", { domain: d.zone, devices: !d.devices }), d.devices ? "Device names are removed." : "Device names are added.")
            }
          >
            {d.devices ? "Remove device names" : "Add device names"}
          </button>
        )}
      </div>
      <div class="dom-setting">
        <div>
          <strong>Private names</strong>
          <p class="muted">{enabled ? "On, for every private domain." : "Off: no private name answers. Your names are kept."}</p>
        </div>
        {enabled ? (
          <Confirm
            label="Turn off private names"
            title="Turn off private names?"
            confirmLabel="Turn off"
            secondary
            busy={act.busy}
            onConfirm={async () => !!(await run(() => op("dns.zone_disable"), "Private names are off."))}
          >
            Devices stop finding the names in all your private domains. The names are kept.
          </Confirm>
        ) : (
          <button
            type="button"
            class="btn secondary"
            disabled={act.busy}
            onClick={() => void run(() => op("dns.zone_enable", { zone: network?.dns.internal.zone || d.zone }), "Private names are on.")}
          >
            Turn on private names
          </button>
        )}
      </div>
      {!d.main && (
        <div class="dom-setting">
          <div>
            <strong>Remove this domain</strong>
            <p class="muted">Nothing changes at Cloudflare.</p>
          </div>
          <Confirm
            label="Remove"
            title={`Remove ${d.zone}?`}
            confirmLabel="Remove"
            secondary
            busy={act.busy}
            onConfirm={async () => {
              // Not read again here: this page would say the domain is missing before leaving it.
              if (!(await act.run(() => op("domains.remove", { domain: d.zone })))) return false;
              navigate("/network/domains");
              domainsChanged();
              return true;
            }}
          >
            Its {d.names ? `${d.names} names, ` : ""}key and certificate are deleted from this server.
          </Confirm>
        </div>
      )}
    </section>
  );
}
