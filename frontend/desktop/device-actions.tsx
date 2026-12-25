// Restart and the other actions a machine supports, each through the website's own operation.
import { useCallback, useEffect, useState } from "preact/hooks";
import { call, read } from "../src/api";
import { confirmed } from "../src/confirm-you";
import type { DeviceDetail } from "../src/device-store";
import { ask } from "../src/modal";
import { isWindowsPc, type Device } from "../src/types";
import type { PolicyRow } from "../src/views/updates/common";
import { notConnected } from "./panes/source";
import { errText } from "./pieces";
import "./screens/devices/device-actions.css";
import { MachineMenu, type ShellMenuAt } from "./screens/shelltools";

type Spec = {
  title: string;
  lead: string;
  operation: string;
  input: Record<string, unknown>;
  button: string;
  typeName?: string;
  confirm?: string; // what the server checks, when the name shown is a display name
  timeLabel?: string;
  reasonLabel?: string;
  danger?: boolean;
};

function ActionDialog({ spec, close }: { spec: Spec; close: (ok?: boolean) => void }) {
  const [typed, setTyped] = useState("");
  const [when, setWhen] = useState("");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const ready =
    (!spec.typeName || typed.trim() === spec.typeName) &&
    (!spec.timeLabel || !!when) &&
    (!spec.reasonLabel || !!reason.trim()) &&
    !busy;

  async function submit(event: Event) {
    event.preventDefault();
    if (!ready) return;
    setBusy(true);
    setError("");
    const input: Record<string, unknown> = { ...spec.input };
    if (spec.typeName) input.confirm = spec.confirm || typed.trim();
    if (spec.timeLabel) input.at_raw = when;
    if (spec.reasonLabel) input.override = reason.trim();
    try {
      await confirmed(() => call(spec.operation, input));
      close(true);
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form class="dk-form" onSubmit={(e) => void submit(e)}>
      <p>{spec.lead}</p>
      {spec.typeName && (
        <label class="dk-field">
          <span>Type <strong>{spec.typeName}</strong> to confirm</span>
          <input
            value={typed}
            autoComplete="off"
            required
            autoFocus
            onInput={(e) => setTyped(e.currentTarget.value)}
          />
        </label>
      )}
      {spec.timeLabel && (
        <label class="dk-field">
          <span>{spec.timeLabel}</span>
          <input type="datetime-local" value={when} required onInput={(e) => setWhen(e.currentTarget.value)} />
        </label>
      )}
      {spec.reasonLabel && (
        <label class="dk-field">
          <span>{spec.reasonLabel}</span>
          <input value={reason} maxLength={200} required onInput={(e) => setReason(e.currentTarget.value)} />
        </label>
      )}
      {error && <p class="dk-err" role="alert">{error}</p>}
      <div class="dk-actions">
        <button type="submit" class={`dk-btn ${spec.danger ? "danger" : "primary"}`} disabled={!ready}>
          {busy ? "Working…" : spec.button}
        </button>
        <button type="button" class="dk-btn" disabled={busy} onClick={() => close()}>
          Cancel
        </button>
      </div>
    </form>
  );
}

function askAction(spec: Spec): Promise<boolean | undefined> {
  return ask<boolean>(spec.title, (close) => <ActionDialog spec={spec} close={close} />);
}

/** Restart and the machine's one More menu. */
export function MachineActions({
  device,
  detail,
  menu,
  setMenu,
  onChanged,
  onStatus,
}: {
  device: Device;
  detail: DeviceDetail | null;
  menu: ShellMenuAt | null; // also opened by a right click on the machine's name
  setMenu: (at: ShellMenuAt | null) => void;
  onChanged: () => void;
  onStatus: (text: string, bad?: boolean) => void;
}) {
  const pc = isWindowsPc(device) || !!detail?.health?.windows;
  const managed = device.managed && !!device.host_id;
  const canAct = managed && (!pc || (device.state.key !== "not_connected" && device.state.key !== "down"));
  const hostId = device.host_id;
  const [planned, setPlanned] = useState(false); // a restart is planned on this server
  const name = device.name;
  const freeze = detail?.updates?.freeze;
  const why = freeze
    ? `Why restart outside the pause${freeze.reason ? ` (${freeze.reason})` : ""}?`
    : undefined;
  const [busy, setBusy] = useState(false);
  const closeMenu = useCallback(() => setMenu(null), []);

  // Until OpsDesk's own server is connected, these could only reach its container.
  const restarts = canAct && !notConnected(device);

  async function direct(operation: string, input: Record<string, unknown>, done: string) {
    setBusy(true);
    onStatus("");
    try {
      await confirmed(() => call(operation, input));
      onChanged();
      onStatus(done);
    } catch (e) {
      onStatus(errText(e), true);
    } finally {
      setBusy(false);
    }
  }

  function restartSpec(): Spec {
    if (pc) {
      return {
        title: `Restart ${name}?`,
        lead: `${name} gets 60 seconds' notice before it is restarted.`,
        typeName: name,
        confirm: device.host_name,
        operation: "agent.restart",
        input: { host_id: hostId, delay: 60 },
        button: "Restart",
        danger: true,
      };
    }
    return {
      title: `Restart ${name}?`,
      lead: `Every service and container on ${name} stops while it restarts.${device.this_server ? " OpsDesk runs on this server: OpsDesk and the VPN are away until it is up." : ""}`,
      typeName: name,
      confirm: device.host_name,
      reasonLabel: why,
      operation: "patching.reboot_now",
      input: { host_id: hostId },
      button: "Restart",
      danger: true,
    };
  }

  // Asked when the menu opens. When it can't be read, the way to cancel stays.
  useEffect(() => {
    if (!menu || pc || !restarts || !hostId) return;
    read<{ hosts: PolicyRow[] }>("patching.policies_fleet").then(
      (r) => setPlanned(!!r.hosts.find((h) => h.host_id === hostId)?.reboot_at),
      () => setPlanned(true),
    );
  }, [!!menu, hostId]);

  const items = !restarts ? [] : pc
    ? [
        {
          label: "Shut down",
          run: () => {
            onStatus("");
            void askAction({
              title: `Shut down ${name}?`,
              lead: `${name} gets 60 seconds' notice before it is shut down.`,
              typeName: name,
              confirm: device.host_name,
              operation: "agent.shutdown",
              input: { host_id: hostId, delay: 60 },
              button: "Shut down",
              danger: true,
            }).then((ok) => {
              if (!ok) return;
              onChanged();
              onStatus("Shut down requested.");
            });
          },
        },
        { label: "Lock", run: () => void direct("agent.lock", { host_id: hostId }, "Lock requested.") },
        {
          label: "Cancel restart",
          run: () => void direct("agent.cancel_power", { host_id: hostId }, "Restart or shutdown cancelled."),
        },
      ]
    : [
        {
          label: "Schedule a restart",
          run: () => {
            onStatus("");
            void askAction({
              title: `Schedule a restart on ${name}?`,
              lead: `Choose when ${name} restarts. Every service and container on it stops while it restarts.`,
              timeLabel: "Date and time",
              reasonLabel: why,
              operation: "patching.reboot_schedule",
              input: { host_id: hostId },
              button: "Schedule",
            }).then((ok) => {
              if (!ok) return;
              onChanged();
              onStatus("Restart scheduled.");
            });
          },
        },
        ...(planned
          ? [{ label: "Cancel scheduled restart", run: () => void direct("patching.reboot_cancel", { host_id: hostId }, "Scheduled restart cancelled.") }]
          : []),
      ];

  return (
    <div class="dk-headacts ma-actions">
      {restarts && (
        <button
          type="button"
          class="dk-btn"
          disabled={busy}
          onClick={() => {
            onStatus("");
            void askAction(restartSpec()).then((ok) => {
              if (!ok) return;
              onChanged();
              onStatus("Restart requested.");
            });
          }}
        >
          Restart
        </button>
      )}
      <button
        type="button"
        class="dk-btn"
        aria-haspopup="menu"
        aria-expanded={!!menu}
        onClick={(e) => {
          const r = e.currentTarget.getBoundingClientRect();
          setMenu({ x: r.left, y: r.bottom + 4 });
        }}
      >
        More
      </button>
      {menu && <MachineMenu device={device} at={menu} onClose={closeMenu} onPage extra={items.map((i) => ({ ...i, disabled: busy }))} />}
    </div>
  );
}
