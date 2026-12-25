// Folders this machine shares or mounts.
import { useState } from "preact/hooks";
import { read } from "../../../src/api";
import { loadDeviceJobs, useMountJobs, type MountRow } from "../../../src/device-store";
import { ago } from "../../../src/format";
import type { Tone } from "../../../src/types";
import { goMachine } from "../../nav";
import { errText } from "../../pieces";
import { AddMount } from "./mount-add";
import { Btn, confirmAsk, Facts, op, Said, Split, useAct, type Item } from "./parts";
import type { SectionProps } from "./types";

const tone = (s: string): Tone => (s === "mounted" ? "ok" : s === "error" ? "bad" : s === "applying" || s === "removing" ? "idle" : "warn");

function Mount({ m }: { m: MountRow }) {
  const [said, setSaid] = useState("");
  const look = () =>
    read<{ mount: unknown }>("mounts.detail", { mount_id: m.id }).then((r) => setSaid(r.mount ? "The record is up to date." : "The mount record is no longer there."), (e) => setSaid(errText(e)));
  const end = (name: string, id: string, path: string) => (
    <>
      <button type="button" class="dk-link" onClick={() => goMachine(id)}>{name}</button>: {path}
    </>
  );
  return (
    <>
      <Facts rows={[
        ["State", m.state],
        ["From", end(m.source_name, m.source_device_id, m.source_path)],
        ["To", end(m.dest_name, m.dest_device_id, m.dest_path)],
        ["Protocol", `${m.protocol === "nfs" ? "NFS" : "Samba (CIFS)"}, ${m.access === "rw" ? "read and write" : "read only"}`],
        ["Owner", `${m.owner_user || "root"}${m.owner_uid !== null ? ` (${m.owner_uid}:${m.owner_gid ?? ""})` : ""}`],
        ["Permanent", m.permanent ? `Yes (/etc/fstab)${m.boot_only_vpn ? ", waits for the VPN" : ""}` : "No, temporary"],
        ["Checked", `${m.checked_at ? ago(m.checked_at) : "Never"}${m.state_detail ? `, ${m.state_detail}` : ""}`],
      ]} />
      {m.fstab && <><span class="dk-muted">In /etc/fstab</span><pre class="mt-pre">{m.fstab}</pre></>}
      {m.source_lines.length > 0 && <><span class="dk-muted">On {m.source_name}</span><pre class="mt-pre">{m.source_lines.join("\n")}</pre></>}
      {m.source_steps.length > 0 && <><span class="dk-muted">Done on {m.source_name}</span><pre class="mt-pre">{m.source_steps.join("\n")}</pre></>}
      {m.dest_steps.length > 0 && <><span class="dk-muted">Done on {m.dest_name}</span><pre class="mt-pre">{m.dest_steps.join("\n")}</pre></>}
      <Btn onClick={() => void look()}>Read the record again</Btn>
      {said && <p class="dk-muted" role="status">{said}</p>}
    </>
  );
}

export function Shares({ device, detail, reload }: SectionProps) {
  const jobs = useMountJobs().filter((j) => j.state === "running");
  const act = useAct(async () => {
    await loadDeviceJobs();
    reload();
  });
  const [adding, setAdding] = useState(false);
  const shares = detail.shares;
  if (!shares) return <p class="dk-muted">No folder information for this machine.</p>;
  const hosts = shares.hosts;

  if (adding) return <AddMount device={device} hosts={hosts} act={act} close={() => setAdding(false)} />;

  const items: Item[] = [
    ...jobs.map((j): Item => ({ id: j.id, group: "Running now", title: j.label, tone: "idle", detail: () => <p role="status">{j.detail}</p> })),
    ...[...shares.mounts]
      .sort((a, b) => Number(tone(a.state) === "ok") - Number(tone(b.state) === "ok"))
      .map((m): Item => {
        const busy = act.busy || m.state === "applying" || m.state === "removing";
        const check = { label: "Check now", disabled: busy, run: () => void act.run(() => op("mounts.check", { mount_id: m.id }), "Mount checked.") };
        const remove = {
          label: "Remove mount",
          danger: true,
          disabled: busy,
          run: () =>
            void confirmAsk(
              `Remove mount ${m.dest_path}?`,
              `Unmounts it on ${m.dest_name}, removes it from /etc/fstab and removes the share${m.has_firewall ? " and firewall rule" : ""} on ${m.source_name}. No data is deleted; installed packages stay.`,
              "Remove",
              true,
            ).then((ok) => ok && act.run(() => op("mounts.remove", { mount_id: m.id }), "Removing the mount…")),
        };
        return {
          id: m.id,
          group: "Folders",
          title: m.role === "shares" ? m.source_path : m.dest_path,
          sub: m.role === "shares" ? `Shared to ${m.dest_name}` : `From ${m.source_name}`,
          tone: tone(m.state),
          fix: check,
          menu: [remove],
          del: remove,
          detail: () => (
            <>
              <Mount m={m} />
              <Btn disabled={busy} onClick={remove.run}>Remove mount</Btn>
            </>
          ),
        };
      }),
  ];
  return (
    <>
      <Said act={act} />
      <Split
        label="Shared and mounted folders"
        items={items}
        empty={`${device.name} neither shares nor mounts a folder yet.${hosts.length < 2 ? " Add another managed server first to share folders between servers." : ""}`}
        top={hosts.length >= 2 ? <Btn onClick={() => setAdding(true)}>Add a mount</Btn> : undefined}
      />
    </>
  );
}
