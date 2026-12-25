// One guest at a glance: what it is made of, what it uses, and where it stands.
import type { ComponentChildren } from "preact";
import { ago, bytes, dur } from "../../format";
import { truthy, type GuestRow, type PveGuestDetail, type PveLiveGuest } from "./data";

function Fact({ label, children, wide = false }: { label: string; children: ComponentChildren; wide?: boolean }) {
  return (
    <div class={`px-fact${wide ? " px-wide" : ""}`}>
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

export function Overview({ g, detail, live }: { g: GuestRow; detail: PveGuestDetail; live?: PveLiveGuest }) {
  const cfg = detail.config;
  const running = g.status === "running";
  const cpu = live && running ? `${Math.round(live.cpu * 1000) / 10}% of ${live.maxcpu}` : "—";
  const mem = live && running ? `${bytes(live.mem)} of ${bytes(live.maxmem)}` : bytes(Number(cfg.memory || 0) * (1 << 20));
  const diskTotal = live?.maxdisk || detail.disks.reduce((n, d) => n + (d.cdrom ? 0 : d.size), 0);
  const disk = live && running ? `${bytes(live.disk)} of ${bytes(live.maxdisk)}` : bytes(diskTotal);
  const addresses = detail.ips.length ? detail.ips.join(", ") : running ? "None reported" : "Only while running";
  const tags = String(cfg.tags || "").split(";").filter(Boolean).join(", ") || "—";
  const job = g.job ? `${g.job.schedule || "Scheduled"} to ${g.job.storage || "backup"}` : "None";
  return (
    <section class="px-section" aria-label="Overview">
      <dl class="px-facts">
        <Fact label="Processor">{cpu}</Fact>
        <Fact label="Memory">{mem}</Fact>
        <Fact label="Disk">{disk}</Fact>
        <Fact label="Network in">{live ? bytes(live.netin) : "—"}</Fact>
        <Fact label="Network out">{live ? bytes(live.netout) : "—"}</Fact>
        <Fact label="Uptime">{live?.uptime ? dur(live.uptime) : "—"}</Fact>
        <Fact label="Addresses">{addresses}</Fact>
        <Fact label="Starts with the server">{truthy(cfg.onboot) ? "Yes" : "No"}</Fact>
        <Fact label="Backup schedule">{job}</Fact>
        <Fact label="Last backup">
          {g.backup?.last ? ago(g.backup.last) : <span class="px-warn">Never</span>}
        </Fact>
        <Fact label="Description" wide>{String(cfg.description || "—")}</Fact>
        <Fact label="Tags" wide>{tags}</Fact>
      </dl>
    </section>
  );
}
