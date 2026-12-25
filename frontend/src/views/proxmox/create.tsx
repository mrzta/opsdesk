// Windows for making a new container or virtual machine on a Proxmox host.
import { useState } from "preact/hooks";
import { call } from "../../api";
import { bytes } from "../../format";
import { ask } from "../../modal";
import { useDevices } from "../../store";
import {
  nextNumber, storageFor, storageWithMostFree, type PveOptions,
} from "./data";
import { ApplianceList, openIsoDownload } from "./downloads";
import { Check, Field, OptionsGate, Status, useSubmit } from "./bits";
import { CreateMore } from "./create-more";
import { acceptingRisks, useChoices } from "./form";
import type { Values } from "./form/types";

function LimitWarning({ disk, storage, memory, serverMemory }: { disk: number; storage?: PveOptions["storages"][number]; memory: number; serverMemory: number }) {
  const free = storage ? storage.avail || storage.total - storage.used : 0;
  const diskBig = !!storage && disk > 0 && disk * (1 << 30) > free;
  const memBig = serverMemory > 0 && memory * (1 << 20) > serverMemory;
  return (
    <>
      {diskBig && <p class="px-warn">The disk is bigger than the free space on {storage!.storage} ({bytes(free)} free).</p>}
      {memBig && <p class="px-warn">This asks for more memory than the server has ({bytes(serverMemory)}).</p>}
    </>
  );
}

function CtFields({ hostId, node, options, close, onDone }: { hostId: string; node: string; options: PveOptions; close: () => void; onDone?: () => void }) {
  const [extra, setExtra] = useState<Values>({});
  const { choices } = useChoices(hostId, node);
  const [name, setName] = useState("");
  const [template, setTemplate] = useState(options.templates[0]?.volid ?? "");
  const [cores, setCores] = useState("2");
  const [memory, setMemory] = useState("2048");
  const [disk, setDisk] = useState("8");
  const [storage, setStorage] = useState(storageWithMostFree(options, "rootdir"));
  const [vmid, setVmid] = useState(String(nextNumber(options)));
  const [swap, setSwap] = useState("512");
  const [bridge, setBridge] = useState(options.bridges[0] ?? "vmbr0");
  const [vlan, setVlan] = useState("");
  const [netMode, setNetMode] = useState<"dhcp" | "static">("dhcp");
  const [ip, setIp] = useState("");
  const [gw, setGw] = useState("");
  const [sshKey, setSshKey] = useState("");
  const [dns, setDns] = useState("");
  const [onboot, setOnboot] = useState(false);
  const [start, setStart] = useState(false);
  const [privileged, setPrivileged] = useState(false);
  const { busy, error, submit } = useSubmit(close, onDone);
  const chosen = options.storages.find((s) => s.storage === storage);
  const templateStorage = storageFor(options, "vztmpl")[0]?.storage ?? "";
  const noTemplates = options.templates.length === 0;
  return (
    <form
      class="dk-form"
      onSubmit={(e) => {
        e.preventDefault();
        void submit(() => acceptingRisks((accept) => call("proxmox.create_ct", {
          host_id: hostId, node, vmid: Number(vmid), hostname: name.trim(), ostemplate: template,
          storage, disk_gb: Number(disk), cores: Number(cores), memory: Number(memory),
          swap: Number(swap) || 0, bridge, vlan: Number(vlan) || 0,
          ip: netMode === "static" ? ip.trim() : "dhcp", gw: netMode === "static" ? gw.trim() : "",
          ssh_keys: sshKey, nameserver: dns, onboot, start, unprivileged: !privileged,
          ...(Object.keys(extra).length > 0 ? { extra, accept } : {}),
        })));
      }}
    >
      <p class="dk-muted">A container shares the Proxmox kernel. It is lighter than a virtual machine.</p>
      <Field label="Name"><input value={name} onInput={(e) => setName(e.currentTarget.value)} placeholder="web" spellcheck={false} required /></Field>
      {noTemplates ? (
        <div class="px-block">
          <strong>No container templates downloaded yet</strong>
          <p class="dk-muted">Download one now, then create the container.</p>
          <ApplianceList hostId={hostId} node={node} storage={templateStorage} close={close} onDone={onDone} />
        </div>
      ) : (
        <Field label="Template">
          <select value={template} onChange={(e) => setTemplate(e.currentTarget.value)}>
            {options.templates.map((t) => <option key={t.volid} value={t.volid}>{t.name}</option>)}
          </select>
        </Field>
      )}
      {!noTemplates && (
        <>
          <div class="px-formgrid">
            <Field label="Cores"><input inputMode="numeric" value={cores} onInput={(e) => setCores(e.currentTarget.value)} required /></Field>
            <Field label="Memory (MB)"><input inputMode="numeric" value={memory} onInput={(e) => setMemory(e.currentTarget.value)} required /></Field>
            <Field label="Disk size (GB)"><input inputMode="numeric" value={disk} onInput={(e) => setDisk(e.currentTarget.value)} required /></Field>
            <Field label="Storage">
              <select value={storage} onChange={(e) => setStorage(e.currentTarget.value)}>
                {storageFor(options, "rootdir").map((s) => <option key={s.storage} value={s.storage}>{s.storage} ({bytes(s.avail || s.total - s.used)} free)</option>)}
              </select>
            </Field>
          </div>
          <LimitWarning disk={Number(disk) || 0} storage={chosen} memory={Number(memory) || 0} serverMemory={options.memory} />
          <details class="px-more">
            <summary>More options</summary>
            <div class="px-formgrid">
              <Field label="Number"><input inputMode="numeric" value={vmid} onInput={(e) => setVmid(e.currentTarget.value)} /></Field>
              <Field label="Swap (MB)"><input inputMode="numeric" value={swap} onInput={(e) => setSwap(e.currentTarget.value)} /></Field>
              <Field label="Bridge">
                <select value={bridge} onChange={(e) => setBridge(e.currentTarget.value)}>
                  {options.bridges.map((b) => <option key={b} value={b}>{b}</option>)}
                </select>
              </Field>
              <Field label="VLAN (empty for none)"><input inputMode="numeric" value={vlan} onInput={(e) => setVlan(e.currentTarget.value)} /></Field>
              <Field label="Address">
                <select value={netMode} onChange={(e) => setNetMode(e.currentTarget.value as "dhcp" | "static")}>
                  <option value="dhcp">Automatic (DHCP)</option>
                  <option value="static">Fixed address</option>
                </select>
              </Field>
              {netMode === "static" && (
                <>
                  <Field label="Fixed address"><input value={ip} onInput={(e) => setIp(e.currentTarget.value)} placeholder="10.0.0.50/24" spellcheck={false} /></Field>
                  <Field label="Gateway"><input value={gw} onInput={(e) => setGw(e.currentTarget.value)} placeholder="10.0.0.1" spellcheck={false} /></Field>
                </>
              )}
              <Field label="DNS server (optional)"><input value={dns} onInput={(e) => setDns(e.currentTarget.value)} placeholder="1.1.1.1" spellcheck={false} /></Field>
              <Field label="SSH key (optional)" wide>
                <textarea value={sshKey} onInput={(e) => setSshKey(e.currentTarget.value)} rows={2} spellcheck={false} />
              </Field>
            </div>
            <div class="px-checks">
              <Check checked={onboot} onChange={setOnboot}>Start when the server starts</Check>
              <Check checked={start} onChange={setStart}>Start it now</Check>
              <Check checked={privileged} onChange={setPrivileged}>Privileged container (not recommended)</Check>
            </div>
          </details>
          <CreateMore
            hostId={hostId}
            node={node}
            kind="lxc"
            extra={extra}
            onChange={setExtra}
            choices={choices}
            disabled={busy}
          />
          <Status error={error} note="" />
          <p class="dk-muted">No password is set. Use Console to get in.</p>
          <div class="dk-actions">
            <button type="submit" class="dk-btn primary" disabled={busy || !name.trim() || !template}>{busy ? "Starting…" : "Create"}</button>
            <button type="button" class="dk-btn" onClick={close}>Cancel</button>
          </div>
        </>
      )}
      {noTemplates && <div class="dk-actions"><button type="button" class="dk-btn" onClick={close}>Close</button></div>}
    </form>
  );
}

const SYSTEMS = [
  { key: "linux", label: "Linux", ostype: "l26", uefi: false, tpm: false },
  { key: "win11", label: "Windows 11", ostype: "win11", uefi: true, tpm: true },
  { key: "win10", label: "Windows 10 or Server", ostype: "win10", uefi: false, tpm: false },
  { key: "other", label: "Other", ostype: "other", uefi: false, tpm: false },
] as const;

function VmFields({ hostId, hostName, node, options, close, onDone }: {
  hostId: string; hostName: string; node: string; options: PveOptions; close: () => void; onDone?: () => void;
}) {
  const [extra, setExtra] = useState<Values>({});
  const { choices } = useChoices(hostId, node);
  const { devices } = useDevices();
  const address = devices.find((d) => d.managed && d.host_id === hostId && d.address)?.address || hostName;
  const [system, setSystem] = useState<(typeof SYSTEMS)[number]["key"]>("linux");
  const [name, setName] = useState("");
  const [iso, setIso] = useState(options.isos[0]?.volid ?? "");
  const [cores, setCores] = useState("2");
  const [memory, setMemory] = useState("2048");
  const [disk, setDisk] = useState("32");
  const [storage, setStorage] = useState(storageWithMostFree(options, "images"));
  const [vmid, setVmid] = useState(String(nextNumber(options)));
  const [bridge, setBridge] = useState(options.bridges[0] ?? "vmbr0");
  const [vlan, setVlan] = useState("");
  const [onboot, setOnboot] = useState(false);
  const [start, setStart] = useState(false);
  const { busy, error, submit } = useSubmit(close, onDone);
  const sys = SYSTEMS.find((s) => s.key === system)!;
  const windows = system === "win11" || system === "win10";
  const chosen = options.storages.find((s) => s.storage === storage);
  function chooseSystem(next: (typeof SYSTEMS)[number]["key"]) {
    setSystem(next);
    const win = next === "win11" || next === "win10";
    if (memory === "2048" || memory === "4096") setMemory(win ? "4096" : "2048");
    if (disk === "32" || disk === "64") setDisk(win ? "64" : "32");
  }
  return (
    <form
      class="dk-form"
      onSubmit={(e) => {
        e.preventDefault();
        void submit(() => acceptingRisks((accept) => call("proxmox.create_vm", {
          host_id: hostId, node, vmid: Number(vmid), name: name.trim(), ostype: sys.ostype,
          storage, disk_gb: Number(disk), cores: Number(cores), memory: Number(memory),
          bridge, vlan: Number(vlan) || 0, iso, uefi: sys.uefi, tpm: sys.tpm, onboot, start,
          ...(Object.keys(extra).length > 0 ? { extra, accept } : {}),
        })));
      }}
    >
      <Field label="Name"><input value={name} onInput={(e) => setName(e.currentTarget.value)} placeholder="web-vm" spellcheck={false} required /></Field>
      <div class="px-formgrid">
        <Field label="System">
          <select value={system} onChange={(e) => chooseSystem(e.currentTarget.value as (typeof SYSTEMS)[number]["key"])}>
            {SYSTEMS.map((s) => <option key={s.key} value={s.key}>{s.label}</option>)}
          </select>
        </Field>
        <Field label="System image (ISO)">
          {options.isos.length > 0 ? (
            <select value={iso} onChange={(e) => setIso(e.currentTarget.value)}>
              <option value="">None, install later</option>
              {options.isos.map((i) => <option key={i.volid} value={i.volid}>{i.name}</option>)}
            </select>
          ) : (
            <span class="dk-muted">
              No system images yet.{" "}
              <button type="button" class="dk-link" onClick={() => (close(), openIsoDownload({ hostId, hostName, node, onDone }))}>Add a system image (ISO)</button>
            </span>
          )}
        </Field>
      </div>
      {windows && <p class="dk-muted">Windows needs the VirtIO driver ISO to see the disk.</p>}
      <div class="px-formgrid">
        <Field label="Cores"><input inputMode="numeric" value={cores} onInput={(e) => setCores(e.currentTarget.value)} required /></Field>
        <Field label="Memory (MB)"><input inputMode="numeric" value={memory} onInput={(e) => setMemory(e.currentTarget.value)} required /></Field>
        <Field label="Disk size (GB)"><input inputMode="numeric" value={disk} onInput={(e) => setDisk(e.currentTarget.value)} required /></Field>
        <Field label="Storage">
          <select value={storage} onChange={(e) => setStorage(e.currentTarget.value)}>
            {storageFor(options, "images").map((s) => <option key={s.storage} value={s.storage}>{s.storage} ({bytes(s.avail || s.total - s.used)} free)</option>)}
          </select>
        </Field>
      </div>
      <LimitWarning disk={Number(disk) || 0} storage={chosen} memory={Number(memory) || 0} serverMemory={options.memory} />
      <details class="px-more">
        <summary>More options</summary>
        <div class="px-formgrid">
          <Field label="Number"><input inputMode="numeric" value={vmid} onInput={(e) => setVmid(e.currentTarget.value)} /></Field>
          <Field label="Bridge">
            <select value={bridge} onChange={(e) => setBridge(e.currentTarget.value)}>
              {options.bridges.map((b) => <option key={b} value={b}>{b}</option>)}
            </select>
          </Field>
          <Field label="VLAN (empty for none)"><input inputMode="numeric" value={vlan} onInput={(e) => setVlan(e.currentTarget.value)} /></Field>
        </div>
        <div class="px-checks">
          <Check checked={onboot} onChange={setOnboot}>Start when the server starts</Check>
          <Check checked={start} onChange={setStart}>Start it now</Check>
        </div>
      </details>
      <CreateMore
        hostId={hostId}
        node={node}
        kind="qemu"
        extra={extra}
        onChange={setExtra}
        choices={choices}
        disabled={busy}
      />
      <Status error={error} note="" />
      <p class="dk-muted">
        The screen of a virtual machine is opened in Proxmox itself.{" "}
        <a href={`https://${address}:8006`} target="_blank" rel="noopener noreferrer">https://{address}:8006</a>
      </p>
      <div class="dk-actions">
        <button type="submit" class="dk-btn primary" disabled={busy || !name.trim()}>{busy ? "Starting…" : "Create"}</button>
        <button type="button" class="dk-btn" onClick={close}>Cancel</button>
      </div>
    </form>
  );
}

export function openCreateCt(ctx: { hostId: string; hostName: string; node: string; onDone?: () => void }) {
  void ask<void>("New container", (close) => (
    <OptionsGate hostId={ctx.hostId} node={ctx.node}>
      {(options) => <CtFields hostId={ctx.hostId} node={ctx.node} options={options} close={() => close()} onDone={ctx.onDone} />}
    </OptionsGate>
  ), true);
}

export function openCreateVm(ctx: { hostId: string; hostName: string; node: string; onDone?: () => void }) {
  void ask<void>("New virtual machine", (close) => (
    <OptionsGate hostId={ctx.hostId} node={ctx.node}>
      {(options) => <VmFields hostId={ctx.hostId} hostName={ctx.hostName} node={ctx.node} options={options} close={() => close()} onDone={ctx.onDone} />}
    </OptionsGate>
  ), true);
}
