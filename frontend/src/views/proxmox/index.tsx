// The Proxmox screen: servers and guests on the left; the chosen guest, storage or server on the right.
// The selection lives in the address, as on the web page (/devices/proxmox[/storage|/tasks|/<host>/<kind>/<vmid>[/tab]]).
import { useEffect, useRef, useState } from "preact/hooks";
import { useSearch, navigate } from "../../router";
import { IN_APP } from "../../api";
import {
  guestName, guestPath, hostPath, keepHostOf, parsePath, pickHost, show, useHostData, useHostViews, usePveHosts,
} from "./data";
import { Tree } from "./tree";
import { Server } from "./server";
import { PageHead } from "../../page-head";
import { GuestScreen } from "./guest";
import { Nothing, Wait } from "./bits";
import "./proxmox.css";

export function Screen({ path }: { path: string }) {
  const search = new URLSearchParams(useSearch());
  const place = parsePath(path);
  const [gen, setGen] = useState(0);
  const hosts = usePveHosts();
  const views = useHostViews(hosts.hosts, gen);
  const wanted = place.guest?.hostId ?? search.get("host") ?? "";
  const selected = place.guest
    ? hosts.hosts?.find((h) => h.host_id === place.guest!.hostId) ?? null
    : pickHost(hosts.hosts, wanted) ?? null;
  const hostId = selected?.host_id ?? place.guest?.hostId ?? "";
  const data = useHostData(hostId, gen);
  const keepHost = keepHostOf(selected, hosts.hosts, search.get("host") ?? "");
  const guestKey = place.guest ? `${place.guest.hostId}:${place.guest.kind}:${place.guest.vmid}` : "";
  const changed = () => setGen((n) => n + 1);
  const detail = useRef<HTMLElement>(null);
  useEffect(() => {
    // A newly picked row starts at its top, also when it was picked from far down the list.
    if (detail.current && detail.current.getBoundingClientRect().top < 0) detail.current.scrollIntoView();
  }, [path]);
  const count = (pick: "guests" | "running") => (hosts.hosts ?? []).reduce((n, h) => n + h[pick], 0);
  const status = hosts.hosts?.length ? `${count("running")} of ${count("guests")} containers and virtual machines running` : "";

  const selectedValue = place.guest
    ? guestPath(place.guest.hostId, place.guest.kind, place.guest.vmid)
    : hostPath(hostId, place.part);

  return (
    <div>
      <PageHead title="Proxmox" status={status} />
      <div class="px-screen ph-split">
      {!IN_APP && (
      <div class="px-mobile-pick">
        <select
          aria-label="Proxmox server or guest"
          value={selectedValue}
          onChange={(e) => {
            const v = e.currentTarget.value;
            if (v && v !== selectedValue) show(v);
          }}
        >
          {(hosts.hosts ?? []).map((h) => (
            <optgroup key={h.host_id} label={h.name}>
              <option value={hostPath(h.host_id, place.part)}>{h.name}</option>
              {(views[h.host_id]?.guests ?? []).map((g) => (
                <option key={`${h.host_id}:${g.kind}:${g.vmid}`} value={guestPath(h.host_id, g.kind, g.vmid)}>
                  {guestName(g)} ({g.kind === "qemu" ? "VM" : "CT"} {g.vmid})
                </option>
              ))}
            </optgroup>
          ))}
        </select>
      </div>
      )}
      <aside class="px-side" aria-label="Proxmox servers and guests">
        <Tree
          hosts={hosts.hosts}
          loaded={hosts.loaded}
          error={hosts.error}
          reload={hosts.reload}
          views={views}
          selectedHost={hostId}
          selectedGuest={guestKey}
          part={place.part}
          stats={data.stats}
          changed={changed}
        />
      </aside>
      <section class="px-detail" aria-label="Proxmox" ref={detail}>
        {place.guest ? (
          <GuestScreen
            hostId={place.guest.hostId}
            kind={place.guest.kind}
            vmid={place.guest.vmid}
            tab={place.guest.tab}
            data={data}
            keepHost={keepHost}
            changed={changed}
          />
        ) : hosts.error ? (
          <p class="dk-err" role="alert">
            {hosts.error} <button type="button" class="dk-link" onClick={hosts.reload}>Try again</button>
          </p>
        ) : !hosts.loaded && !hosts.hosts ? (
          <Wait what="Proxmox hosts" />
        ) : !hosts.hosts?.length ? (
          <Nothing title="No Proxmox host yet" action={<button type="button" class="dk-btn" onClick={() => navigate("/add")}>Add a device</button>}>
            Add a Proxmox server and its virtual machines, containers, storage and tasks appear here.
          </Nothing>
        ) : !selected ? (
          <Wait what="the Proxmox host" />
        ) : (
          <Server host={selected} part={place.part} data={data} changed={changed} />
        )}
      </section>
      </div>
    </div>
  );
}
