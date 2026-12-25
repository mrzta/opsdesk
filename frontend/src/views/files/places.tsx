// The first page of Files, in two parts: Machines (/app/files) and Cloud storage (/app/files/s3).
import { useEffect, useState } from "preact/hooks";
import { ChevronRight, HardDrive, Monitor, Server } from "lucide-preact";
import { read } from "../../api";
import { failText } from "../../crash";
import { load } from "../../store";
import { PageHead } from "../../page-head";
import { connectS3, connectSftp } from "./connect";
import type { Part } from "./part";
import { endpointHost, type Machine, type S3Store, type SftpConn, sftpOpen, useMachines, useSaved } from "./places-model";
import { base, bucketHref, enc, type S3ConnView } from "./s3-data";

type Saved<T> = ReturnType<typeof useSaved<T>>;
type Machines = ReturnType<typeof useMachines>;

const count = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

export function PlacesView({ part }: { part: Part }) {
  const sftp = useSaved<SftpConn>("sftp.connections");
  const stores = useSaved<S3Store>("s3.connections");
  const all = useMachines(sftp.data);
  // Which saved servers belong to a machine is only known once both lists are in.
  const ready = all.loaded && (sftp.data !== null || !!sftp.error);
  const status = ready && stores.data
    ? `${count(all.machines.length + all.servers.length, "machine", "machines")}, ${count(stores.data.length, "cloud storage", "cloud storages")}`
    : "";
  return (
    <div>
      <PageHead
        title="Files"
        status={status}
        actions={part === "cloud"
          ? stores.data && <button type="button" class="btn secondary" onClick={connectS3}>Add cloud storage</button>
          : ready && <button type="button" class="btn secondary" onClick={connectSftp}>Add an SFTP server</button>}
        tabs={[
          { label: "Machines", href: "/app/files", on: part === "machines" },
          { label: "Cloud storage", small: "S3", href: base, on: part === "cloud" },
        ]}
      />
      <div class="places-page">
        {part === "cloud" ? <Cloud stores={stores} at={all.at} /> : <MachineList sftp={sftp} all={all} ready={ready} />}
      </div>
    </div>
  );
}

function Problem({ text, retry }: { text: string; retry: () => void }) {
  return (
    <p class="error places-problem" role="alert">
      <span>{text}</span> <button type="button" class="xbtn" onClick={retry}>Try again</button>
    </p>
  );
}

const Loading = ({ label }: { label: string }) => <p class="places-empty" role="status">{label}</p>;

function MachineRow({ m }: { m: Machine }) {
  const Icon = m.key === "local" ? HardDrive : m.windows ? Monitor : Server;
  return (
    <li class={m.href ? "place-row" : "place-closed"}>
      <span class="place-icon"><Icon size={18} aria-hidden="true" /></span>
      <span class="place-name">
        {m.href ? <a class="place-main" href={m.href}>{m.name}</a> : <strong>{m.name}</strong>}
        {m.sftp.map((c) => <a key={c.id} class="place-also" href={sftpOpen(c)}>SFTP: {c.name}</a>)}
      </span>
      <span class="place-what">{m.what}</span>
      <span class={`place-free${m.free?.tone ? ` tone-${m.free.tone}` : ""}`}>{m.free?.text}</span>
      <span class={`place-state tone-${m.state?.tone ?? ""}`} title={m.why || undefined}>
        {[m.state?.text, m.why].filter(Boolean).join(" · ")}
      </span>
    </li>
  );
}

function MachineList({ sftp, all, ready }: { sftp: Saved<SftpConn>; all: Machines; ready: boolean }) {
  const { machines, servers, error } = all;
  if (!ready) return error ? <Problem text={error} retry={() => void load()} /> : <Loading label="Loading machines…" />;
  return (
    <>
      {error && <p class="error" role="alert">{error}</p>}
      <ul class="places-list" aria-label="Machines">
        {machines.map((m) => <MachineRow key={m.key} m={m} />)}
      </ul>
      {sftp.error && <Problem text={sftp.error} retry={sftp.retry} />}
      {servers.length > 0 && (
        <section class="places-group" aria-labelledby="places-sftp">
          <h2 class="ph-section" id="places-sftp">Other servers, over SFTP</h2>
          <ul class="places-list">
            {servers.map((c) => (
              <li key={c.id} class="place-row">
                <span class="place-icon"><Server size={18} aria-hidden="true" /></span>
                <span class="place-name"><a class="place-main" href={sftpOpen(c)}>{c.name}</a></span>
                <span class="place-what">Server, over SFTP</span>
              </li>
            ))}
          </ul>
        </section>
      )}
      {machines.length === 1 && servers.length === 0 && !sftp.error && <p class="places-empty">Only the machine OpsDesk runs on is here so far.</p>}
    </>
  );
}

function Cloud({ stores, at }: { stores: Saved<S3Store>; at: Machines["at"] }) {
  return (
    <>
      {stores.error && <Problem text={stores.error} retry={stores.retry} />}
      {!stores.data && !stores.error && <Loading label="Loading cloud storage…" />}
      {stores.data?.length === 0 && <p class="places-empty">No cloud storage yet.</p>}
      {stores.data?.map((s) => <Store key={s.id} store={s} on={at(endpointHost(s.endpoint))?.name} />)}
    </>
  );
}

/** One store and its buckets; it loads and fails by itself. */
function Store({ store, on }: { store: S3Store; on?: string }) {
  const [data, setData] = useState<S3ConnView | null>(null);
  const [error, setError] = useState("");
  const [nonce, setNonce] = useState(0);
  useEffect(() => {
    let live = true;
    setData(null);
    setError("");
    read<S3ConnView>("s3.conn", { cid: store.id }).then(
      (r) => live && (r.error ? setError(r.error) : setData(r)),
      (e) => live && setError(failText(e)),
    );
    return () => {
      live = false;
    };
  }, [store.id, nonce]);
  const href = `${base}/${enc(store.id)}`;
  const id = `store-${store.id}`;
  return (
    <section class="places-group" aria-labelledby={id}>
      <div class="places-store">
        <h2 class="ph-section" id={id}>
          <a href={href} title="Buckets, access keys and removing this storage">{store.name} <ChevronRight size={16} aria-hidden="true" /></a>
        </h2>
        <span class="place-address mono">{store.endpoint}</span>
        {on && <span class="place-address">runs on {on}</span>}
      </div>
      {error ? (
        <Problem text={error} retry={() => setNonce((n) => n + 1)} />
      ) : !data ? (
        <Loading label="Loading buckets…" />
      ) : data.buckets.length === 0 ? (
        <p class="places-empty">No buckets yet. <a href={href}>Create one</a></p>
      ) : (
        <ul class="places-list" aria-label={`Buckets in ${store.name}`}>
          {data.buckets.map((b) => (
            <li key={b.name} class="place-row place-bucket">
              <span class="place-name"><a class="place-main mono" href={bucketHref(store.id, b.name)}>{b.name}</a></span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
