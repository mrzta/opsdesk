// Add: one button, one question. Phone/laptop gets a VPN profile; a Linux server joins the VPN
// and becomes managed with one command; a device already on the VPN becomes managed. A server
// is only "added" once its first sample is in, so you never land on a half-ready page.
import { useEffect, useState } from "preact/hooks";
import { call, read } from "../api";
import { navigate } from "../router";
import { AddSelf } from "./add-self";
import { AddSsh } from "./add-ssh";
import { useDevices, useNetwork, watch } from "../store";
import { Skeleton } from "../ui";
import { failText, copyText } from "../crash";
import "../../desktop/screens/devices/phone-machines.css";
import { PageHead } from "../page-head";

type Kind = "self" | "phone" | "server" | "vpn" | "ssh";

const KINDS: { key: Kind; title: string; text: string }[] = [
  { key: "self", title: "This server", text: "The server OpsDesk runs on: its updates, CVEs and history." },
  { key: "phone", title: "Phone or laptop", text: "Gets a VPN profile: a QR code, a file or a one-time invite link." },
  { key: "server", title: "Linux server", text: "One command joins it to the VPN and makes it managed: monitoring and updates." },
  { key: "vpn", title: "Already on the VPN", text: "Pick one of your devices to make it a managed server." },
  { key: "ssh", title: "Server by hand", text: "Use an SSH key you already have, or another SSH user or port." },
];

const NAME_HINT = "Letters, digits, dot, dash or underscore; up to 15 characters.";

function message(e: unknown): string {
  return failText(e);
}

export function AddView() {
  const [kind, setKind] = useState<Kind | null>(() => (new URLSearchParams(location.search).has("self") ? "self" : null));
  // Offered until the server OpsDesk runs on has been added: until then its row is "local".
  const { devices } = useDevices();
  const selfLeft = devices.some((d) => d.this_server && d.host_id === "local");
  return (
    <>
      <PageHead
        title="Add a device"
        status={kind ? `Adding ${KINDS.find((k) => k.key === kind)!.title.toLowerCase()}` : "Choose what to add"}
        actions={kind ? <button type="button" class="xbtn" onClick={() => setKind(null)}>Back to all choices</button> : undefined}
      />
      {kind ? (
        null
      ) : (
        <>
          <p class="muted">What is it?</p>
          <div class="choose" role="group" aria-label="What are you adding">
            {KINDS.filter((k) => k.key !== "self" || selfLeft).map((k) => (
              <button type="button" class="opt" key={k.key} onClick={() => (setKind(k.key), scrollTo(0, 0))}>
                <strong>{k.title}</strong>
                <span class="sub">{k.text}</span>
              </button>
            ))}
          </div>
        </>
      )}
      {kind === "self" && <AddSelf />}
      {kind === "phone" && <AddPhone />}
      {kind === "server" && <AddServer />}
      {kind === "vpn" && <AddFromVpn />}
      {kind === "ssh" && <AddSsh />}
    </>
  );
}

// ------------------------------------------------------------------ phone or laptop
type AddClientResult = { name: string; invite_token: string };

function AddPhone() {
  const [name, setName] = useState("");
  const [profile, setProfile] = useState("full");
  const [invite, setInvite] = useState(true);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [done, setDone] = useState<AddClientResult | null>(null);
  async function submit(e: Event) {
    e.preventDefault();
    setBusy(true);
    setErr("");
    try {
      setDone(await call<AddClientResult>("clients.add", { name: name.trim(), profile, create_invite: invite }));
    } catch (x) {
      setErr(message(x));
    } finally {
      setBusy(false);
    }
  }
  if (done) {
    const n = encodeURIComponent(done.name);
    const link = done.invite_token ? `${location.origin}/i/${done.invite_token}` : "";
    return (
      <section class="card flow" aria-live="polite">
        <h2>{done.name} is ready</h2>
        <div class="split">
          <img class="qr" src={`/api/v1/files/clients/${n}/qr.svg`} alt={`QR code for ${done.name}`} width={200} height={200} />
          <div class="stack">
            <p>Scan the QR code in the WireGuard app, or:</p>
            <a class="btn secondary" href={`/api/v1/files/clients/${n}/config`}>Download {done.name}.conf</a>
            {link && (
              <>
                <p>Or send this one-time link (shown once, works once). Works for 24 hours. The device must be able to open this address:</p>
                <code class="cmd">{link}</code>
                <CopyButton text={link} label="Copy link" />
              </>
            )}
            <a href={`/app/devices/${n}`}>Open {done.name}</a>
          </div>
        </div>
      </section>
    );
  }
  return (
    <form class="card flow" onSubmit={submit}>
      <label class="field">
        <span>Name</span>
        <input id="addPhoneName" required maxLength={15} autoComplete="off" placeholder="e.g. my-phone" value={name} onInput={(e) => setName((e.target as HTMLInputElement).value)} />
        <span class="sub">{NAME_HINT}</span>
      </label>
      <fieldset class="field">
        <legend>Traffic</legend>
        <label class="check"><input type="radio" name="profile" id="profFull" checked={profile === "full"} onChange={() => setProfile("full")} /> Everything through the VPN</label>
        <label class="check"><input type="radio" name="profile" id="profSplit" checked={profile === "split"} onChange={() => setProfile("split")} /> Only the VPN and home network</label>
      </fieldset>
      <label class="check"><input type="checkbox" id="addInvite" checked={invite} onChange={(e) => setInvite((e.target as HTMLInputElement).checked)} /> Also make a one-time invite link</label>
      {err && <p class="error" role="alert">{err}</p>}
      <div><button class="btn" type="submit" disabled={busy}>{busy ? "Adding…" : "Add"}</button></div>
    </form>
  );
}

// ------------------------------------------------------------------ servers
type Status = {
  kind: "join" | "vpn";
  name: string;
  address: string;
  expires: number;
  command: string;
  state: { state: string; error?: string; host_id?: string; fetched?: boolean; joined?: boolean };
};

type Mode = "lan" | "internet" | "sealed";
type PublicAddress = { url: string; vpn: string; own_proxy: boolean; app_port: number };
const WHERE: [Mode, string, string][] = [
  ["lan", "On this network", "It is at home, next to OpsDesk."],
  ["sealed", "Somewhere else", "A rented server (VPS) or another house. OpsDesk stays private."],
  ["internet", "Somewhere else, through a public address", "Only if you have made OpsDesk's own page public."],
];

/** Where servers elsewhere reach OpsDesk. Any public port: the router or proxy maps it. */
function PublicAddressFields({ a, set }: { a: PublicAddress; set: (a: PublicAddress) => void }) {
  const text = (k: "url" | "vpn") => (e: Event) => set({ ...a, [k]: (e.target as HTMLInputElement).value });
  return (
    <>
      <label class="field">
        <span>OpsDesk's public address</span>
        <input id="joinUrl" required autoComplete="off" placeholder="vpn.example.com:9443" value={a.url} onInput={text("url")} />
        <span class="sub">Any port you like. Your router or proxy must send it to port {a.app_port} (TCP) on this server. This makes the sign-in page public, so turn on two-factor sign-in.</span>
      </label>
      <label class="field">
        <span>VPN address, as seen from outside</span>
        <input id="joinVpn" autoComplete="off" placeholder="vpn.example.com:51820" value={a.vpn} onInput={text("vpn")} />
        <span class="sub">WireGuard, over UDP.</span>
      </label>
      <label class="check">
        <input type="checkbox" id="joinProxy" checked={a.own_proxy} onChange={(e) => set({ ...a, own_proxy: (e.target as HTMLInputElement).checked })} /> A proxy answers there, with its own valid certificate
      </label>
    </>
  );
}

function AddServer() {
  const [name, setName] = useState("");
  const { network } = useNetwork();
  const noLan = network?.lan.available === false; // a rented server: nothing is "on this network"
  const [chosen, setMode] = useState<Mode>("lan");
  const mode = noLan && chosen === "lan" ? "sealed" : chosen;
  const [pub, setPub] = useState<PublicAddress | null>(null);
  const [sealed, setSealed] = useState("");
  useEffect(() => {
    read<PublicAddress>("patching.public_address").then(setPub, (x) => setErr(message(x)));
  }, []);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [code, setCode] = useState("");
  async function submit(e: Event) {
    e.preventDefault();
    setBusy(true);
    setErr("");
    let addressSaved = false;
    try {
      if (mode === "internet" && pub) {
        const { url, vpn, own_proxy } = pub;
        setPub(await call<PublicAddress>("patching.public_address_save", { url, vpn, own_proxy }));
        addressSaved = true;
      }
      const r = await call<{ code: string; command: string }>("patching.join_start", { name: name.trim(), mode });
      setSealed(r.command);
      setCode(r.code);
    } catch (x) {
      setErr(addressSaved ? `The public address was saved, but joining failed: ${message(x)}` : message(x));
    } finally {
      setBusy(false);
    }
  }
  if (code) return <Onboarding code={code} sealed={sealed} />;
  return (
    <form class="card flow" onSubmit={submit}>
      <p>Debian or Ubuntu, with an SSH server. It joins the VPN by itself.</p>
      <label class="field">
        <span>Name</span>
        <input id="addServerName" required maxLength={15} autoComplete="off" placeholder="e.g. worker" value={name} onInput={(e) => setName((e.target as HTMLInputElement).value)} />
        <span class="sub">{NAME_HINT}</span>
      </label>
      <fieldset class="field">
        <legend>Where is it?</legend>
        {WHERE.filter(([k]) => !(noLan && k === "lan")).map(([k, label, hint]) => (
          <label class="check" key={k}>
            <input type="radio" name="where" value={k} checked={mode === k} onChange={() => setMode(k)} />
            <span>{label} <span class="sub">{hint}</span></span>
          </label>
        ))}
      </fieldset>
      {mode === "internet" && pub && <PublicAddressFields a={pub} set={setPub} />}
      {mode === "sealed" && pub && <p class="sub">You get one long command to paste on the server, as root. It connects to the VPN at {pub.vpn || "this server's VPN address"}. Treat it like a password: it works once, and stops working if it is not used within 15 minutes.</p>}
      {err && <p class="error" role="alert">{err}</p>}
      <div><button class="btn" type="submit" disabled={busy}>{busy ? "Starting…" : "Get the command"}</button></div>
    </form>
  );
}

function AddFromVpn() {
  const { devices, loaded } = useDevices();
  const [err, setErr] = useState("");
  const [code, setCode] = useState("");
  const candidates = devices.filter((d) => !d.managed && d.vpn);
  async function pick(ip: string, name: string) {
    setErr("");
    try {
      setCode((await call<{ code: string }>("patching.onboard_start", { address: ip, name })).code);
    } catch (x) {
      setErr(message(x));
    }
  }
  if (code) return <Onboarding code={code} />;
  return (
    <section class="card flow">
      {err && <p class="error" role="alert">{err}</p>}
      {!loaded && <Skeleton />}
      {loaded && !candidates.length && <p class="muted">Every VPN device is already managed, or there are none yet.</p>}
      <ul class="list">
        {candidates.map((d) => (
          <li class="row">
            <span class="who"><strong>{d.name}</strong><span class="sub">{d.vpn!.ip} · {d.state.label}</span></span>
            <button type="button" class="btn secondary" onClick={() => pick(d.vpn!.ip, d.vpn!.name)}>Make it managed</button>
          </li>
        ))}
      </ul>
      <p class="sub">Phones and laptops usually have no SSH server and can't be managed.</p>
    </section>
  );
}

const STEPS_JOIN = [
  ["fetched", "Command started on the machine"],
  ["joined", "Joined the VPN"],
  ["reported", "OpsDesk's key added, host keys reported"],
  ["verified", "SSH key checked, updates checked"],
  ["sampled", "First sample received"],
] as const;
const STEPS_VPN = STEPS_JOIN.filter(([k]) => k !== "joined");

function Onboarding({ code, sealed = "" }: { code: string; sealed?: string }) {
  const [st, setSt] = useState<Status | null>(null);
  const [err, setErr] = useState("");
  const [lost, setLost] = useState(""); // a poll that failed: it is tried again, so nothing has to be started over
  const [hostId, setHostId] = useState("");
  const { devices } = useDevices();
  const device = hostId ? devices.find((d) => d.host_id === hostId) : undefined;
  const sampled = !!device && device.state.key !== "waiting";

  useEffect(() => {
    let stop = false;
    let finishing = false;
    async function tick() {
      if (stop) return;
      try {
        const s = await read<Status>("patching.onboard_status", { code });
        if (stop) return;
        setSt(s);
        setLost("");
        const state = s.state.state;
        if (state === "reported" && !finishing) {
          finishing = true; // OpsDesk checks the SSH host key and enrols it
          const fin = await call<{ state: Status["state"] }>("patching.onboard_finish", { code }).catch((x) => {
            finishing = false; // asked again at the next poll
            throw x;
          });
          if (stop) return;
          setSt({ ...s, state: fin.state });
          if (fin.state.state === "done" && fin.state.host_id) return setHostId(fin.state.host_id);
          if (fin.state.state !== "done") return setErr(fin.state.error || "Could not finish.");
        }
        if (state === "done" && s.state.host_id) return setHostId(s.state.host_id);
        if (["error", "expired", "unknown"].includes(state)) return setErr(s.state.error || "Stopped.");
      } catch (x) {
        if (stop) return;
        setLost(message(x));
      }
      setTimeout(tick, 2000);
    }
    void tick();
    return () => void (stop = true);
  }, [code]);

  useEffect(() => {
    if (hostId) watch(hostId); // take live samples now: the first one finishes the flow
  }, [hostId]);
  useEffect(() => {
    if (sampled && device) {
      const t = setTimeout(() => navigate(`/devices/${encodeURIComponent(device.id)}`), 1200);
      return () => clearTimeout(t);
    }
  }, [sampled, device?.id]);

  if (!st) return err || lost ? <p class="error" role="alert">{err || `${lost} Trying again.`}</p> : <p class="muted">Starting…</p>;
  const s = st.state;
  const reached: Record<string, boolean> = {
    fetched: !!s.fetched || ["reported", "done"].includes(s.state),
    joined: !!s.joined,
    reported: ["reported", "done"].includes(s.state),
    verified: s.state === "done",
    sampled,
  };
  const command = sealed || st.command;
  const steps = st.kind !== "join" ? STEPS_VPN : sealed ? STEPS_JOIN.filter(([k]) => k === "reported" || k === "verified" || k === "sampled") : STEPS_JOIN;
  return (
    <section class="card flow" aria-live="polite">
      <h2>Run this on {st.name || st.address}, as root</h2>
      <code class="cmd" id="onboardCmd">{command}</code>
      <div><CopyButton text={command} label="Copy command" /></div>
      <p class="sub">Works once. {st.kind !== "join" ? `Only from ${st.address}.` : sealed ? "It contains the machine's private key: do not share it." : "The machine must reach the address in it, and the VPN port."}</p>
      <ol class="checks">
        {steps.map(([k, label]) => (
          <li class={reached[k] ? "done" : ""}>{label}</li>
        ))}
      </ol>
      {err && <p class="error" role="alert">{err} <button type="button" class="btn-link" onClick={() => location.reload()}>Start again</button></p>}
      {lost && !err && <p class="error" role="alert">{lost} Trying again.</p>}
      {sampled && <p>Added. Opening {device!.name}…</p>}
    </section>
  );
}

function CopyButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      class="btn secondary"
      onClick={() =>
        copyText(text).then(
          (ok) => {
            if (!ok) return;
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
          },
        )
      }
    >
      {copied ? "Copied" : label}
    </button>
  );
}
