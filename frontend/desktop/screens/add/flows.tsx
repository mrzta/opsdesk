import { useEffect, useState } from "preact/hooks";
import { Copy, Download } from "lucide-preact";
import { call, read } from "../../../src/api";
import { ask } from "../../../src/modal";
import { goMachine } from "../../nav";
import { load, useDevices, useNetwork, watch } from "../../../src/store";
import { errText } from "../../pieces";
import { copyText } from "../../../src/crash";
type ClientResult = { name: string; invite_token: string };
type PublicAddress = { url: string; vpn: string; own_proxy: boolean; app_port: number };
type Status = {
  kind: "join" | "vpn";
  name: string;
  address: string;
  command: string;
  state: { state: string; error?: string; host_id?: string; fetched?: boolean; joined?: boolean };
};

function CopyButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button type="button" class="dk-btn" onClick={() => void copyText(text).then((ok) => ok && setCopied(true))}>
      <Copy size={16} aria-hidden="true" /> {copied ? "Copied" : label}
    </button>
  );
}

export function ClientFlow({ kind }: { kind: "phone" | "pc" }) {
  const [name, setName] = useState("");
  const [traffic, setTraffic] = useState<"full" | "split" | null>(null);
  const [invite, setInvite] = useState(true);
  const [done, setDone] = useState<ClientResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function add() {
    setBusy(true);
    setError("");
    try {
      setDone(await call<ClientResult>("clients.add", { name: name.trim(), profile: traffic, create_invite: invite }));
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  }

  if (done) {
    const n = encodeURIComponent(done.name);
    const link = done.invite_token ? `${location.origin}/i/${done.invite_token}` : "";
    return (
      <div class="ad-flow" aria-live="polite">
        <h2>{done.name} is ready</h2>
        <div class="ad-result">
          <img class="ad-qr" src={`/api/v1/files/clients/${n}/qr.svg`} alt={`QR code for ${done.name}`} width={210} height={210} />
          <div class="ad-resultactions">
            <p>Scan the QR code in the WireGuard app.</p>
            <a class="dk-btn" href={`/api/v1/files/clients/${n}/config`} download><Download size={16} aria-hidden="true" /> Download profile</a>
            {link && <><p>One-time invite link. Works for 24 hours. The device must be able to open this address:</p><code class="ad-code">{link}</code><CopyButton text={link} label="Copy link" /></>}
            <a class="dk-btn" href={`/app/devices/${n}`}>Open {done.name}</a>
          </div>
        </div>
      </div>
    );
  }
  if (!name) return (
    <form class="ad-flow" onSubmit={(e) => {
      e.preventDefault();
      setName((e.currentTarget.elements.namedItem("name") as HTMLInputElement).value.trim());
    }}>
      <h2>Name this {kind === "phone" ? "phone" : "PC"}</h2>
      <label class="ad-field"><span>Name</span><input name="name" required maxLength={15} autoComplete="off" autoCapitalize="off" spellcheck={false} placeholder={kind === "phone" ? "my-phone" : "work-pc"} /></label>
      <p class="dk-muted">Letters, digits, dot, dash or underscore; up to 15 characters.</p>
      <button class="dk-btn primary" type="submit">Continue</button>
    </form>
  );
  if (!traffic) return (
    <div class="ad-flow">
      <h2>What should {name} use?</h2>
      <div class="ad-options">
        <button type="button" class="ad-option" onClick={() => setTraffic("full")}><b>Everything through the VPN</b><small>Full VPN route</small></button>
        <button type="button" class="ad-option" onClick={() => setTraffic("split")}><b>Only VPN and home network</b><small>Split route</small></button>
      </div>
      <button type="button" class="dk-link" onClick={() => setName("")}>Change name</button>
    </div>
  );
  return (
    <div class="ad-flow">
      <h2>Add {name}</h2>
      <label class="ad-check"><input type="checkbox" checked={invite} onChange={(e) => setInvite(e.currentTarget.checked)} /> Make a one-time invite link</label>
      {error && <p class="dk-err" role="alert">{error}</p>}
      <div class="ad-actions"><button type="button" class="dk-btn" onClick={() => setTraffic(null)}>Back</button><button type="button" class="dk-btn primary" disabled={busy} onClick={() => void add()}>{busy ? "Adding…" : "Add"}</button></div>
    </div>
  );
}

type Mode = "lan" | "internet" | "sealed";

export function ServerFlow() {
  const { network } = useNetwork();
  const noLan = network?.lan.available === false;
  const [name, setName] = useState("");
  const [mode, setMode] = useState<Mode>(noLan ? "sealed" : "lan");
  const [publicAddress, setPublicAddress] = useState<PublicAddress | null>(null);
  const [addrError, setAddrError] = useState("");
  const [addrTurn, setAddrTurn] = useState(0);
  const [code, setCode] = useState("");
  const [sealed, setSealed] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    read<PublicAddress>("patching.public_address").then(
      (r) => (setPublicAddress(r), setAddrError("")),
      (e) => setAddrError(errText(e)),
    );
  }, [addrTurn]);

  useEffect(() => {
    if (noLan && mode === "lan") setMode("sealed");
  }, [noLan]);

  async function start() {
    setBusy(true);
    setError("");
    let addressSaved = false;
    try {
      if (mode === "internet" && publicAddress) {
        setPublicAddress(await call<PublicAddress>("patching.public_address_save", {
          url: publicAddress.url, vpn: publicAddress.vpn, own_proxy: publicAddress.own_proxy,
        }));
        addressSaved = true;
      }
      const r = await call<{ code: string; command: string }>("patching.join_start", { name: name.trim(), mode });
      setCode(r.code);
      setSealed(r.command);
    } catch (e) {
      setError(addressSaved ? `The public address was saved, but joining failed: ${errText(e)}` : errText(e));
    } finally {
      setBusy(false);
    }
  }

  if (code) return <Onboarding code={code} sealed={sealed} />;
  if (!name) return (
    <form class="ad-flow" onSubmit={(e) => {
      e.preventDefault();
      setName((e.currentTarget.elements.namedItem("name") as HTMLInputElement).value.trim());
    }}>
      <h2>Name the server</h2>
      <label class="ad-field"><span>Name</span><input name="name" required maxLength={15} autoComplete="off" autoCapitalize="off" spellcheck={false} placeholder="worker" /></label>
      <p class="dk-muted">Debian or Ubuntu, with an SSH server.</p>
      <button class="dk-btn primary" type="submit">Continue</button>
    </form>
  );
  return (
    <div class="ad-flow">
      <h2>Where is {name}?</h2>
      <div class="ad-options">
        {!noLan && <button type="button" class={`ad-option${mode === "lan" ? " on" : ""}`} aria-pressed={mode === "lan"} onClick={() => setMode("lan")}><b>On this network</b><small>It is next to OpsDesk</small></button>}
        <button type="button" class={`ad-option${mode === "sealed" ? " on" : ""}`} aria-pressed={mode === "sealed"} onClick={() => setMode("sealed")}><b>Somewhere else</b><small>VPN through OpsDesk's private address</small></button>
        <button type="button" class={`ad-option${mode === "internet" ? " on" : ""}`} aria-pressed={mode === "internet"} onClick={() => setMode("internet")}><b>Through a public address</b><small>OpsDesk is public there</small></button>
      </div>
      {mode === "internet" && publicAddress && (
        <div class="ad-fields">
          <label class="ad-field"><span>OpsDesk public address</span><input required autoComplete="off" autoCapitalize="off" spellcheck={false} inputMode="url" value={publicAddress.url} onInput={(e) => setPublicAddress({ ...publicAddress, url: e.currentTarget.value })} /></label>
          <label class="ad-field"><span>VPN address seen outside</span><input autoComplete="off" autoCapitalize="off" spellcheck={false} value={publicAddress.vpn} onInput={(e) => setPublicAddress({ ...publicAddress, vpn: e.currentTarget.value })} /></label>
          <label class="ad-check"><input type="checkbox" checked={publicAddress.own_proxy} onChange={(e) => setPublicAddress({ ...publicAddress, own_proxy: e.currentTarget.checked })} /> A proxy answers with a valid certificate</label>
        </div>
      )}
      {mode === "sealed" && publicAddress && <p class="dk-muted">The command works once for 15 minutes. It contains this server's private key.</p>}
      {addrError && !publicAddress && (
        <p class="dk-err" role="alert">
          {addrError}{" "}
          <button type="button" class="dk-link" onClick={() => (setAddrError(""), setAddrTurn((n) => n + 1))}>Try again</button>
        </p>
      )}
      {error && <p class="dk-err" role="alert">{error}</p>}
      <div class="ad-actions"><button type="button" class="dk-btn" onClick={() => setName("")}>Back</button><button type="button" class="dk-btn primary" disabled={busy || (mode === "internet" && (!publicAddress?.url.trim()))} onClick={() => void start()}>{busy ? "Starting…" : "Get the command"}</button></div>
    </div>
  );
}

function Onboarding({ code, sealed = "" }: { code: string; sealed?: string }) {
  const [status, setStatus] = useState<Status | null>(null);
  const [error, setError] = useState("");
  const [hostId, setHostId] = useState("");
  const [lost, setLost] = useState("");
  const { devices } = useDevices();
  const device = hostId ? devices.find((d) => d.host_id === hostId) : undefined;
  const connected = !!device && device.state.key !== "waiting";

  useEffect(() => {
    let stop = false;
    let finishing = false;
    async function tick() {
      if (stop) return;
      try {
        const s = await read<Status>("patching.onboard_status", { code });
        if (stop) return;
        setStatus(s);
        setLost("");
        setError("");
        if (s.state.state === "reported" && !finishing) {
          finishing = true;
          const r = await call<{ state: Status["state"] }>("patching.onboard_finish", { code }).catch((e) => {
            finishing = false; // asked again at the next poll
            throw e;
          });
          setStatus({ ...s, state: r.state });
          if (r.state.host_id) setHostId(r.state.host_id);
          if (r.state.state === "done" && r.state.host_id) return;
          if (!["done", "reported"].includes(r.state.state)) setError(r.state.error || "Stopped.");
        } else if (s.state.host_id) {
          setHostId(s.state.host_id);
        }
        if (s.state.state === "done" && s.state.host_id) setHostId(s.state.host_id);
        if (["error", "expired", "unknown"].includes(s.state.state)) setError(s.state.error || "Stopped.");
      } catch (e) {
        if (stop) return;
        setLost(`${errText(e)} Trying again.`);
      }
      if (!stop) setTimeout(tick, 2000);
    }
    void tick();
    return () => { stop = true; };
  }, [code]);

  useEffect(() => {
    if (hostId) watch(hostId);
  }, [hostId]);

  const command = sealed || status?.command || "";
  const s = status?.state;
  const reached: Record<string, boolean> = {
    fetched: !!s?.fetched || ["reported", "done"].includes(s?.state ?? ""),
    joined: !!s?.joined,
    reported: ["reported", "done"].includes(s?.state ?? ""),
    verified: s?.state === "done",
    sampled: connected,
  };
  const joinSteps = [
    ["fetched", "Command started on the machine"],
    ["joined", "Joined the VPN"],
    ["reported", "OpsDesk's key added, host keys reported"],
    ["verified", "SSH key checked, updates checked"],
    ["sampled", "First sample received"],
  ] as const;
  const steps = status?.kind !== "join"
    ? joinSteps.filter(([k]) => k !== "joined")
    : sealed
      ? joinSteps.filter(([k]) => k === "reported" || k === "verified" || k === "sampled")
      : joinSteps;
  return (
    <div class="ad-flow" aria-live="polite">
      <h2>{connected ? "Connected" : status ? `Run this on ${status.name || status.address}, as root` : "Starting…"}</h2>
      {!connected && command && <><code class="ad-code">{command}</code><CopyButton text={command} label="Copy command" /><p class="dk-muted">Works once. Do not share it.</p></>}
      {status && !connected && (
        <ol class="ad-checks">
          {steps.map(([k, label]) => <li key={k} class={reached[k] ? "done" : ""}>{label}</li>)}
        </ol>
      )}
      {error && <p class="dk-err" role="alert">{error}</p>}
      {lost && !error && <p class="dk-err" role="alert">{lost}</p>}
      {connected && device && <div class="ad-actions"><button type="button" class="dk-btn primary" onClick={() => goMachine(device.id)}>Open server</button></div>}
    </div>
  );
}
export function SelfFlow() {
  type Setup = { address: string; name: string; command: string };
  type Check = {
    check: { address: string; port: number; key: { type: string; fingerprint: string } };
    warnings: string[];
  };
  const [setup, setSetup] = useState<Setup | null>(null);
  const [checked, setChecked] = useState<Check | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [copied, setCopied] = useState(false);
  const [done, setDone] = useState(false);

  useEffect(() => {
    call<Setup>("patching.self_start").then(setSetup, (e) => setError(errText(e)));
  }, []);

  async function check() {
    setBusy(true);
    setError("");
    try {
      setChecked(await call<Check>("patching.enrol_check", { address: setup!.address, ssh_user: "root", ssh_port: "22" }));
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  }

  async function add() {
    const accepted = await ask("Add this server", (close) => (
      <div class="ad-modal">
        <p>Add OpsDesk's own server as a managed machine?</p>
        <div class="ad-actions"><button type="button" class="dk-btn" onClick={() => close(false)}>Cancel</button><button type="button" class="dk-btn primary" onClick={() => close(true)}>Add server</button></div>
      </div>
    ));
    if (accepted !== true || !checked) return;
    setBusy(true);
    setError("");
    try {
      await call("patching.enrol", { address: checked.check.address, name: setup!.name, ssh_user: "root", ssh_port: "22", fingerprint: checked.check.key.fingerprint, ack_fingerprint: true, ack_key: true });
      setDone(true);
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  }

  if (done) return <div class="ad-flow"><h2>Connected</h2><p>OpsDesk is now managing this server.</p><div class="ad-actions"><a class="dk-btn" href="/app/devices">Open Devices</a></div></div>;
  if (!setup) return error ? <p class="dk-err" role="alert">{error}</p> : <p class="dk-muted">Starting…</p>;
  return (
    <div class="ad-flow">
      <h2>Run this on {setup.name}, as root</h2>
      <code class="ad-code">{setup.command}</code>
      <button type="button" class="dk-btn" onClick={() => void copyText(setup.command).then((ok) => ok && setCopied(true))}>{copied ? "Copied" : "Copy command"}</button>
      {checked?.warnings.map((warning) => <p class="dk-err" role="alert">{warning}</p>)}
      {checked && <><p>Fingerprint:</p><code class="ad-code">{checked.check.key.fingerprint}</code><p class="dk-muted">Compare it with the command output, then continue.</p></>}
      {error && <p class="dk-err" role="alert">{error}</p>}
      <div class="ad-actions">{checked ? <button type="button" class="dk-btn primary" disabled={busy} onClick={() => void add()}>{busy ? "Adding…" : "They match, add the server"}</button> : <button type="button" class="dk-btn primary" disabled={busy} onClick={() => void check()}>{busy ? "Checking…" : "Check"}</button>}</div>
    </div>
  );
}
export function OtherFlow() {
  const [mode, setMode] = useState<"pick" | "vpn" | "ssh">("pick");
  return (
    <div class="ad-flow">
      {mode === "pick" && <>
        <h2>Which server?</h2>
        <div class="ad-options">
          <button type="button" class="ad-option" onClick={() => setMode("vpn")}><b>Already on the VPN</b><small>Give it to OpsDesk as a managed server</small></button>
          <button type="button" class="ad-option" onClick={() => setMode("ssh")}><b>Server by hand</b><small>Use an SSH key or sign-in details</small></button>
        </div>
      </>}
      {mode === "vpn" && <VpnFlow back={() => setMode("pick")} />}
      {mode === "ssh" && <SshFlow back={() => setMode("pick")} />}
    </div>
  );
}
function VpnFlow({ back }: { back: () => void }) {
  const { devices, loaded, error: listError } = useDevices();
  const candidates = devices.filter((d) => !d.managed && d.vpn);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function pick(ip: string, name: string) {
    if (busy) return;
    setBusy(true);
    setError("");
    try {
      setCode((await call<{ code: string }>("patching.onboard_start", { address: ip, name })).code);
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  }
  if (code) return <Onboarding code={code} />;
  return <div class="ad-flow"><h2>Choose a VPN device</h2>{error && <p class="dk-err" role="alert">{error}</p>} {listError && <p class="dk-err" role="alert">{listError}{" "}<button type="button" class="dk-link" onClick={() => void load()}>Try again</button></p>} {!loaded ? !listError && <p class="dk-muted">Loading…</p> : !candidates.length ? <p class="dk-muted">Every VPN device is already managed, or there are none yet.</p> : <div class="ad-options">{candidates.map((d) => <button type="button" class="ad-option" disabled={busy} onClick={() => void pick(d.vpn!.ip, d.vpn!.name)}><b>{d.name}</b><small>{d.vpn!.ip} · {d.state.label}</small></button>)}</div>}<p class="dk-muted">Phones and laptops usually have no SSH server and can't be managed.</p><button type="button" class="dk-link" onClick={back}>Back</button></div>;
}

function SshFlow({ back }: { back: () => void }) {
  type Check = {
    check: { address: string; port: number; ssh_user: string; is_peer: boolean; key: { type: string; fingerprint: string } };
    install_cmd: string;
    sought_keys: { path: string; usable: boolean; reason: string }[];
    warnings: string[];
  };
  const [fields, setFields] = useState({ address: "", name: "", ssh_user: "root", ssh_port: "22" });
  const [checked, setChecked] = useState<Check | null>(null);
  const [match, setMatch] = useState(false);
  const [how, setHow] = useState("");
  const [pem, setPem] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [done, setDone] = useState(false);

  async function check() {
    setBusy(true);
    setError("");
    try {
      const r = await call<Check>("patching.enrol_check", {
        address: fields.address.trim(), ssh_user: fields.ssh_user, ssh_port: fields.ssh_port,
      });
      const key = r.sought_keys.find((k) => k.usable);
      setHow(key ? `path:${key.path}` : r.install_cmd ? "commands" : "paste");
      setChecked(r);
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  }

  async function add() {
    if (!checked) return;
    const accepted = await ask("Add this server", (close) => (
      <div class="ad-modal"><p>Give OpsDesk SSH access to {checked.check.address}?</p><div class="ad-actions"><button type="button" class="dk-btn" onClick={() => close(false)}>Cancel</button><button type="button" class="dk-btn primary" onClick={() => close(true)}>Add server</button></div></div>
    ));
    if (accepted !== true) return;
    setBusy(true);
    setError("");
    try {
      await call("patching.enrol", {
        address: checked.check.address,
        name: fields.name.trim(),
        ssh_user: checked.check.ssh_user,
        ssh_port: String(checked.check.port || 22),
        fingerprint: checked.check.key.fingerprint,
        ack_fingerprint: match,
        bootstrap_key: how.startsWith("path:") ? how : "",
        bootstrap_pem: how === "paste" ? pem : "",
        ack_key: how === "commands",
      });
      setDone(true);
    } catch (e) {
      setError(errText(e));
    } finally {
      setBusy(false);
    }
  }

  if (done) return <div class="ad-flow"><h2>Connected</h2><p>The server is now managed.</p><div class="ad-actions"><a class="dk-btn" href="/app/devices">Open Devices</a></div></div>;
  if (!checked) return (
    <form class="ad-flow" onSubmit={(e) => (e.preventDefault(), void check())}>
      <h2>Server by SSH</h2>
      <label class="ad-field"><span>VPN address</span><input required autoComplete="off" autoCapitalize="off" spellcheck={false} value={fields.address} onInput={(e) => setFields({ ...fields, address: e.currentTarget.value })} /></label>
      <label class="ad-field"><span>Name</span><input autoComplete="off" autoCapitalize="off" spellcheck={false} value={fields.name} onInput={(e) => setFields({ ...fields, name: e.currentTarget.value })} /></label>
      <label class="ad-field"><span>SSH user</span><input autoComplete="off" autoCapitalize="off" spellcheck={false} value={fields.ssh_user} onInput={(e) => setFields({ ...fields, ssh_user: e.currentTarget.value })} /></label>
      <label class="ad-field"><span>SSH port</span><input inputMode="numeric" autoComplete="off" value={fields.ssh_port} onInput={(e) => setFields({ ...fields, ssh_port: e.currentTarget.value })} /></label>
      {error && <p class="dk-err" role="alert">{error}</p>}
      <div class="ad-actions"><button type="button" class="dk-link" onClick={back}>Back</button><button type="submit" class="dk-btn primary" disabled={busy}>{busy ? "Checking…" : "Check server"}</button></div>
    </form>
  );

  return (
    <div class="ad-flow">
      <h2>{checked.check.ssh_user}@{checked.check.address}</h2>
      {!checked.check.is_peer && <p class="dk-err" role="alert">This is not one of the VPN devices. Join it by Linux server first.</p>}
      {checked.warnings.map((warning) => <p class="dk-err" role="alert">{warning}</p>)}
      <p>Fingerprint:</p><code class="ad-code">{checked.check.key.fingerprint}</code>
      <label class="ad-check"><input type="checkbox" checked={match} onChange={(e) => setMatch(e.currentTarget.checked)} /> It matches exactly</label>
      <label class="ad-field"><span>How OpsDesk gets access</span><select value={how} onChange={(e) => setHow(e.currentTarget.value)}>{checked.sought_keys.map((k) => <option value={`path:${k.path}`} disabled={!k.usable}>{k.path}{k.usable ? "" : ` (${k.reason})`}</option>)}<option value="paste">Paste a private key</option>{checked.install_cmd && <option value="commands">Run a command on the server</option>}</select></label>
      {how === "paste" && <label class="ad-field"><span>Private key</span><textarea rows={5} spellcheck={false} autoComplete="off" autoCapitalize="off" value={pem} onInput={(e) => setPem(e.currentTarget.value)} /></label>}
      {how === "commands" && <><code class="ad-code">{checked.install_cmd}</code><CopyButton text={checked.install_cmd} label="Copy command" /><p class="dk-muted">Run this on the server, signed in as {checked.check.ssh_user}, then continue.</p></>}
      {error && <p class="dk-err" role="alert">{error}</p>}
      <div class="ad-actions"><button type="button" class="dk-btn" onClick={() => setChecked(null)}>Start over</button><button type="button" class="dk-btn primary" disabled={busy || !match || !checked.check.is_peer || (how === "paste" && !pem.trim())} onClick={() => void add()}>{busy ? "Adding…" : "Add server"}</button></div>
    </div>
  );
}
