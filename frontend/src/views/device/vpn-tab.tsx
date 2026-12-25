// VPN access tab state and device-level profile actions.
import { useEffect, useState } from "preact/hooks";
import { read } from "../../api";
import { sayWarnings } from "../../modal";
import { type DeviceVpn, useClientRate } from "../../device-store";
import { errMessage, op } from "../network/common";
import { navigate } from "../../router";
import { load } from "../../store";
import type { Device } from "../../types";
import { Status } from "../network/common";
import { type Links, readLinks } from "../network/exits";
import { type ClientHistory } from "./vpn-chart";
import { VpnProfileSections } from "./vpn-profile";
import { VpnRoutingSections } from "./vpn-routing";
import { VpnLimitsSections } from "./vpn-limits";

export function DeviceVpnTab({
  device,
  vpn,
  reload,
}: {
  device: Device;
  vpn: DeviceVpn | null;
  reload: () => void;
}) {
  const liveRate = useClientRate(device.vpn?.name ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [note, setNote] = useState("");

  const [ttl, setTtl] = useState("24h");
  const [inviteReveal, setInviteReveal] = useState<{ url: string; expires: number } | null>(null);
  const [copied, setCopied] = useState(false);
  const [enableExp, setEnableExp] = useState("7d");

  const [displayName, setDisplayName] = useState(vpn?.display_name ?? "");
  const [devType, setDevType] = useState(vpn?.device_type ?? "other");
  const [owner, setOwner] = useState(vpn?.owner ?? "");
  const [clientNote, setClientNote] = useState(vpn?.note ?? "");
  const [place, setPlace] = useState(vpn?.place ?? "");

  const [tunnel, setTunnel] = useState<"full" | "split">(vpn?.tunnel ?? "full");
  const [expiryChoice, setExpiryChoice] = useState<"never" | "1d" | "7d" | "30d" | "at">(vpn?.expiry.state === "active" ? "at" : "never");
  const [expiryAt, setExpiryAt] = useState("");
  const [capGib, setCapGib] = useState(vpn?.usage.cap_gib ?? "");

  const [histRange, setHistRange] = useState("24h");
  const [hist, setHist] = useState<ClientHistory | null>(null);
  const [histErr, setHistErr] = useState("");

  const [links, setLinks] = useState<Links | null>(null);
  const [exitFresh, setExitFresh] = useState(false);
  useEffect(() => {
    if (vpn && !vpn.managed) readLinks().then(setLinks, () => setLinks(null));
  }, [vpn?.name, vpn?.managed, note]);

  const [removeOpen, setRemoveOpen] = useState(false);
  const [removeText, setRemoveText] = useState("");

  useEffect(() => {
    if (!vpn) return;
    setDisplayName(vpn.display_name);
    setDevType(vpn.device_type);
    setOwner(vpn.owner);
    setClientNote(vpn.note);
    setPlace(vpn.place);
    setTunnel(vpn.tunnel);
    setExpiryChoice(vpn.expiry.state === "active" ? "at" : "never");
    if (vpn.expiry.expires_at > 0) {
      const dt = new Date(vpn.expiry.expires_at * 1000);
      const pad = (x: number) => String(x).padStart(2, "0");
      setExpiryAt(`${dt.getFullYear()}-${pad(dt.getMonth() + 1)}-${pad(dt.getDate())}T${pad(dt.getHours())}:${pad(dt.getMinutes())}`);
    }
    setCapGib(vpn.usage.cap_gib);
  }, [vpn?.name, vpn?.display_name, vpn?.device_type, vpn?.owner, vpn?.note, vpn?.place, vpn?.tunnel, vpn?.expiry.expires_at, vpn?.usage.cap_gib]);

  useEffect(() => {
    if (!vpn?.name) return;
    let stop = false;
    read<ClientHistory>("activity.client_history", { name: vpn.name, range_key: histRange }).then(
      (r) => !stop && (setHist(r), setHistErr("")),
      (e) => !stop && setHistErr(errMessage(e)),
    );
    return () => void (stop = true);
  }, [vpn?.name, histRange]);

  if (!vpn) return <p class="muted">Loading VPN access…</p>;

  async function run<T>(fn: () => Promise<T>, done: string | ((r: T) => string)): Promise<T | undefined> {
    setBusy(true);
    setError("");
    setNote("");
    try {
      const r = await fn();
      await load();
      reload();
      setNote(typeof done === "function" ? done(r) : done);
      return r;
    } catch (e) {
      setError(errMessage(e));
      return undefined;
    } finally {
      setBusy(false);
    }
  }

  async function createInvite(e: Event) {
    e.preventDefault();
    const res = await run(
      () => op<{ token: string; expires: number }>("invites.create", { name: vpn!.name, ttl }),
      "Invite link created.",
    );
    if (res?.token) {
      setInviteReveal({ url: `${location.origin}/i/${res.token}`, expires: res.expires });
      setCopied(false);
    }
  }

  async function removeClient(e: Event) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      sayWarnings((await op<{ warnings: string[] }>("clients.remove", { name: vpn!.name, confirm: removeText.trim() })).warnings);
      await load();
      navigate(device.managed ? `/devices/${encodeURIComponent(`host-${device.host_id}`)}` : "/devices");
    } catch (err) {
      setError(errMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div class="stack">
      <Status error={error} note={note} />
      <VpnProfileSections
        vpn={vpn}
        liveRate={liveRate}
        busy={busy}
        enableExp={enableExp}
        setEnableExp={setEnableExp}
        inviteReveal={inviteReveal}
        copied={copied}
        setInviteReveal={setInviteReveal}
        setCopied={setCopied}
        ttl={ttl}
        setTtl={setTtl}
        run={run}
        createInvite={createInvite}
      />
      <VpnRoutingSections
        vpn={vpn}
        busy={busy}
        tunnel={tunnel}
        setTunnel={setTunnel}
        links={links}
        exitFresh={exitFresh}
        setExitFresh={setExitFresh}
        run={run}
        displayName={displayName}
        setDisplayName={setDisplayName}
        devType={devType}
        setDevType={setDevType}
        owner={owner}
        setOwner={setOwner}
        clientNote={clientNote}
        setClientNote={setClientNote}
        place={place}
        setPlace={setPlace}
      />
      <VpnLimitsSections
        device={device}
        vpn={vpn}
        busy={busy}
        expiryChoice={expiryChoice}
        setExpiryChoice={setExpiryChoice}
        expiryAt={expiryAt}
        setExpiryAt={setExpiryAt}
        capGib={capGib}
        setCapGib={setCapGib}
        run={run}
        histRange={histRange}
        setHistRange={setHistRange}
        histErr={histErr}
        hist={hist}
        removeOpen={removeOpen}
        setRemoveOpen={setRemoveOpen}
        removeText={removeText}
        setRemoveText={setRemoveText}
        removeClient={removeClient}
      />
    </div>
  );
}
