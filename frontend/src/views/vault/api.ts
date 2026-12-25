import { ApiFailure, call, fetchRaw, read, refusal, refused, session } from "../../api";
import { confirmed } from "../../confirm-you";
import type { VaultBackup, VaultSlot } from "./types";

export async function listVaults(): Promise<VaultSlot[]> {
  const res = await read<{ vaults: VaultSlot[] }>("vault.list", {});
  return res.vaults ?? [];
}

export async function createVaultSlot(input: {
  name: string;
  source: "local" | "s3";
  s3_cid?: string;
  s3_bucket?: string;
  s3_key?: string;
  auto_lock_secs?: number;
}): Promise<VaultSlot> {
  const res = await call<{ vault: VaultSlot }>("vault.create_slot", input);
  return res.vault;
}

export async function deleteVaultSlot(id: string, deleteFile: boolean): Promise<void> {
  await confirmed(() => call("vault.delete", { id, delete_file: deleteFile, confirm: true }));
}

export async function listVaultBackups(id: string): Promise<VaultBackup[]> {
  const res = await read<{ backups: VaultBackup[] }>("vault.backups", { id });
  return res.backups ?? [];
}

export async function restoreVaultBackup(id: string, ts: string): Promise<void> {
  const s = await session();
  await confirmed(async () => {
    await fetchRaw(
      `/api/v1/files/vault/${encodeURIComponent(id)}/restore/${encodeURIComponent(ts)}`,
      { method: "POST", headers: { "X-CSRF-Token": s.csrf } },
      async (r) => {
        const j = await r.json().catch(() => null);
        if (!j?.ok) throw await refusedBody(r, j);
      },
    );
  });
}

export async function fetchVaultBlob(
  id: string,
): Promise<{ data: ArrayBuffer | null; etag: string }> {
  return confirmed(async () => {
    return fetchRaw(`/api/v1/files/vault/${encodeURIComponent(id)}`, {}, async (r) => {
      if (r.status === 204) return { data: null, etag: "none" };
      const etag = (r.headers.get("ETag") || "").replace(/^"|"$/g, "");
      return { data: await r.arrayBuffer(), etag };
    });
  });
}

export async function fetchVaultBackup(id: string, ts: string): Promise<Blob> {
  return confirmed(async () => {
    return fetchRaw(`/api/v1/files/vault/${encodeURIComponent(id)}/backups/${encodeURIComponent(ts)}`, {}, (r) => r.blob());
  });
}

/** A success status whose body is not the expected answer. */
async function refusedBody(r: Response, j: unknown): Promise<ApiFailure> {
  return j ? refusal(r.status, j, r.headers.get("X-Request-Id"), true) : refused(r, true);
}

/** An ApiFailure, or fetchRaw would take it for a server that did not answer. */
export class VaultConflictError extends ApiFailure {
  constructor(msg: string) {
    super(409, { code: "conflict", message: msg }, true);
    this.name = "VaultConflictError";
  }
}

export async function putVaultBlob(
  id: string,
  data: ArrayBuffer,
  opts: { ifMatch?: string; createOnly?: boolean },
): Promise<{ etag: string; size: number; updated_at: number }> {
  return confirmed(async () => {
    const s = await session();
    const headers: Record<string, string> = {
      "Content-Type": "application/octet-stream",
      "X-CSRF-Token": s.csrf,
    };
    if (opts.createOnly) {
      headers["If-None-Match"] = "*";
    } else if (opts.ifMatch && opts.ifMatch !== "none") {
      headers["If-Match"] = `"${opts.ifMatch}"`;
    }
    return fetchRaw(`/api/v1/files/vault/${encodeURIComponent(id)}`, { method: "PUT", headers, body: data }, async (r) => {
      const j = await r.json().catch(() => null);
      if (r.status === 409) throw new VaultConflictError(j?.error?.message || "This vault changed elsewhere. Merge or reload before saving.");
      if (!j?.ok) throw await refusedBody(r, j);
      return j.result;
    }, [409]);
  });
}
