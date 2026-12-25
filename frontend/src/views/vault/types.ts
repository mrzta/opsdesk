export type VaultSlot = {
  id: string;
  name: string;
  source: "local" | "s3";
  s3_cid: string;
  s3_bucket: string;
  s3_key: string;
  auto_lock_secs: number;
  created_at: number;
  updated_at: number;
  initialized: boolean;
  size: number | null;
  etag: string;
  backup_count: number;
  error: string;
};

export type VaultBackup = {
  ts: string;
  size: number;
  mtime: number;
};

export type VaultCustomField = {
  name: string;
  value: string;
  protected: boolean;
};

export type VaultAttachment = {
  name: string;
  size: number;
};

export type VaultEntryHistoryItem = {
  index: number;
  updatedAt: string;
  changedFields: string[];
  matchesCurrent: boolean;
  title: string;
  username: string;
  password: string;
  url: string;
  totp: string;
  totpField: string;
  notes: string;
  tags: string[];
  customFields: VaultCustomField[];
  expiresAt: string | null;
  favorite: boolean;
  attachments: VaultAttachment[];
};

export type VaultGroup = {
  id: string;
  name: string;
  parentId: string | null;
  depth: number;
  pathLabel: string;
  previousParentGroupId: string | null;
  isRecycleBin: boolean;
  inRecycleBin: boolean;
  count: number;
  totalEntryCount: number;
};

export type VaultEntry = {
  id: string;
  groupId: string;
  previousParentGroupId: string | null;
  inRecycleBin: boolean;
  title: string;
  username: string;
  password: string;
  url: string;
  totp: string;
  totpField: string;
  notes: string;
  tags: string[];
  customFields: VaultCustomField[];
  expiresAt: string | null;
  favorite: boolean;
  createdAt: string;
  updatedAt: string;
  attachments: VaultAttachment[];
  history: VaultEntryHistoryItem[];
};

export type VaultSnapshot = {
  groups: VaultGroup[];
  entries: VaultEntry[];
  recycleBinId: string | null;
  recycleBinEnabled: boolean;
  rootGroupId: string;
  attachmentCount: number;
  historyMaxItems: number;
  historyMaxSize: number;
};

export type KdfInfo = {
  alg: "Argon2id" | "Argon2d" | "AES-KDF" | "Unknown";
  memoryMiB: number;
  iterations: number;
  parallelism: number;
  isWeak: boolean;
};

export type PlainJsonExport = {
  format: "opsdesk-vault-plain";
  version: 1;
  exported_at: string;
  groups: { id: string; name: string; parent_id: string | null }[];
  entries: {
    id: string;
    group_id: string;
    title: string;
    username: string;
    password: string;
    url: string;
    totp: string;
    notes: string;
    tags: string[];
    custom_fields: VaultCustomField[];
    expires_at: string | null;
    favorite: boolean;
    created_at: string;
    updated_at: string;
  }[];
};

export type EncryptedJsonEnvelope = {
  format: "opsdesk-vault-json";
  version: 1;
  kdf: { alg: "pbkdf2-sha256"; salt: string; iter: number };
  cipher: { alg: "aes-256-gcm"; nonce: string };
  ciphertext: string;
};
