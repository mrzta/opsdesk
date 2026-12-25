export type FieldType = "string" | "integer" | "number" | "boolean" | "enum" | "parts";

export type FieldGroup =
  | "general"
  | "cpu"
  | "memory"
  | "disk"
  | "network"
  | "dns"
  | "options"
  | "cloudinit"
  | "display"
  | "devices"
  | "other";

export type Field = {
  key: string;
  indexed: boolean;
  count: boolean | number;
  type: FieldType;
  help: string;
  default: string | number | boolean | null;
  min?: number | null;
  max?: number | null;
  max_length?: number | null;
  pattern?: string;
  format?: string;
  choices?: Array<string | number | boolean>;
  required?: boolean;
  parts?: Field[];
  default_part?: string;
  group: FieldGroup | "";
  locked: string;
};

export type Schema = {
  version: string;
  config: Field[];
  create: Field[];
  actions: { id: string; params: Field[] }[];
};

export type Choices = {
  bridges: string[];
  storages: { name: string; content: string[]; free: number; total: number }[];
  nodes: string[];
  isos: { volid: string; name: string }[];
  usb: { id: string; name: string }[];
  pci: { id: string; name: string }[];
  cpu_models: string[];
};

export type Value =
  | string
  | number
  | boolean
  | Record<string, string | number | boolean>;

export type Values = Record<string, Value>;
