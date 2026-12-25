// The parts of Docker: the same tabs on both interfaces and on every one of them.
import type { HeadTab } from "../../page-head";

export function dockerTabs(here: "stacks" | "containers" | "registries"): HeadTab[] {
  return [
    { label: "Stacks", href: "/app/apps", on: here === "stacks" },
    { label: "Containers", href: "/app/apps/containers", on: here === "containers" },
    { label: "Registries", href: "/app/apps/registries", on: here === "registries" },
  ];
}
