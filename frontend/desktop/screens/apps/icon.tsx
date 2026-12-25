// Icons for checks, stacks and containers in the Apps screen.
import { Box, Layers } from "lucide-preact";
import { APP_ICONS, iconFor } from "../../../src/views/services/icons";
import type { Service } from "../../../src/types";

type IconName = keyof typeof APP_ICONS;

export function CheckIcon({ service, size = 18 }: { service: Pick<Service, "icon" | "name">; size?: number }) {
  const name = (service.icon || iconFor(service.name)) as IconName;
  const Icon = APP_ICONS[name];
  return (
    <span class="ap-ic" aria-hidden="true">
      {Icon ? <Icon size={size} strokeWidth={1.75} /> : <b>{(service.name[0] ?? "?").toUpperCase()}</b>}
    </span>
  );
}

export function StackIcon({ size = 16 }: { size?: number }) {
  return <Layers class="ap-kindicon" size={size} strokeWidth={1.75} aria-hidden="true" />;
}

export function ContainerIcon({ size = 16 }: { size?: number }) {
  return <Box class="ap-kindicon" size={size} strokeWidth={1.75} aria-hidden="true" />;
}
