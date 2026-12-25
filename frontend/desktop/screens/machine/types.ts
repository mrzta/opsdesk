import type { DeviceDetail } from "../../../src/device-store";
import type { Device } from "../../../src/types";

export type SectionProps = { device: Device; detail: DeviceDetail; reload: () => void };
