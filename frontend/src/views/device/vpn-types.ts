// Shared callback type for VPN settings sections.
export type VpnRun = <T>(fn: () => Promise<T>, done: string | ((r: T) => string)) => Promise<T | undefined>;
