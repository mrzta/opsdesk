// The one way the folded server sections run an action.
export type ServerRun = <T>(fn: () => Promise<T>, done: string | ((r: T) => string)) => Promise<T | undefined>;
