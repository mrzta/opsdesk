// A shell starts by itself only when a button of OpsDesk was pressed a moment ago. An address opened from
// anywhere else, such as a link in a mail, first asks.
const key = (hostId: string) => `opsdesk-terminal-open:${hostId}`;

export function leaveTerminalMark(hostId: string) {
  try {
    localStorage.setItem(key(hostId), String(Date.now()));
  } catch {
    // private mode: the terminal page asks
  }
}

export function takeTerminalMark(hostId: string): boolean {
  try {
    const age = Date.now() - Number(localStorage.getItem(key(hostId)) || 0);
    localStorage.removeItem(key(hostId));
    return age >= 0 && age < 60_000;
  } catch {
    return false;
  }
}
