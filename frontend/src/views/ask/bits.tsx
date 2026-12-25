// Ask OpsDesk from anywhere in the app: hand a question to the Ask page, and know whether it can answer.
import { useEffect, useState } from "preact/hooks";
import { read } from "../../api";
import { navigate } from "../../router";

export type Turn = {
  id: string; question: string; at: number; answer: string | null; error: string | null; running: boolean; step: string;
  pages: { label: string; href: string }[] | null; steps: string[] | null; secs: number | null; tokens: number;
  fixes: { label: string; ask: string; lines: string[] | null; done: string | null }[];
};
export type AuditInfo = { last: { id: string; created: number; trigger: string; counts: Record<string, number> } | null; failed: boolean; running: boolean };
export type AskPage = {
  ready: boolean; why_not: string; provider: string; samples: string[]; audit: AuditInfo;
  chats: { id: string; title: string; at: number }[]; chat: { id: string; turns: Turn[] } | null;
};

let waiting = "";

/** Open the Ask page and ask this there. In memory only: an address alone never starts a question. */
export function askNow(question: string) {
  waiting = question;
  navigate("/ask");
  dispatchEvent(new Event("opsdesk-ask"));
}

export function takeWaiting(): string {
  const q = waiting;
  waiting = "";
  return q;
}


export function useAsk(): AskPage | null {
  const [d, setD] = useState<AskPage | null>(null);
  useEffect(() => {
    let live = true;
    read<AskPage>("ask.view").then((r) => live && setD(r), () => {}); // a shortcut: without it the page still works
    return () => void (live = false);
  }, []);
  return d;
}

const COUNT: [string, string][] = [["critical", "critical"], ["warning", "warning"], ["info", "to know about"]];
export function countWords(counts: Record<string, number>): string {
  const said = COUNT.filter(([k]) => counts[k]).map(([k, w]) => `${counts[k]} ${w}${k === "warning" && counts[k] > 1 ? "s" : ""}`);
  return said.join(", ") || "nothing wrong";
}

const inline = (s: string) =>
  s.split(/(\*\*[^*]+\*\*|`[^`]+`)/).map((x, i) => (x.startsWith("**") ? <strong key={i}>{x.slice(2, -2)}</strong> : x.startsWith("`") ? <code key={i}>{x.slice(1, -1)}</code> : x));

/** The answer as paragraphs and lists. Everything else stays plain text: no links, no pictures. */
export function Prose({ text }: { text: string }) {
  const out: { list: boolean; lines: string[] }[] = [];
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    const item = /^(?:[-*•]|\d+[.)])\s+(.*)$/.exec(line);
    const last = out.at(-1);
    if (!line) out.push({ list: false, lines: [] });
    else if (item) last?.list ? last.lines.push(item[1]) : out.push({ list: true, lines: [item[1]] });
    else if (last && !last.list) last.lines.push(line.replace(/^#+\s*/, ""));
    else out.push({ list: false, lines: [line] });
  }
  return (
    <>
      {out.filter((b) => b.lines.length).map((b, i) => (b.list ? <ul key={i}>{b.lines.map((l, n) => <li key={n}>{inline(l)}</li>)}</ul> : <p key={i}>{inline(b.lines.join(" "))}</p>))}
    </>
  );
}
