// An answer as plain text blocks: paragraphs, lists, **bold** and `code`. Never HTML.
import type { ComponentChildren } from "preact";

type Block = { list: boolean; lines: string[] };

function inline(text: string): ComponentChildren {
  return text.split(/(\*\*[^*]+\*\*|`[^`]+`)/).map((part, i) =>
    part.startsWith("**") ? (
      <strong key={i}>{part.slice(2, -2)}</strong>
    ) : part.startsWith("`") ? (
      <code key={i}>{part.slice(1, -1)}</code>
    ) : (
      part
    ),
  );
}

/** The text in paragraphs and lists: headings are flattened and every line stays text. */
export function Prose({ text }: { text: string }) {
  const blocks: Block[] = [];
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    const item = /^(?:[-*•]|\d+[.)])\s+(.*)$/.exec(line);
    const last = blocks.at(-1);
    if (!line) blocks.push({ list: false, lines: [] });
    else if (item) last?.list ? last.lines.push(item[1]) : blocks.push({ list: true, lines: [item[1]] });
    else if (last && !last.list) last.lines.push(line.replace(/^#+\s*/, ""));
    else blocks.push({ list: false, lines: [line] });
  }
  return (
    <div class="ak-prose">
      {blocks
        .filter((b) => b.lines.length)
        .map((b, i) =>
          b.list ? (
            <ul key={i}>{b.lines.map((line, n) => <li key={n}>{inline(line)}</li>)}</ul>
          ) : (
            <p key={i}>{inline(b.lines.join(" "))}</p>
          ),
        )}
    </div>
  );
}
