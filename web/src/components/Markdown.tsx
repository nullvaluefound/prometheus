import { createElement, type ReactNode } from "react";

/** Turns a link target into an in-app or external href, or null to show the link text without a link. */
export type Resolve = (href: string) => string | null;

/**
 * A small Markdown renderer for the Forge's own role and skill files. It builds React elements only, never HTML
 * strings, so file text can never become markup. It covers what those files use: front matter, headings, lists,
 * fenced code, tables, quotes, rules, and inline code, bold, italic and links.
 */
export function Markdown({ text, resolve }: { text: string; resolve: Resolve }) {
  return <div className="markdown">{blocks(text.replace(/\r\n?/g, "\n"), resolve)}</div>;
}

const ITEM = /^(\s*)([-*+]|\d+[.)])\s+(.*)$/;
const FENCE = /^\s*(```|~~~)/;
const RULE = /^\s*([-*_])(\s*\1){2,}\s*$/;
const TABLE_RULE = /^\s*\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)*\|?\s*$/;

function startsBlock(line: string): boolean {
  return FENCE.test(line) || /^#{1,6}\s/.test(line) || ITEM.test(line) || /^\s*>/.test(line) || RULE.test(line) ||
    line.trim().startsWith("|");
}

function blocks(source: string, resolve: Resolve): ReactNode[] {
  const lines = source.split("\n");
  const out: ReactNode[] = [];
  let i = 0;
  if (lines[0] === "---") {
    const end = lines.indexOf("---", 1);
    if (end > 0) {
      const rows = lines.slice(1, end).flatMap((line) => {
        const at = line.indexOf(":");
        return at > 0 ? [[line.slice(0, at).trim(), line.slice(at + 1).trim()] as const] : [];
      });
      out.push(
        <dl className="md-front" key="front">
          {rows.map(([key, value]) => (
            <div key={key}>
              <dt>{key}</dt>
              <dd>{inline(value, resolve)}</dd>
            </div>
          ))}
        </dl>,
      );
      i = end + 1;
    }
  }
  while (i < lines.length) {
    const line = lines[i];
    const key = `b${i}`;
    if (!line.trim()) {
      i++;
      continue;
    }
    const fence = line.match(FENCE);
    if (fence) {
      const body: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith(fence[1])) body.push(lines[i++]);
      i++;
      out.push(
        <pre key={key} className="md-code">
          <code>{body.join("\n")}</code>
        </pre>,
      );
      continue;
    }
    const heading = line.match(/^(#{1,6})\s+(.*)$/);
    if (heading) {
      // The page already has its h1, so a file's headings start at h2.
      out.push(createElement(`h${Math.min(heading[1].length + 1, 6)}`, { key }, inline(heading[2], resolve)));
      i++;
      continue;
    }
    if (RULE.test(line)) {
      out.push(<hr key={key} />);
      i++;
      continue;
    }
    if (line.trim().startsWith("|") && i + 1 < lines.length && TABLE_RULE.test(lines[i + 1])) {
      const header = cells(line);
      const rows: string[][] = [];
      i += 2;
      while (i < lines.length && lines[i].trim().startsWith("|")) rows.push(cells(lines[i++]));
      out.push(
        <div key={key} className="table-wrap">
          <table className="md-table">
            <thead>
              <tr>
                {header.map((cell, index) => (
                  <th key={index}>{inline(cell, resolve)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((row, index) => (
                <tr key={index}>
                  {row.map((cell, column) => (
                    <td key={column}>{inline(cell, resolve)}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
      continue;
    }
    if (/^\s*>/.test(line)) {
      const quoted: string[] = [];
      while (i < lines.length && /^\s*>/.test(lines[i])) quoted.push(lines[i++].replace(/^\s*>\s?/, ""));
      out.push(<blockquote key={key}>{blocks(quoted.join("\n"), resolve)}</blockquote>);
      continue;
    }
    if (ITEM.test(line)) {
      const items: { indent: number; ordered: boolean; text: string }[] = [];
      while (i < lines.length && lines[i].trim()) {
        const match = lines[i].match(ITEM);
        if (match) items.push({ indent: match[1].length, ordered: /\d/.test(match[2]), text: match[3] });
        else if (/^\s/.test(lines[i]) && items.length) items[items.length - 1].text += " " + lines[i].trim();
        else break;
        i++;
      }
      out.push(<div key={key}>{list(items, 0, resolve)[0]}</div>);
      continue;
    }
    const paragraph: string[] = [];
    while (i < lines.length && lines[i].trim() && (paragraph.length === 0 || !startsBlock(lines[i]))) {
      paragraph.push(lines[i++].trim());
    }
    out.push(<p key={key}>{inline(paragraph.join(" "), resolve)}</p>);
  }
  return out;
}

function cells(line: string): string[] {
  const inner = line.trim().replace(/^\|/, "").replace(/\|$/, "");
  return inner.split(/(?<!\\)\|/).map((cell) => cell.trim().replace(/\\\|/g, "|"));
}

function list(items: { indent: number; ordered: boolean; text: string }[], from: number, resolve: Resolve): [ReactNode, number] {
  const base = items[from].indent;
  const ordered = items[from].ordered;
  const children: ReactNode[] = [];
  let i = from;
  while (i < items.length && items[i].indent >= base) {
    if (items[i].indent > base) {
      i++;
      continue;
    }
    const item = items[i++];
    let nested: ReactNode = null;
    if (i < items.length && items[i].indent > base) {
      const [node, next] = list(items, i, resolve);
      nested = node;
      i = next;
    }
    children.push(
      <li key={i}>
        {inline(item.text, resolve)}
        {nested}
      </li>,
    );
  }
  return [ordered ? <ol>{children}</ol> : <ul>{children}</ul>, i];
}

function inline(text: string, resolve: Resolve): ReactNode[] {
  // code, bold, a link, then italic. Underscore emphasis is left out: the files are full of snake_case names.
  const pattern = /(`+)([\s\S]*?)\1|\*\*(.+?)\*\*|\[([^\]]+)\]\(([^)\s]+)(?:\s+"[^"]*")?\)|\*([^*\s][^*]*?)\*/g;
  const out: ReactNode[] = [];
  let last = 0;
  let key = 0;
  for (let match = pattern.exec(text); match; match = pattern.exec(text)) {
    if (match.index > last) out.push(text.slice(last, match.index));
    if (match[1]) {
      out.push(<code key={key++}>{match[2]}</code>);
    } else if (match[3] !== undefined) {
      out.push(<strong key={key++}>{inline(match[3], resolve)}</strong>);
    } else if (match[4] !== undefined) {
      const href = resolve(match[5]);
      const external = href !== null && /^https?:\/\//i.test(href);
      out.push(
        href ? (
          <a key={key++} href={href} {...(external ? { target: "_blank", rel: "noopener noreferrer" } : {})}>
            {inline(match[4], resolve)}
          </a>
        ) : (
          <span key={key++} className="md-link-text" title={match[5]}>
            {inline(match[4], resolve)}
          </span>
        ),
      );
    } else if (match[6] !== undefined) {
      out.push(<em key={key++}>{inline(match[6], resolve)}</em>);
    }
    last = pattern.lastIndex;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}
