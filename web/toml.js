// lightweight TOML syntax highlighter for the config editor backdrop.
// every token is HTML-escaped so untrusted configs from shared links cannot
// inject markup.

function esc(text) {
  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function span(cls, text) {
  return `<span class="hl-${cls}">${esc(text)}</span>`;
}

// split a line into [code, comment], ignoring `#` inside single/double quotes
function splitComment(line) {
  let quote = "";
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote === '"') {
      if (ch === "\\") i++;
      else if (ch === '"') quote = "";
    } else if (quote === "'") {
      if (ch === "'") quote = "";
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === "#") {
      return [line.slice(0, i), line.slice(i)];
    }
  }
  return [line, ""];
}

function highlightValue(text) {
  let out = "";
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    if (ch === '"' || ch === "'") {
      let end = i + 1;
      while (end < text.length) {
        if (ch === '"' && text[end] === "\\") end += 2;
        else if (text[end] === ch) { end++; break; }
        else end++;
      }
      out += span("string", text.slice(i, end));
      i = end;
      continue;
    }
    const rest = text.slice(i);
    const word = /^(?:true|false)\b/.exec(rest);
    if (word) {
      out += span("bool", word[0]);
      i += word[0].length;
      continue;
    }
    const num = /^[+-]?(?:0x[0-9a-fA-F_]+|0o[0-7_]+|0b[01_]+|\d[\d_]*(?:\.\d[\d_]*)?)\b/.exec(rest);
    if (num) {
      out += span("number", num[0]);
      i += num[0].length;
      continue;
    }
    if ("[],{}".includes(ch)) {
      out += span("punct", ch);
      i++;
      continue;
    }
    out += esc(ch);
    i++;
  }
  return out;
}

function highlightLine(line) {
  const [code, comment] = splitComment(line);
  const tail = comment ? span("comment", comment) : "";
  const section = /^(\s*)(\[\[?[^[\]]+\]?\])(\s*)$/.exec(code);
  if (section) {
    return esc(section[1]) + span("section", section[2]) + esc(section[3]) + tail;
  }
  const pair = /^(\s*)([A-Za-z0-9_.-]+|"[^"]*"|'[^']*')(\s*=\s*)(.*)$/.exec(code);
  if (pair) {
    return (
      esc(pair[1]) +
      span("key", pair[2]) +
      span("punct", pair[3]) +
      highlightValue(pair[4]) +
      tail
    );
  }
  return highlightValue(code) + tail;
}

export function highlightToml(text) {
  const rendered = text.split("\n").map(highlightLine).join("\n");
  // a trailing newline keeps the backdrop height aligned with the textarea
  return rendered + "\n";
}
