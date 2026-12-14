/**
 * The static parts of a report page: its stylesheet and its one script.
 *
 * Both are constants. They are identical on every run, and the page carries their SHA-256 hash
 * in its Content-Security-Policy, so only these exact bytes can run or style the page. They are
 * kept apart from the code that builds the page so that what the browser executes can be read
 * in one place.
 *
 * Rules the script follows (test/e2e.test.mjs checks them by running it against a fake document
 * that fails on any other behaviour):
 *  - no eval, no Function constructor, no string timers, no network call, no storage;
 *  - no innerHTML, outerHTML, insertAdjacentHTML or document.write; no inline event handlers
 *    (controls get their listeners with addEventListener);
 *  - every string that comes from the data is inserted with createTextNode, after control and
 *    format characters were made visible;
 *  - the general attribute helper accepts a closed list of names and values and rejects href;
 *    links are made by one dedicated function from a closed map of file names built by the
 *    program and checked again against ^report-[A-Za-z0-9_-]+\.html$ (the only fragment ever
 *    read is ^#e[0-9]{1,9}$, from the address of the page itself);
 *  - counts use Map, never a plain object, so a client or label called __proto__ is only text;
 *  - the text of a filter is compared with String.includes on lowercased text, and no regular
 *    expression is ever built from data.
 */

export const PAGE_CSS = `
:root{color-scheme:light;--bg:#f5f7fa;--card:#ffffff;--ink:#0f1b2d;--muted:#52617a;--line:#d8dfe9;--rail:#b9c5d6;--link:#0b5cad;
--ok-bg:#e6f7ef;--ok-line:#1f9d6b;--ok-ink:#0b6b45;--bad:#b42323;--bad-bg:#fdeeee;--bad-line:#d65a5a;
--warn-bg:#fff6e0;--warn-line:#d9a21b;--code:#eef2f7;--shadow:0 1px 2px rgba(15,27,45,.06),0 6px 18px rgba(15,27,45,.05)}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
[hidden]{display:none!important}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,
"Helvetica Neue",Arial,sans-serif}
main{max-width:900px;margin:0 auto;padding:28px 16px 48px}
h1{font-size:1.6rem;line-height:1.25;margin:0 0 6px;overflow-wrap:anywhere}
h2{font-size:1.05rem;margin:0 0 8px}
.sub{margin:0 0 18px;color:var(--muted);font-size:.95rem}
.facts{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:4px 14px;margin:0 0 22px;font-size:.92rem}
.facts dt{color:var(--muted)}
.facts dd{margin:0;overflow-wrap:anywhere}
code,pre,.hash{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace}
code{background:var(--code);border-radius:6px;padding:1px 6px;font-size:.84rem;overflow-wrap:anywhere;
word-break:break-all}
.badge{border:1px solid var(--ok-line);background:var(--ok-bg);border-radius:14px;padding:16px 18px;margin:0 0 20px}
.badge.bad{border-color:var(--bad-line);background:var(--bad-bg)}
.badge.warn{border-color:var(--warn-line);background:var(--warn-bg)}
.badge .big{font-size:1.2rem;font-weight:700;color:var(--ok-ink);margin:0;overflow-wrap:anywhere}
.badge.bad .big{color:var(--bad)}
.badge.warn .big{color:var(--ink)}
.badge .small{margin:4px 0 0;color:var(--muted);font-size:.88rem}
.note{margin:0 0 14px;color:var(--muted);font-size:.9rem;overflow-wrap:anywhere}
.warn{margin:0 0 14px;padding:10px 12px;border:1px solid var(--warn-line);background:var(--warn-bg);
border-radius:8px;font-size:.9rem;overflow-wrap:anywhere}
ol.rail{list-style:none;margin:0 0 18px;padding:0 0 0 22px;border-left:3px solid var(--line)}
ol.rail li{position:relative;margin:0 0 14px;padding:14px 16px;background:var(--card);border:1px solid var(--line);
border-radius:12px;box-shadow:var(--shadow);min-width:0}
ol.rail li::before{content:"";position:absolute;left:-31px;top:20px;width:13px;height:13px;border-radius:50%;
background:var(--rail);border:3px solid var(--bg)}
ol.rail li.gap{border-style:dashed;color:var(--muted)}
ol.rail li.gap::before{background:var(--warn-line)}
.head{display:flex;flex-wrap:wrap;gap:4px 12px;align-items:baseline;margin:0 0 6px}
.pos{font-weight:700}
.type{display:inline-block;padding:1px 10px;border:1px solid var(--line);border-radius:999px;background:var(--code);
color:var(--ink);font-size:.85rem;font-weight:600;overflow-wrap:anywhere}
.txt{margin:0 0 8px;padding:10px 12px;background:var(--code);border-radius:8px;font-family:inherit;font-size:.95rem;
line-height:1.5;white-space:pre-wrap;overflow-wrap:anywhere}
.brand{max-width:900px;margin:0 auto;padding:18px 16px 0;display:flex;align-items:center;gap:12px;font-weight:700}
.brand img{display:block;width:44px;height:44px;border-radius:10px}
.when{color:var(--muted);font-size:.85rem}
.hashline{margin:0 0 6px;font-size:.85rem;color:var(--muted);overflow-wrap:anywhere}
pre{margin:0;padding:10px 12px;background:var(--code);border-radius:8px;font-size:.82rem;line-height:1.45;
white-space:pre-wrap;overflow-wrap:anywhere}
.trunc{margin:6px 0 0;color:var(--muted);font-size:.82rem;font-style:italic}
.box{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin:0 0 18px}
.box.tip{border-color:var(--rail)}
.box ul{margin:6px 0 0;padding-left:20px}
.box li{margin:3px 0;overflow-wrap:anywhere}
.tablewrap{overflow-x:auto;margin:0 0 18px}
table{border-collapse:collapse;width:100%;font-size:.9rem}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);overflow-wrap:anywhere;vertical-align:top}
a{color:var(--link)}
a:focus-visible,input:focus-visible,select:focus-visible,button:focus-visible{outline:3px solid var(--link);
outline-offset:2px}
.filters{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:0 0 14px;padding:12px;
background:var(--card);border:1px solid var(--line);border-radius:12px}
.ctl{min-width:0}
.ctl label{display:block;font-size:.8rem;color:var(--muted);margin:0 0 2px}
input,select,button{font:inherit;color:var(--ink);background:var(--card);border:1px solid var(--muted);
border-radius:8px;padding:6px 8px;max-width:100%}
.ctl input,.ctl select{width:100%}
button{cursor:pointer;background:var(--code)}
button:disabled{opacity:.55;cursor:default}
textarea{display:block;width:100%;font:inherit;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;
font-size:.82rem;color:var(--ink);background:var(--code);border:1px solid var(--muted);border-radius:8px;padding:8px 10px;
margin:0 0 10px;resize:vertical;overflow-wrap:anywhere;field-sizing:content}
textarea:focus-visible{outline:3px solid var(--link);outline-offset:2px}
.pager{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin:0 0 18px}
.detail{margin:0 0 18px}
.detail .facts{margin:0 0 14px}
footer{margin-top:26px;color:var(--muted);font-size:.82rem}
@media print{body{background:#fff;color:#000}ol.rail li,.box,.badge{box-shadow:none;break-inside:avoid}main{padding:0}
.filters,.pager,button{display:none}}
`;

/** The one executable script of a page. Plain ES2018, no template literal inside it. */
export const PAGE_SCRIPT = String.raw`'use strict';
(function () {
  var FILE_RE = /^report-[A-Za-z0-9_-]+\.html$/;
  var FRAG_RE = /^#e[0-9]{1,9}$/;
  var ID_RE = /^e[0-9]{1,9}$/;
  var DATE_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;
  var IDX_RE = /^[0-9]{1,6}$/;
  var CLASSES = new Set(['sub', 'facts', 'badge', 'bad', 'warn', 'big', 'small', 'note', 'rail', 'head',
    'pos', 'type', 'when', 'hashline', 'hash', 'trunc', 'box', 'tip', 'gap', 'filters', 'ctl', 'pager',
    'detail', 'tablewrap', 'txt']);
  var HEAD_ADVICE = 'Keep this statement somewhere this machine\'s files cannot reach: another disk, a synced folder, ' +
    'a note. If the most recent events are ever deleted, the copy will show it. A copy is not an independent timestamp.';
  var ROLES = new Set(['status', 'alert']);
  var CONTROL_IDS = new Set(['f-text', 'f-type', 'f-client', 'f-session', 'f-from', 'f-to', 'f-order', 'f-agent']);
  var INPUT_TYPES = new Set(['text', 'date', 'button']);
  var FIXED_VALUES = new Set(['', 'new', 'old']);
  var ARIA_LABELS = new Set(['Events', 'Agents', 'Filters', 'Pages', 'Chain head statement']);
  var TAGS = new Set(['div', 'section', 'h1', 'h2', 'p', 'span', 'strong', 'dl', 'dt', 'dd', 'ul', 'ol', 'li',
    'pre', 'code', 'a', 'table', 'thead', 'tbody', 'tr', 'th', 'td', 'input', 'select', 'option', 'button',
    'label', 'textarea']);
  var SHOWN = 50;
  var TIMELINE = 500;

  var root = document.getElementById('app');
  var data;
  try {
    data = JSON.parse(document.getElementById('piqrypt-data').textContent);
  } catch (e) {
    return;
  }
  if (!root || !data || typeof data !== 'object') return;

  /* Control, format, line and paragraph separators and lone surrogates are shown, never acted on. */
  function vis(value, keepNewline) {
    return String(value).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/gu, function (ch) {
      if (keepNewline && ch === '\n') return ch;
      return '\\u{' + ch.codePointAt(0).toString(16).toUpperCase() + '}';
    });
  }

  /* The general helper: a closed list of names, values checked. href is not in it. */
  function attr(node, name, value) {
    var ok = false;
    if (name === 'class') {
      ok = typeof value === 'string' && value.split(' ').every(function (c) { return CLASSES.has(c); });
    } else if (name === 'id') {
      ok = ID_RE.test(value) || CONTROL_IDS.has(value);
    } else if (name === 'for') {
      ok = CONTROL_IDS.has(value);
    } else if (name === 'type') {
      ok = INPUT_TYPES.has(value);
    } else if (name === 'value') {
      ok = FIXED_VALUES.has(value) || IDX_RE.test(value);
    } else if (name === 'readonly') {
      ok = value === '';
    } else if (name === 'rows') {
      ok = value === '14';
    } else if (name === 'role') {
      ok = ROLES.has(value);
    } else if (name === 'tabindex') {
      ok = value === '0' || value === '-1';
    } else if (name === 'aria-label') {
      ok = ARIA_LABELS.has(value);
    }
    if (!ok) throw new Error('attribute not allowed');
    node.setAttribute(name, value);
  }

  function el(tag, cls, kids) {
    if (!TAGS.has(tag)) throw new Error('tag not allowed');
    var node = document.createElement(tag);
    if (cls) attr(node, 'class', cls);
    (kids || []).forEach(function (kid) {
      if (kid === null || kid === undefined) return;
      node.appendChild(typeof kid === 'string' ? document.createTextNode(vis(kid, false)) : kid);
    });
    return node;
  }

  function pre(text, cls) {
    var node = document.createElement('pre');
    if (cls) attr(node, 'class', cls);
    node.appendChild(document.createTextNode(vis(text, true)));
    return node;
  }

  /*
   * The payload as plain lines, "key: value", for reading and for the text filter. A payload that
   * was cut is no longer JSON: it is then shown as it is. Keys and values are only ever read.
   */
  function readable(row) {
    var raw = vis(row.x, true);
    var value;
    try {
      value = JSON.parse(row.x);
    } catch (e) {
      return raw;
    }
    function isBox(v) { return v !== null && typeof v === 'object'; }
    function emptyText(v) { return Array.isArray(v) ? '[]' : '{}'; }
    function scalar(v) {
      if (typeof v === 'string') return v === '' ? '(empty)' : vis(v.split('\r\n').join('\n'), true);
      return String(v);
    }
    function indent(text) {
      return text.split('\n').map(function (line) { return '  ' + line; }).join('\n');
    }
    function entry(label, v, depth) {
      if (isBox(v)) {
        if (!Object.keys(v).length) return label + ' ' + emptyText(v);
        if (depth >= 6) return label + ' ' + vis(Array.from(JSON.stringify(v)).slice(0, 200).join(''), true);
        return label + '\n' + indent(block(v, depth + 1));
      }
      return label + ' ' + scalar(v).split('\n').join('\n  ');
    }
    function block(v, depth) {
      var lines = [];
      if (Array.isArray(v)) {
        v.forEach(function (item) { lines.push(entry('-', item, depth)); });
      } else {
        Object.keys(v).forEach(function (key) { lines.push(entry(vis(key, true) + ':', v[key], depth)); });
      }
      return lines.join('\n');
    }
    try {
      if (!isBox(value)) return scalar(value);
      return Object.keys(value).length ? block(value, 1) : emptyText(value);
    } catch (e) {
      return raw;
    }
  }

  var readableTexts = new Map();
  function readableOf(row) {
    if (!readableTexts.has(row.p)) readableTexts.set(row.p, readable(row));
    return readableTexts.get(row.p);
  }

  function focusNode(node) {
    if (node && typeof node.focus === 'function') node.focus();
  }

  function setHidden(node, flag) {
    if (flag) node.setAttribute('hidden', ''); else node.removeAttribute('hidden');
  }

  /* The one place an href is set: a file name made by the program, checked again here. */
  function link(text, file, fragment) {
    if (typeof file !== 'string' || !FILE_RE.test(file)) return null;
    var target = file;
    if (fragment !== undefined) {
      if (!FRAG_RE.test(fragment)) return null;
      target = file + fragment;
    }
    var a = document.createElement('a');
    a.setAttribute('href', target);
    a.appendChild(document.createTextNode(vis(text, false)));
    return a;
  }

  var pageFiles = new Map(Object.entries(data.pages && typeof data.pages === 'object' ? data.pages : {}));

  function utc(seconds) {
    if (typeof seconds !== 'number' || !isFinite(seconds)) return 'unknown time';
    var d = new Date(seconds * 1000);
    if (isNaN(d.getTime())) return 'unknown time';
    return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  }

  function tally(rows, pick) {
    var counts = new Map();
    rows.forEach(function (row) {
      var key = pick(row);
      if (typeof key !== 'string') return;
      counts.set(key, (counts.get(key) || 0) + 1);
    });
    return Array.from(counts.entries()).sort(function (a, b) {
      return b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0);
    });
  }

  function distinct(rows, pick) {
    return tally(rows, pick).map(function (e) { return e[0]; }).sort();
  }

  function summaryBox(rows) {
    var facts = [];
    [['By type', function (r) { return r.y; }], ['By client', function (r) { return r.c; }],
      ['By session', function (r) { return r.s; }]].forEach(function (pair) {
      var entries = tally(rows, pair[1]);
      if (!entries.length) return;
      var text = entries.slice(0, 10).map(function (e) { return e[0] + ': ' + e[1]; }).join(', ');
      if (entries.length > 10) text += ', and ' + (entries.length - 10) + ' more';
      facts.push(el('dt', null, [pair[0]]), el('dd', null, [text]));
    });
    if (!facts.length) return null;
    return el('section', 'box', [el('h2', null, ['Summary']), el('dl', 'facts', facts)]);
  }

  /* ---- controls: created here, wired with addEventListener, never stored ---- */
  function button(text, onClick) {
    var b = el('button', null, [text]);
    attr(b, 'type', 'button');
    b.addEventListener('click', onClick);
    return b;
  }

  function field(labelText, id, control) {
    var lab = el('label', null, [labelText]);
    attr(lab, 'for', id);
    attr(control, 'id', id);
    return el('div', 'ctl', [lab, control]);
  }

  function textField(labelText, id, onValue) {
    var n = el('input');
    attr(n, 'type', 'text');
    n.addEventListener('input', function () { onValue(String(n.value)); });
    return field(labelText, id, n);
  }

  function dateField(labelText, id, onValue) {
    var n = el('input');
    attr(n, 'type', 'date');
    var handler = function () { onValue(DATE_RE.test(String(n.value)) ? String(n.value) : ''); };
    n.addEventListener('input', handler);
    n.addEventListener('change', handler);
    return field(labelText, id, n);
  }

  function selectField(labelText, id, allText, values, onValue) {
    var n = el('select');
    var first = el('option', null, [allText]);
    attr(first, 'value', '');
    n.appendChild(first);
    values.forEach(function (v, i) {
      var o = el('option', null, [v]);
      attr(o, 'value', String(i));
      n.appendChild(o);
    });
    n.addEventListener('change', function () {
      var v = String(n.value);
      onValue(IDX_RE.test(v) && Number(v) < values.length ? values[Number(v)] : '');
    });
    return field(labelText, id, n);
  }

  function orderField(onValue) {
    var n = el('select');
    var a = el('option', null, ['Newest first']);
    attr(a, 'value', 'new');
    var b = el('option', null, ['Oldest first']);
    attr(b, 'value', 'old');
    n.appendChild(a);
    n.appendChild(b);
    n.addEventListener('change', function () { onValue(String(n.value) === 'old' ? 'old' : 'new'); });
    return field('Order', 'f-order', n);
  }

  /* The page buttons are drawn again with the list; keep the focus on the button that was used. */
  var pagerNow = null;
  function pager(current, pages, onGo) {
    var prev = button('Previous page', function () { onGo(current - 1, 'prev'); });
    var next = button('Next page', function () { onGo(current + 1, 'next'); });
    prev.disabled = current <= 0;
    next.disabled = current >= pages - 1;
    pagerNow = { prev: prev, next: next };
    return el('div', 'pager', [prev, el('span', null, ['Page ' + (current + 1) + ' of ' + pages]), next]);
  }
  function keepPagerFocus(which) {
    if (!pagerNow) return;
    var wanted = which === 'next' ? pagerNow.next : pagerNow.prev;
    var other = which === 'next' ? pagerNow.prev : pagerNow.next;
    focusNode(wanted.disabled ? other : wanted);
  }

  function copyHead(box, text) {
    var area = el('textarea');
    attr(area, 'readonly', '');
    attr(area, 'rows', '14');
    attr(area, 'aria-label', 'Chain head statement');
    area.appendChild(document.createTextNode(text));
    var status = el('span');
    attr(status, 'role', 'status');
    var clip = typeof navigator === 'object' && navigator ? navigator.clipboard : null;
    function selectInstead() {
      try { area.select(); } catch (e) { /* nothing to select */ }
      status.textContent = 'Press Ctrl+C (Cmd+C on a Mac) to copy.';
    }
    var copy = button('Copy the statement', function () {
      try {
        if (clip && typeof clip.writeText === 'function') {
          var done = navigator.clipboard.writeText(text);
          if (done && typeof done.then === 'function') {
            done.then(function () { status.textContent = 'Copied.'; }, selectInstead);
          } else {
            status.textContent = 'Copied.';
          }
          return;
        }
      } catch (e) { /* use the selection below */ }
      selectInstead();
    });
    box.push(area);
    box.push(el('div', 'pager', [copy, status]));
  }

  function dayStart(text) {
    return DATE_RE.test(text) ? Date.parse(text + 'T00:00:00Z') / 1000 : NaN;
  }

  function refNode(ref, own) {
    var shortHash = typeof ref.h === 'string' ? ref.h.slice(0, 12) : '';
    var text = ref.l + ' #' + ref.p + ' (' + shortHash + ')';
    var file = pageFiles.get(ref.l);
    var a = file && file !== own ? link(text, file, '#e' + ref.p) : null;
    return el('li', null, [a || text]);
  }

  function previousText(row, byPos) {
    if (row.p === 1) return 'hash of the previous event: none, this is the first event';
    if (byPos.has(row.p - 1)) return 'hash of the previous event (position ' + (row.p - 1) + '): ' + byPos.get(row.p - 1).h;
    return 'hash of the previous event (position ' + (row.p - 1) + '): outside the loaded range';
  }

  function declared(row) {
    return 'declared by the client process: ' + (row.c === undefined ? 'unknown client' : row.c) +
      (row.cv === undefined ? '' : ' ' + row.cv) + (row.s === undefined ? '' : ', session ' + row.s);
  }

  var openers = new Map();
  function typeLabel(row) {
    return el('span', 'type', [row.y === null || row.y === undefined ? 'event' : row.y]);
  }

  function card(row, onOpen) {
    var kids = [
      el('div', 'head', [
        el('span', 'pos', ['#' + row.p]),
        typeLabel(row),
        el('span', 'when', [utc(row.t)]),
      ]),
      pre(readableOf(row), 'txt'),
      el('p', 'hashline', ['hash ', el('code', null, [String(row.h).slice(0, 12)])]),
    ];
    if (row.c !== undefined || row.s !== undefined) kids.push(el('p', 'hashline', [declared(row)]));
    var refs = Array.isArray(row.r) ? row.r : [];
    if (refs.length) {
      kids.push(el('p', 'hashline', ['references:']));
      kids.push(el('ul', null, refs.map(function (ref) { return refNode(ref, data.own); })));
      if (row.rm > 0) kids.push(el('p', 'trunc', ['and ' + row.rm + ' more references not shown']));
    }
    if (row.xt > 0) kids.push(el('p', 'trunc', ['truncated, ' + row.xt + ' more characters, see the export']));
    var opener = button('Details of #' + row.p, function () { onOpen(row.p); });
    openers.set(row.p, opener);
    kids.push(opener);
    var li = el('li', null, kids);
    attr(li, 'id', 'e' + row.p);
    return li;
  }

  function detailView(row, byPos, gaps, onOpen, onBack, holder) {
    var facts = [
      el('dt', null, ['Position']), el('dd', null, [String(row.p)]),
      el('dt', null, ['Event hash']), el('dd', null, [el('code', null, [row.h])]),
      el('dt', null, ['Previous']), el('dd', null, [previousText(row, byPos)]),
      el('dt', null, ['Time']), el('dd', null, [utc(row.t)]),
      el('dt', null, ['Type']), el('dd', null, [typeLabel(row)]),
    ];
    if (row.c !== undefined) facts.push(el('dt', null, ['Client']), el('dd', null, [row.c]));
    if (row.cv !== undefined) facts.push(el('dt', null, ['Client version']), el('dd', null, [row.cv]));
    if (row.s !== undefined) facts.push(el('dt', null, ['Session']), el('dd', null, [row.s]));
    var title = el('h2', null, ['Event #' + row.p]);
    attr(title, 'tabindex', '-1');
    holder.heading = title;
    var kids = [title, el('dl', 'facts', facts)];
    if (row.c !== undefined || row.s !== undefined) {
      kids.push(el('p', 'note', ['Client name, version and session are declared by the client process: they are ' +
        'signed with the event, but not authenticated.']));
    }
    var refs = Array.isArray(row.r) ? row.r : [];
    if (refs.length) {
      kids.push(el('h2', null, ['References']));
      kids.push(el('ul', null, refs.map(function (ref) { return refNode(ref, data.own); })));
      if (row.rm > 0) kids.push(el('p', 'trunc', ['and ' + row.rm + ' more references not shown']));
    }
    kids.push(el('h2', null, ['Payload']));
    kids.push(pre(readableOf(row), 'txt'));
    kids.push(el('h2', null, ['As signed (JSON)']));
    kids.push(pre(row.x));
    if (row.xt > 0) kids.push(el('p', 'trunc', ['truncated, ' + row.xt + ' more characters, see the export']));
    var steps = [];
    [[row.p - 1, 'Previous event'], [row.p + 1, 'Next event']].forEach(function (pair) {
      var p = pair[0];
      if (p >= 1 && byPos.has(p)) {
        steps.push(button(pair[1] + ' (#' + p + ')', function () { onOpen(p); }));
      } else if (p >= 1 && gaps.has(p)) {
        steps.push(el('span', null, [pair[1] + ' (#' + p + '): not loaded (larger than the answer limit)']));
      } else if (p >= 1 && p <= data.total) {
        steps.push(el('span', null, [pair[1] + ' (#' + p + '): not loaded']));
      }
    });
    steps.push(button('Back to the list', onBack));
    kids.push(el('div', 'pager', steps));
    var box = el('section', 'box', kids);
    attr(box, 'id', 'e' + row.p);
    return box;
  }

  function verdictBox(v) {
    var small = 'Verified when this page was generated, with the agent\'s public keys. This page does not ' +
      'check the signatures again.';
    if (v.state === 'empty') {
      var empty = el('section', 'badge', [el('p', 'big', ['No events yet']),
        el('p', 'small', ['No events were found in this store for this agent.'])]);
      attr(empty, 'role', 'status');
      return empty;
    }
    if (v.state === 'valid') {
      var good = el('section', 'badge', [el('p', 'big', [v.headline]), el('p', 'small', [small])]);
      attr(good, 'role', 'status');
      return good;
    }
    var bad = el('section', 'badge bad', [el('p', 'big', [v.headline]), el('p', 'small', [small])]);
    attr(bad, 'role', 'alert');
    return bad;
  }

  function notes(list) {
    return (list || []).map(function (text) { return el('p', 'warn', [text]); });
  }

  function fragmentNumber() {
    var h = '';
    try {
      h = typeof location === 'object' && location !== null && typeof location.hash === 'string' ? location.hash : '';
    } catch (e) {
      h = '';
    }
    return FRAG_RE.test(h) ? Number(h.slice(2)) : null;
  }

  function agentPage() {
    var rows = Array.isArray(data.rows) ? data.rows : [];
    var gaps = new Set(Array.isArray(data.gaps) ? data.gaps : []);
    var byPos = new Map(rows.map(function (r) { return [r.p, r]; }));
    var out = [];
    out.push(el('h1', null, ['Event log of ' + data.label]));
    out.push(el('p', 'sub', ['A signed, hash-chained record kept on this machine.']));
    out.push(el('dl', 'facts', [
      el('dt', null, ['Agent']), el('dd', null, [data.label]),
      el('dt', null, ['Cryptographic id']), el('dd', null, [el('code', null, [data.cryptoId])]),
      el('dt', null, ['Algorithm']), el('dd', null, [data.algorithm]),
      el('dt', null, ['Events']), el('dd', null, [String(data.total)]),
      el('dt', null, ['Page generated']), el('dd', null, [utc(data.generated)]),
    ]));
    out.push(verdictBox(data.verdict || {}));
    notes(data.notes).forEach(function (n) { out.push(n); });
    out.push(el('p', 'note', ['Client name, version and session are declared by the client process: they are ' +
      'signed with the event, but not authenticated.']));
    if (!rows.length) {
      out.push(el('p', 'note', ['Generated by @piqrypt/mcp-server ' + data.version + '.']));
      return out;
    }
    var headKids = [el('h2', null, ['Chain head'])];
    if (typeof data.head === 'string') {
      copyHead(headKids, data.head);
    } else if (typeof data.headNote === 'string') {
      headKids.push(el('p', null, [data.headNote]));
    }
    headKids.push(el('p', null, [HEAD_ADVICE]));
    out.push(el('section', 'box tip', headKids));
    out.push(summaryBox(rows));

    var entries = rows.map(function (r) { return { p: r.p, row: r }; })
      .concat(Array.from(gaps).filter(function (p) { return !byPos.has(p); }).map(function (p) { return { p: p, row: null }; }))
      .sort(function (a, b) { return a.p - b.p; });
    var f = { text: '', type: '', client: '', session: '', from: '', to: '', order: 'new', page: 0, sel: null, note: '' };

    function active() {
      return f.text !== '' || f.type !== '' || f.client !== '' || f.session !== '' || f.from !== '' || f.to !== '';
    }
    function matches(row) {
      if (f.text !== '' && !readableOf(row).toLowerCase().includes(f.text)) return false;
      if (f.type !== '' && row.y !== f.type) return false;
      if (f.client !== '' && row.c !== f.client) return false;
      if (f.session !== '' && row.s !== f.session) return false;
      var lo = dayStart(f.from);
      var hi = dayStart(f.to);
      if (f.from !== '' && !isNaN(lo) && !(typeof row.t === 'number' && row.t >= lo)) return false;
      if (f.to !== '' && !isNaN(hi) && !(typeof row.t === 'number' && row.t < hi + 86400)) return false;
      return true;
    }
    function ordered() {
      var on = active();
      var list = entries.filter(function (e) { return e.row ? matches(e.row) : !on; });
      return f.order === 'old' ? list : list.slice().reverse();
    }

    var controlsBox = el('div');
    var listBox = el('div');
    var detailBox = el('div', 'detail');
    var heading = el('h2', null, ['Events']);
    attr(heading, 'tabindex', '-1');
    var detailHolder = { heading: null };

    function redrawList() { f.page = 0; drawList(); }
    var filters = el('div', 'filters', [
      textField('Text in payload', 'f-text', function (v) { f.text = v.toLowerCase(); redrawList(); }),
      selectField('Event type', 'f-type', 'All types', distinct(rows, function (r) { return r.y; }),
        function (v) { f.type = v; redrawList(); }),
      selectField('Client', 'f-client', 'All clients', distinct(rows, function (r) { return r.c; }),
        function (v) { f.client = v; redrawList(); }),
      selectField('Session', 'f-session', 'All sessions', distinct(rows, function (r) { return r.s; }),
        function (v) { f.session = v; redrawList(); }),
      dateField('From (UTC date)', 'f-from', function (v) { f.from = v; redrawList(); }),
      dateField('To (UTC date)', 'f-to', function (v) { f.to = v; redrawList(); }),
      orderField(function (v) { f.order = v; redrawList(); }),
    ]);
    attr(filters, 'aria-label', 'Filters');
    controlsBox.appendChild(filters);

    function open(p) { f.sel = p; f.note = ''; draw(); focusNode(detailHolder.heading); }
    function back() {
      var list = ordered();
      var was = f.sel;
      for (var i = 0; i < list.length; i++) {
        if (list[i].p === f.sel) { f.page = Math.floor(i / SHOWN); break; }
      }
      f.sel = null;
      draw();
      focusNode(openers.has(was) ? openers.get(was) : heading);
    }

    function drawList() {
      listBox.textContent = '';
      openers.clear();
      var list = ordered();
      var pages = Math.max(1, Math.ceil(list.length / SHOWN));
      if (f.page >= pages) f.page = pages - 1;
      if (f.page < 0) f.page = 0;
      var loadedMatches = list.filter(function (e) { return e.row; }).length;
      if (f.note) listBox.appendChild(el('p', 'warn', [f.note]));
      listBox.appendChild(el('p', 'note', [loadedMatches + ' of ' + rows.length + ' loaded events match the filters.']));
      var items = list.slice(f.page * SHOWN, f.page * SHOWN + SHOWN).map(function (e) {
        if (e.row) return card(e.row, open);
        return el('li', 'gap', ['event at position ' + e.p + ' not loaded (larger than the answer limit): ' +
          'read it with the export tool']);
      });
      var ol = el('ol', 'rail', items);
      attr(ol, 'aria-label', 'Events');
      listBox.appendChild(ol);
      listBox.appendChild(pager(f.page, pages, function (n, which) { f.page = n; drawList(); keepPagerFocus(which); }));
    }

    function draw() {
      var detail = f.sel !== null && byPos.has(f.sel);
      setHidden(controlsBox, detail);
      setHidden(listBox, detail);
      setHidden(heading, detail);
      setHidden(detailBox, !detail);
      detailBox.textContent = '';
      if (detail) {
        detailBox.appendChild(detailView(byPos.get(f.sel), byPos, gaps, open, back, detailHolder));
      } else {
        drawList();
      }
    }

    var wanted = fragmentNumber();
    if (wanted !== null) {
      if (byPos.has(wanted)) {
        f.sel = wanted;
      } else if (gaps.has(wanted)) {
        f.note = 'Event #' + wanted + ' is not loaded (larger than the answer limit): read it with the export tool.';
      } else {
        f.note = 'Event #' + wanted + ' is not loaded in this page.';
      }
    }
    out.push(heading);
    out.push(controlsBox);
    out.push(listBox);
    out.push(detailBox);
    draw();
    out.push(el('section', 'box', [el('h2', null, ['What this page does and does not prove']),
      el('p', null, ['A valid chain shows that no event was changed, and that none was inserted or removed ' +
        'from the middle.']),
      el('p', null, [el('strong', null, ['It does not prove:'])]),
      el('ul', null, [
        el('li', null, ['the time: it is this machine\'s clock, and this edition has no third-party timestamp;']),
        el('li', null, ['who holds the keys;']),
        el('li', null, ['that the latest events are all present: deleting the most recent events cannot be ' +
          'detected from the chain alone;']),
        el('li', null, ['that the recorded actions really happened.'])])]));
    out.push(el('p', 'note', ['Generated by @piqrypt/mcp-server ' + data.version + '. This page is a view; export ' +
      'the chain with piqrypt_export_audit to hand it to someone else.']));
    return out;
  }

  function indexPage() {
    var out = [];
    var agents = Array.isArray(data.agents) ? data.agents : [];
    out.push(el('h1', null, ['Event logs of this store']));
    out.push(el('p', 'sub', ['Generated ' + utc(data.generated) + '. Each verdict was computed at that time; ' +
      'this page does not check the signatures again.']));
    notes(data.notes).forEach(function (n) { out.push(n); });
    var rowsOut = agents.map(function (a) {
      var name = link(a.label, a.file, undefined) || a.label;
      var verdict = a.state === 'valid' ? 'valid' : a.state === 'empty' ? 'no events yet' :
        a.state === 'none' ? 'not read' : 'INVALID';
      var last = a.events === 0 || a.last === null || a.last === undefined ? '-' : utc(a.last);
      return el('tr', null, [el('td', null, [name]), el('td', null, [String(a.events)]),
        el('td', null, [last]), el('td', null, [verdict])]);
    });
    var table = el('table', null, [
      el('thead', null, [el('tr', null, [el('th', null, ['Agent']), el('th', null, ['Events']),
        el('th', null, ['Last event']), el('th', null, ['Verdict'])])]),
      el('tbody', null, rowsOut)]);
    out.push(el('section', 'box', [el('h2', null, ['Agents']), el('div', 'tablewrap', [table])]));
    var skipped = Array.isArray(data.skipped) ? data.skipped : [];
    if (skipped.length) {
      out.push(el('section', 'box', [el('h2', null, ['Skipped']),
        el('ul', null, skipped.map(function (s) { return el('li', null, [s + ': skipped: invalid name']); }))]));
    }
    if (data.withoutIdentity > 0) {
      out.push(el('p', 'note', [data.withoutIdentity + ' agent folders have no readable identity and are not listed.']));
    }
    var timeline = (Array.isArray(data.timeline) ? data.timeline : []).slice(0, TIMELINE);
    out.push(el('h2', null, ['Latest events across agents, newest first']));
    var g = { client: '', agent: '', page: 0 };
    var listBox = el('div');
    function pick() {
      return timeline.filter(function (row) {
        return (g.client === '' || row.c === g.client) && (g.agent === '' || row.a === g.agent);
      });
    }
    function drawTimeline() {
      listBox.textContent = '';
      var list = pick();
      var pages = Math.max(1, Math.ceil(list.length / SHOWN));
      if (g.page >= pages) g.page = pages - 1;
      if (g.page < 0) g.page = 0;
      listBox.appendChild(el('p', 'note', [list.length + ' of ' + timeline.length + ' listed events match the filters.']));
      var items = list.slice(g.page * SHOWN, g.page * SHOWN + SHOWN).map(function (row) {
        var label = row.a + ' #' + row.p;
        var file = pageFiles.get(row.a);
        var anchor = file ? link(label, file, '#e' + row.p) : null;
        var kids = [el('div', 'head', [el('span', 'pos', [anchor || label]), typeLabel(row),
          el('span', 'when', [utc(row.t)])])];
        if (typeof row.x === 'string' && row.x !== '') kids.push(pre(row.x, 'txt'));
        if (row.c !== undefined || row.s !== undefined) {
          kids.push(el('p', 'hashline', ['declared by the client process: ' +
            (row.c === undefined ? 'unknown client' : row.c) + (row.s === undefined ? '' : ', session ' + row.s)]));
        }
        var refs = Array.isArray(row.r) ? row.r : [];
        if (refs.length) kids.push(el('ul', null, refs.map(function (ref) { return refNode(ref, null); })));
        return el('li', null, kids);
      });
      var ol = el('ol', 'rail', items);
      attr(ol, 'aria-label', 'Events');
      listBox.appendChild(ol);
      listBox.appendChild(pager(g.page, pages, function (n, which) { g.page = n; drawTimeline(); keepPagerFocus(which); }));
    }
    var filters = el('div', 'filters', [
      selectField('Client', 'f-client', 'All clients', distinct(timeline, function (r) { return r.c; }),
        function (v) { g.client = v; g.page = 0; drawTimeline(); }),
      selectField('Agent', 'f-agent', 'All agents', distinct(timeline, function (r) { return r.a; }),
        function (v) { g.agent = v; g.page = 0; drawTimeline(); }),
    ]);
    attr(filters, 'aria-label', 'Filters');
    out.push(filters);
    out.push(listBox);
    drawTimeline();
    out.push(el('p', 'note', ['Client name, version and session are declared by the client process: they are ' +
      'signed with the event, but not authenticated.']));
    return out;
  }

  /* Everything is built first; the plain fallback in the page is replaced only when that worked. */
  var parts = data.kind === 'index' ? indexPage() : agentPage();
  root.textContent = '';
  parts.forEach(function (part) { if (part) root.appendChild(part); });
})();
`;
