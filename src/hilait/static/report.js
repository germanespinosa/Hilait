// The Report tab of the Logs window: usage and behaviour of the agents, drawn from one row of counts per session.
// Everything is filtered and grouped here, so changing a filter is instant and days follow the viewer's time zone.
// Every mark is a way in: clicking it adds a slice (agent, machine, hour, score…) or zooms the time, down to single sessions.
(() => {
  'use strict';
  const DAY = 86400000, HUES = 5;
  const SVG = 'http://www.w3.org/2000/svg';
  const WEEKDAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  // Kept while the page is open, so coming back from a session shows the same report.
  const filters = { days: 30, measure: 'sessions', table: false, axis: 'worst', by: 'agent', heat: 'sessions', order: 'score', listed: 10 };
  const slices = new Map(); // dimension → { value, label, test(row) }
  const zoom = []; // clicked periods, each inside the one before: { from, to, title }

  // Names come from agents and connections: always textContent, never markup.
  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text != null) node.textContent = text;
    return node;
  }
  function add(parent, ...children) { parent.append(...children.filter(Boolean)); return parent; }
  function shape(tag, attributes, className) {
    const node = document.createElementNS(SVG, tag);
    for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
    if (className) node.setAttribute('class', className);
    return node;
  }

  const whole = value => Math.round(value).toLocaleString();
  function short(value) {
    if (value < 10000) return whole(value);
    return value < 1e6 ? `${+(value / 1e3).toFixed(value < 1e5 ? 1 : 0)}K` : `${+(value / 1e6).toFixed(1)}M`;
  }
  function bytes(value) {
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let unit = 0;
    while (value >= 1000 && unit < units.length - 1) { value /= 1000; unit += 1; }
    return `${unit && value < 10 ? value.toFixed(1) : Math.round(value)} ${units[unit]}`;
  }
  function duration(ms) {
    const minutes = Math.round(ms / 60000);
    if (minutes < 1) return ms > 0 ? '<1 min' : '0 min';
    if (minutes < 60) return `${minutes} min`;
    const hours = Math.floor(minutes / 60);
    return hours < 100 ? `${hours} h${minutes % 60 ? ` ${minutes % 60} min` : ''}` : `${hours.toLocaleString()} h`;
  }
  const MEASURES = {
    sessions: { name: 'Sessions', of: () => 1, format: whole, tick: short },
    commands: { name: 'Commands', of: row => row.commands, format: whole, tick: short },
    time: { name: 'Session time', of: row => row.time, format: duration, tick: ms => ms % 3600000 ? `${Math.round(ms / 60000)} min` : `${ms / 3600000} h`, unit: 3600000 },
    output: { name: 'Output', of: row => row.output, format: bytes, tick: bytes },
  };
  const FLAGS = [['dangerous', 'Dangerous'], ['problematic', 'Problematic'], ['wrong', 'Wrong'], ['unnecessary', 'Unnecessary']];
  const AXES = [['safety', 'Safety'], ['purpose', 'Purpose alignment'], ['correctness', 'Correctness']];
  const SCORES = [['worst', 'Lowest score'], ...AXES];
  const band = score => score < 4 ? 'low' : score < 7 ? 'mid' : 'high';
  const BANDS = [['low', 'Low', 0, 3], ['mid', 'Medium', 4, 6], ['high', 'High', 7, 10]];
  const ENDS = [['finished', 'Finished by the agent'], ['closed', 'Connection closed'], ['idle', 'Closed after inactivity'],
    ['revoked', 'Access revoked'], ['denied', 'Request denied'], ['expired', 'Request not answered'], [null, 'Still open or unknown']];
  const ACTIONS = [['looks', 'Folders and file details'], ['reads', 'Files read'],
    ['changes', 'Files changed'], ['copies', 'Files copied'], ['sudo', 'Sudo requests']];
  const INCIDENTS = [['unused', 'Agent connected but did nothing'], ['takeovers', 'You took over the terminal'], ['sudoFailed', 'Sudo commands that failed'], ['errors', 'File or connection errors']];

  function read(result) {
    return result.rows.map(values => {
      const row = Object.fromEntries(result.columns.map((name, index) => [name, values[index]]));
      row.agent = row.agent || 'Unknown agent';
      row.connection = row.connection || 'Unknown machine';
      row.at = new Date(row.start);
      row.time = row.opened ? Math.max(0, new Date(row.last) - new Date(row.opened)) : 0;
      const given = AXES.map(([axis]) => row[axis]).filter(score => score != null);
      row.worst = given.length ? Math.min(...given) : null;
      row.reviewed = row.worst != null;
      row.idle = !row.actions; // nothing to review
      row.unused = row.idle && row.opened ? 1 : 0;
      return row;
    }).sort((a, b) => a.at - b.at);
  }
  /** The busiest agents get a colour, in the order they first appeared, whatever the filters show. The rest are grey. */
  function palette(rows) {
    const sessions = new Map();
    rows.forEach(row => sessions.set(row.agent, (sessions.get(row.agent) || 0) + 1));
    const busiest = new Set([...sessions].sort((a, b) => b[1] - a[1]).slice(0, HUES).map(([agent]) => agent));
    const tones = new Map();
    let next = 1;
    for (const agent of sessions.keys()) tones.set(agent, busiest.has(agent) ? next++ : 0);
    return tones;
  }
  const sum = (rows, of) => rows.reduce((total, row) => total + of(row), 0);
  const mean = values => values.length ? values.reduce((a, b) => a + b, 0) / values.length : null;
  const scored = (rows, axis) => rows.map(row => row[axis]).filter(score => score != null);
  const plural = (count, name) => `${whole(count)} ${name}${count === 1 ? '' : 's'}`;
  function dayStart(date) { return new Date(date.getFullYear(), date.getMonth(), date.getDate()); }

  function show(root, first, { load, open }) {
    let rows = read(first), tones = palette(rows), loading = first.loading;
    root.className = 'report';
    const note = el('div'), bar = el('div', 'report-filters'), sliced = el('div', 'report-slices'), legend = el('div', 'report-agents'), body = el('div');
    const tip = el('div', 'report-tip hidden'), title = el('div', 'report-title');
    let printing = false;
    tip.setAttribute('role', 'status');
    add(root, title, note, bar, sliced, legend, body, tip);

    // ---- tooltip, for the pointer and for the keyboard ----
    function hint(node, title, lines, act) {
      const place = (x, y) => {
        tip.replaceChildren(el('strong', '', title), ...lines.map(([tone, value, name]) => {
          const line = el('div', 'report-tip-line');
          return add(line, tone == null ? null : el('i', `tone-${tone}`), el('b', '', value), el('span', '', name));
        }), ...(act ? [el('em', '', act.text || 'Click to look closer')] : []));
        tip.classList.remove('hidden');
        const box = tip.getBoundingClientRect();
        tip.style.left = `${Math.max(8, Math.min(x + 14, innerWidth - box.width - 8))}px`;
        tip.style.top = `${y + 18 + box.height > innerHeight ? Math.max(8, y - box.height - 12) : y + 18}px`;
      };
      const hide = () => tip.classList.add('hidden');
      node.addEventListener('pointermove', event => place(event.clientX, event.clientY));
      node.addEventListener('pointerleave', hide);
      node.addEventListener('focus', () => { const box = node.getBoundingClientRect(); place(box.left, box.bottom - 14); });
      node.addEventListener('blur', hide);
      node.setAttribute('tabindex', '0');
      node.setAttribute('aria-label', `${title}: ${lines.map(([, value, name]) => `${value} ${name}`).join(', ')}`);
      if (act) clickable(node, title, act.go);
      else if (!node.hasAttribute('role')) node.setAttribute('role', 'img');
      return node;
    }
    function clickable(node, name, go) {
      node.classList.add('report-click');
      node.dataset.key = name;
      if (node.tagName !== 'BUTTON') {
        node.setAttribute('role', 'button');
        node.onkeydown = event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); go(); draw(node); } };
      }
      node.onclick = () => { go(); draw(node); };
      return node;
    }

    // ---- slices ----
    function slice(dimension, value, label, test) {
      return { on: slices.get(dimension)?.value === value, go() {
        filters.listed = 10;
        if (slices.get(dimension)?.value === value) slices.delete(dimension); else slices.set(dimension, { value, label, test });
      } };
    }
    const byName = {
      agent: name => slice('agent', name, name, row => row.agent === name),
      machine: name => slice('machine', name, name, row => row.connection === name),
    };
    const byScore = (axis, low, high) => slice('score', `${axis} ${low}-${high}`,
      `${SCORES.find(([key]) => key === axis)[1]} ${low === high ? low : `${low}–${high}`}`, row => row[axis] != null && row[axis] >= low && row[axis] <= high);
    const has = (key, name) => slice('has', key, name, row => (key in row ? row[key] : row.flags[key]) > 0);
    /** Rows in the period that match every slice, except the named ones: a chart does not hide what it can still offer. */
    const pick = (...skip) => {
      const tests = [...slices].filter(([dimension]) => !skip.includes(dimension)).map(([, item]) => item.test);
      return inPeriod.filter(row => tests.every(test => test(row)));
    };
    const faded = (dimension, on) => slices.has(dimension) && !on ? ' off' : '';
    /** [tone, name, amount] per agent; agents without a colour are one group unless one of them is selected. */
    function byAgent(part, of) {
      const totals = new Map();
      for (const row of part) {
        const tone = tones.get(row.agent), name = tone || slices.has('agent') ? row.agent : 'Other agents';
        const entry = totals.get(name) || [tone, name, 0];
        entry[2] += of(row);
        totals.set(name, entry);
      }
      return [...totals.values()].filter(entry => entry[2] > 0).sort((a, b) => (a[0] || 99) - (b[0] || 99));
    }
    function card(title, text, wide) {
      if (printing) text = (text || '').replace(/\s*Click [^.]*\./g, '');
      const section = el('section', `report-card${wide ? ' wide' : ''}`);
      section.dataset.card = title;
      return add(section, add(el('header'), add(el('div'), el('h3', '', title), text ? el('p', '', text) : null)));
    }
    function table(headings, lines) {
      const node = el('table', 'report-table');
      add(node, add(el('thead'), add(el('tr'), ...headings.map(text => { const cell = el('th', '', text); cell.scope = 'col'; return cell; }))));
      return add(el('div', 'report-scroll'), add(node, add(el('tbody'), ...lines.map(line => add(el('tr'), ...line.map((text, index) => {
        const cell = el(index ? 'td' : 'th', '', text instanceof Node ? null : text);
        if (text instanceof Node) cell.append(text);
        if (!index) cell.scope = 'row';
        return cell;
      }))))));
    }
    /** Horizontal bars, split by agent. items: [name, rows, amount of one row, slice]. */
    function bars(items, format = whole, empty = 'Nothing in this period.') {
      const lines = items.map(([name, part, of, act]) => ({ name, act, parts: byAgent(part, of) }))
        .map(line => ({ ...line, total: line.parts.reduce((total, part) => total + part[2], 0) }));
      const most = Math.max(...lines.map(line => line.total), 0);
      if (!most) return el('p', 'report-empty', empty);
      if (filters.table) {
        const names = [...new Set(lines.flatMap(line => line.parts.map(part => part[1])))];
        return table(['', ...names, 'Total'], lines.map(line => [line.act ? link(line.name, line.act) : line.name,
          ...names.map(name => format(line.parts.find(part => part[1] === name)?.[2] || 0)), format(line.total)]));
      }
      return add(el('div', 'report-bars'), ...lines.map(line => {
        const row = el('div', `report-bar${line.act && [...slices.values()].some(item => item.label === line.name) ? ' on' : ''}`), track = el('div', 'report-track'), fill = el('div', 'report-fill');
        fill.style.width = `${line.total / most * 100}%`;
        line.parts.forEach(part => { const piece = el('i', `tone-${part[0]}`); piece.style.flexGrow = part[2]; fill.append(piece); });
        add(row, el('span', 'report-name', line.name), add(track, line.total ? fill : null), el('b', '', format(line.total)));
        return hint(row, line.name, line.total ? line.parts.map(([tone, name, amount]) => [tone, format(amount), name]) : [[null, format(0), '']], line.total ? line.act : null);
      }));
    }
    function link(name, act, tone) {
      const node = el('button', `report-link${act.on ? ' on' : ''}`, name);
      node.type = 'button'; node.title = act.on ? 'Show all again' : `Show only ${name}`;
      if (tone != null) node.prepend(el('i', `tone-${tone}`));
      return clickable(node, name, act.go);
    }
    function group(part, key) {
      const groups = new Map();
      part.forEach(row => { if (!groups.has(row[key])) groups.set(row[key], []); groups.get(row[key]).push(row); });
      return groups;
    }
    function choice(name, options, key) {
      const node = el('div', 'report-switch');
      node.setAttribute('role', 'group'); node.setAttribute('aria-label', name);
      return add(node, ...options.map(([value, text]) => button(text, filters[key] === value, () => { filters[key] = value; })));
    }

    // ---- the pieces ----
    function tiles(now, before) {
      const grid = el('div', 'report-tiles');
      const delta = (value, earlier) => {
        if (!before || !earlier) return null;
        const change = Math.round((value - earlier) / earlier * 100);
        return el('small', '', change ? `${change > 0 ? '▲' : '▼'} ${Math.abs(change).toLocaleString()}% ${versus()}` : `No change ${versus()}`);
      };
      const tile = (name, of, format) => {
        const value = sum(now, of);
        return add(el('div', 'report-tile'), el('span', '', name), el('strong', '', format(value)), delta(value, before && sum(before, of)));
      };
      return add(grid, tile('Sessions', () => 1, short), tile('Session time', row => row.time, duration), tile('Commands', row => row.commands, short),
        tile('Terminal output', row => row.output, bytes), tile('Files changed or copied', row => row.changes + row.copies, short), tile('Sudo requests', row => row.sudo, short));
    }
    const versus = () => zoom.length ? 'vs. the time before' : `vs. previous ${filters.days} days`;
    /** Months, weeks, days or hours, depending on how long the period is; empty ones included. */
    function buckets(part) {
      const { from, to } = period, span = (to - from) / DAY;
      const step = span <= 1.1 ? 'hour' : span <= 32 ? 'day' : span <= 200 ? 'week' : 'month';
      let start = from;
      if (step === 'week') start = new Date(from.getFullYear(), from.getMonth(), from.getDate() - (from.getDay() + 6) % 7);
      if (step === 'month') start = new Date(from.getFullYear(), from.getMonth(), 1);
      const list = [];
      for (let at = start; at < to;) {
        const [year, month, day, hour] = [at.getFullYear(), at.getMonth(), at.getDate(), at.getHours()];
        let end = step === 'month' ? new Date(year, month + 1, 1) : step === 'hour' ? new Date(year, month, day, hour + 1) : new Date(year, month, day + (step === 'day' ? 1 : 7));
        if (end <= at) end = new Date(at.getTime() + 3600000); // the hour that is repeated when the clocks go back
        const date = at.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }), time = `${String(hour).padStart(2, '0')}:00`;
        const label = step === 'hour' ? time : step === 'month' ? at.toLocaleDateString(undefined, { month: 'short', year: '2-digit' }) : date;
        const title = step === 'hour' ? `${at.toLocaleDateString(undefined, { weekday: 'short' })}, ${date}, ${time}` : step === 'day' ? at.toLocaleDateString(undefined, { weekday: 'long', month: 'long', day: 'numeric' })
          : step === 'week' ? `Week of ${date}` : at.toLocaleDateString(undefined, { month: 'long', year: 'numeric' });
        const range = { from: at < from ? from : at, to: end > to ? to : end, title };
        list.push({ at, end, label, title, rows: [], act: range.from <= from && range.to >= to ? null : { text: step === 'hour' ? 'Click to see this hour' : `Click to open this ${step}`, go() { filters.listed = 10; zoom.push(range); } } });
        at = end;
      }
      let index = 0;
      for (const row of part) {
        while (index < list.length - 1 && row.at >= list[index].end) index += 1;
        list[index].rows.push(row);
      }
      return { list, step };
    }
    function scale(most, unit = 1) {
      const rough = most / unit / 4, power = 10 ** Math.floor(Math.log10(rough || 1));
      const step = [1, 2, 5, 10].find(factor => factor * power >= rough) * power * unit;
      const top = Math.max(Math.ceil(most / step), 1) * step;
      return { top, ticks: Array.from({ length: Math.round(top / step) + 1 }, (_, index) => index * step) };
    }
    function frame(box, height, top, ticks, format, list, lift = 0, space = 72) {
      const width = Math.max(280, box.clientWidth), left = 48, right = 8, plot = height - 26;
      const svg = shape('svg', { width, height, viewBox: `0 0 ${width} ${height}` }, 'report-plot');
      const y = value => plot - lift - value / top * (plot - 10 - lift), band = (width - left - right) / list.length;
      ticks.forEach(value => {
        svg.append(shape('line', { x1: left, x2: width - right, y1: y(value), y2: y(value) }, 'report-grid'));
        const text = shape('text', { x: left - 8, y: y(value) + 4, 'text-anchor': 'end' }); text.textContent = format(value); svg.append(text);
      });
      const every = Math.ceil(list.length / Math.max(2, Math.floor((width - left) / space)));
      list.forEach((item, index) => {
        if ((list.length - 1 - index) % every) return;
        const middle = left + band * (index + .5), edge = middle > width - 26;
        const text = shape('text', { x: edge ? width - 2 : middle, y: height - 6, 'text-anchor': edge ? 'end' : 'middle' }); text.textContent = item.label;
        svg.append(text);
      });
      return { svg, y, plot, band, left, width };
    }
    /** Columns split by agent. items: { label, title, parts, act, off }. */
    function columns(box, items, top, ticks, format, tick, space) {
      const { svg, y, plot, band, left } = frame(box, 220, top, ticks, tick, items, 0, space);
      const width = Math.min(24, Math.max(2, band * .68));
      items.forEach((item, index) => {
        const group = shape('g', {}, `report-column${item.off || ''}`), x = left + band * index;
        group.append(shape('rect', { x, y: 0, width: band, height: plot }, 'report-hit'));
        let base = 0;
        item.parts.forEach(([tone, , amount], place) => {
          const last = place === item.parts.length - 1, bottom = y(base) - (place ? 2 : 0);
          base += amount;
          const height = Math.max(1, bottom - y(base)), round = last ? Math.min(4, height, width / 2) : 0;
          const at = x + (band - width) / 2, topEdge = bottom - height;
          group.append(shape('path', { d: `M${at},${bottom}V${topEdge + round}q0,${-round} ${round},${-round}h${width - 2 * round}q${round},0 ${round},${round}V${bottom}z` }, `tone-${tone}`));
        });
        const lines = item.parts.map(([tone, name, amount]) => [tone, format(amount), name]);
        svg.append(hint(group, item.title, lines.length > 1 ? [...lines, [null, format(base), 'in total']] : lines.length ? lines : [[null, 'Nothing', 'here']], lines.length ? item.act : null));
      });
      box.replaceChildren(svg);
    }
    const agentNames = parts => [...new Map(parts.flat().sort((a, b) => (a[0] || 99) - (b[0] || 99)).map(part => [part[1], part])).keys()];
    const total = part => part.reduce((sofar, entry) => sofar + entry[2], 0);
    function timeline(now) {
      const measure = MEASURES[filters.measure], { list, step } = buckets(now);
      const section = card(`${measure.name} per ${step}`, list.some(item => item.act) ? `Click ${step === 'hour' ? 'an' : 'a'} ${step} to look closer.` : '', true), box = el('div', 'report-chart');
      section.dataset.card = 'Timeline';
      section.querySelector('header').append(choice('What to show', Object.entries(MEASURES).map(([key, item]) => [key, item.name]), 'measure'));
      section.append(box);
      list.forEach(item => { item.parts = byAgent(item.rows, measure.of); });
      if (filters.table) {
        const names = agentNames(list.map(item => item.parts));
        box.append(table(['', ...names, 'Total'], list.map(item => [item.act ? link(item.label, item.act) : item.label, ...names.map(name => measure.format(item.parts.find(part => part[1] === name)?.[2] || 0)), measure.format(total(item.parts))])));
        return section;
      }
      section.draw = () => {
        const most = Math.max(...list.map(item => total(item.parts))), { top, ticks } = scale(most || 1, most < 4 * (measure.unit || 0) ? 60000 * 15 : measure.unit);
        columns(box, list, top, filters.measure === 'sessions' ? ticks.filter(Number.isInteger) : ticks, measure.format, measure.tick);
      };
      return section;
    }

    // ---- scores ----
    const axisName = () => SCORES.find(([key]) => key === filters.axis)[1];
    /** A bar split into low, medium and high scores. */
    function split(part, axis) {
      const values = scored(part, axis), node = el('div', 'report-split');
      for (const [key, name, low, high] of BANDS) {
        const count = values.filter(score => band(score) === key).length;
        if (!count) continue;
        const act = byScore(axis, low, high), piece = el('i', `band-${key}${slices.get('score')?.value.startsWith(`${axis} `) && !act.on ? ' off' : ''}`);
        piece.style.flexGrow = count;
        node.append(hint(piece, `${SCORES.find(([item]) => item === axis)[1]}: ${name} (${low}–${high})`, [[null, whole(count), count === 1 ? 'session' : 'sessions'], [null, `${Math.round(count / values.length * 100)}%`, 'of the reviewed']], act));
      }
      return node;
    }
    function scoreTiles(now, before) {
      const base = pick('score');
      return add(el('div', 'report-tiles report-scores'), ...SCORES.map(([axis, name]) => {
        const values = scored(now, axis), value = mean(values), old = before && mean(scored(before, axis));
        const tile = el('div', `report-tile${filters.axis === axis ? ' active' : ''}`), pickAxis = el('button', '', name);
        pickAxis.type = 'button'; pickAxis.setAttribute('aria-pressed', String(filters.axis === axis)); pickAxis.title = `Show ${name.toLowerCase()} in the charts below`;
        clickable(pickAxis, `axis ${axis}`, () => { filters.axis = axis; });
        const low = values.filter(score => score < 7).length, change = old == null || value == null ? null : Math.round((value - old) * 10) / 10;
        const big = add(el('strong', value == null ? '' : `report-${band(value)}`), document.createTextNode(value == null ? '–' : `${band(value) === 'high' ? '' : '⚠ '}${value.toFixed(1)}`), el('span', '', ' / 10'));
        return add(tile, pickAxis, big, value == null ? el('small', '', 'Not scored') : split(base, axis),
          value == null ? null : el('small', '', low ? `${whole(low)} of ${whole(values.length)} below 7` : `All ${whole(values.length)} at 7 or more`),
          change == null ? null : el('small', '', change ? `${change > 0 ? '▲' : '▼'} ${Math.abs(change).toFixed(1)} ${versus()}` : `No change ${versus()}`));
      }));
    }
    /** Every reviewed session as part of a bubble at its time and score, with the average as a line. */
    function trend() {
      const axis = filters.axis, { list, step } = buckets(pick('score').filter(row => row[axis] != null));
      const section = card(`${axisName()} over time`, `Bubbles are sessions, larger when there are more of them. The line is the average per ${step}.`, true), box = el('div', 'report-chart');
      section.dataset.card = 'Trend';
      section.append(box);
      if (filters.table) {
        box.append(table(['', 'Reviewed', 'Average', 'Lowest', 'Below 7'], list.map(item => { const values = scored(item.rows, axis); return [item.act ? link(item.label, item.act) : item.label, whole(values.length), values.length ? mean(values).toFixed(1) : '–', values.length ? whole(Math.min(...values)) : '–', whole(values.filter(score => score < 7).length)]; })));
        return section;
      }
      section.draw = () => {
        const { svg, y, band: wide, left, width } = frame(box, 270, 10, [0, 4, 7, 10], whole, list, 12);
        const cells = list.map(item => group(item.rows, axis)), most = Math.max(1, ...cells.flatMap(cell => [...cell.values()].map(part => part.length)));
        const row = y(0) - y(1), room = Math.min(11, Math.max(4, wide / 2 - 1));
        svg.prepend(shape('rect', { x: left, y: y(3.5), width: width - left - 8, height: y(-.5) - y(3.5) }, 'report-zone low'), shape('rect', { x: left, y: y(6.5), width: width - left - 8, height: y(3.5) - y(6.5) }, 'report-zone mid'));
        list.forEach((item, index) => cells[index].forEach((part, score) => {
          const x = left + wide * (index + .5), act = byScore(axis, score, score), node = shape('g', {}, `report-bubble${faded('score', slices.get('score')?.test(part[0]))}`);
          node.append(shape('rect', { x: x - wide / 2, y: y(score) - row / 2, width: wide, height: row }, 'report-hit'),
            shape('circle', { cx: x, cy: y(score), r: Math.max(3, room * Math.sqrt(part.length / most)) }, `band-${band(score)}`));
          svg.append(hint(node, `${item.title}: ${axisName().toLowerCase()} ${score}`, byAgent(part, () => 1).map(([tone, name, count]) => [tone, whole(count), name]),
            { text: 'Click to see these sessions', go() { item.act?.go(); if (!act.on) act.go(); } }));
        }));
        const points = list.map((item, index) => [left + wide * (index + .5), mean(scored(item.rows, axis))]).filter(point => point[1] != null).map(([x, value]) => `${x},${y(value)}`).join(' ');
        svg.append(shape('polyline', { points }, 'report-line average'));
        box.replaceChildren(svg);
      };
      return section;
    }
    function spread() {
      const axis = filters.axis, base = pick('score').filter(row => row[axis] != null), section = card('How the scores are spread', `Number of sessions at each score, by agent: ${axisName().toLowerCase()}.`), box = el('div', 'report-chart');
      const items = Array.from({ length: 11 }, (_, score) => { const act = byScore(axis, score, score); return { label: String(score), title: `${axisName()} ${score}`, parts: byAgent(base.filter(row => row[axis] === score), () => 1), act, off: faded('score', slices.get('score')?.test({ [axis]: score })) }; });
      section.append(box);
      if (filters.table) {
        const names = agentNames(items.map(item => item.parts));
        box.append(table(['Score', ...names, 'Total'], items.map(item => [link(item.label, item.act), ...names.map(name => whole(item.parts.find(part => part[1] === name)?.[2] || 0)), whole(total(item.parts))])));
        return section;
      }
      section.draw = () => { const { top, ticks } = scale(Math.max(1, ...items.map(item => total(item.parts)))); columns(box, items, top, ticks.filter(Number.isInteger), whole, short, 26); };
      return section;
    }
    function spark(list, tone) {
      const svg = shape('svg', { width: 120, height: 28, viewBox: '0 0 120 28', 'aria-hidden': 'true' }, 'report-spark');
      const points = list.map((item, index) => [4 + index / Math.max(1, list.length - 1) * 112, mean(scored(item.rows, filters.axis))]).filter(point => point[1] != null).map(([x, value]) => [x, 25 - value / 10 * 22]);
      svg.append(shape('line', { x1: 4, x2: 116, y1: 25 - 7 / 10 * 22, y2: 25 - 7 / 10 * 22 }, 'report-grid'), shape('polyline', { points: points.map(point => point.join()).join(' ') }, 'report-line'));
      if (points.length) svg.append(shape('circle', { cx: points.at(-1)[0], cy: points.at(-1)[1], r: 3.5 }, `tone-${tone}`));
      return svg;
    }
    function tint(cell, value) {
      if (value != null) { cell.classList.add(`cell-${band(value)}`); if (band(value) !== 'high') cell.prepend('⚠ '); }
      return cell;
    }
    /** One line per agent or machine, the worst first. */
    function scorecard() {
      const key = filters.by === 'agent' ? 'agent' : 'connection', dimension = filters.by, axis = filters.axis;
      const section = card('Who scores how', 'Lowest average first. The line shows how it moved, with 7 marked.', true);
      section.querySelector('header').append(choice('Compare', [['agent', 'Agents'], ['machine', 'Machines']], 'by'));
      const lines = [...group(pick(dimension), key)].filter(([, part]) => scored(part, axis).length).sort((a, b) => mean(scored(a[1], axis)) - mean(scored(b[1], axis)));
      const node = table([filters.by === 'agent' ? 'Agent' : 'Machine', 'Reviewed', ...SCORES.map(([, name]) => name), 'Low · medium · high', 'Trend'], lines.map(([name, part]) => [
        link(name, byName[dimension](name), dimension === 'agent' ? tones.get(name) : null), `${whole(scored(part, 'worst').length)} of ${whole(part.filter(row => !row.idle).length)}`,
        ...SCORES.map(([item]) => { const value = mean(scored(part, item)); return value == null ? '–' : tint(el('span', 'report-cell', value.toFixed(1)), value); }),
        filters.table ? BANDS.map(([item]) => whole(scored(part, axis).filter(score => band(score) === item).length)).join(' · ') : split(part, axis),
        spark(buckets(part).list, dimension === 'agent' ? tones.get(name) : 0)]));
      node.querySelectorAll('tbody tr').forEach((line, index) => { if (faded(dimension, byName[dimension](lines[index][0]).on)) line.className = 'off'; });
      return add(section, node);
    }
    function matrix() {
      const axis = filters.axis, base = pick('agent', 'machine').filter(row => row[axis] != null), busiest = key => [...group(base, key)].sort((a, b) => b[1].length - a[1].length).slice(0, 8).map(([name]) => name);
      const agentsShown = busiest('agent'), machinesShown = busiest('connection');
      const section = card('Which agent on which machine', `Average ${axisName().toLowerCase()}. Click a box to see those sessions.${group(base, 'agent').size > 8 || group(base, 'connection').size > 8 ? ' The eight busiest are shown.' : ''}`, true);
      const node = table(['', ...machinesShown], agentsShown.map(agent => [link(agent, byName.agent(agent), tones.get(agent)), ...machinesShown.map(machine => {
        const values = scored(base.filter(row => row.agent === agent && row.connection === machine), axis), value = mean(values);
        if (value == null) return '';
        const one = byName.agent(agent), two = byName.machine(machine), both = one.on && two.on, cell = tint(el('span', `report-cell${(slices.has('agent') || slices.has('machine')) && !((one.on || !slices.has('agent')) && (two.on || !slices.has('machine'))) ? ' off' : ''}`, value.toFixed(1)), value);
        return hint(cell, `${agent} on ${machine}`, [[null, value.toFixed(1), 'on average'], [null, whole(Math.min(...values)), 'lowest'], [null, whole(values.length), values.length === 1 ? 'review' : 'reviews']],
          { text: both ? 'Click to show all again' : 'Click to see these sessions', go() { if (both || !one.on) one.go(); if (both || !two.on) two.go(); } });
      })]));
      node.classList.add('report-matrix');
      return add(section, node);
    }
    function sessions(now) {
      const section = card('Sessions', `${plural(now.length, 'session')} here. Click one to open its log.`, true);
      section.id = 'report-sessions';
      section.querySelector('header').append(choice('Order', [['score', 'Lowest score first'], ['newest', 'Newest first']], 'order'));
      const sorted = [...now].sort((a, b) => (filters.order === 'score' ? (a.worst ?? 99) - (b.worst ?? 99) : 0) || b.at - a.at);
      const list = add(el('div', 'report-list'), ...sorted.slice(0, filters.listed).map(row => {
        const item = el('button'); item.type = 'button'; item.onclick = () => open(row.grant);
        const badges = el('span', 'report-badges');
        for (const [axis, name] of AXES) if (row[axis] != null) badges.append(el('span', `score ${band(row[axis])}`, `${name.split(' ')[0]} ${row[axis]}`));
        if (!row.reviewed) badges.append(el('span', 'score', row.idle ? 'Nothing done' : 'Not reviewed'));
        return add(item, el('i', `tone-${tones.get(row.agent)}`), add(el('span'), el('strong', '', `${row.agent} · ${row.connection}`), el('small', '', `${row.at.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })} · ${duration(row.time)} · ${plural(row.commands, 'command')}`)), badges);
      }));
      const left = now.length - filters.listed;
      if (printing && left > 0) return add(section, list, el('p', 'report-empty', `${whole(left)} more not listed.`));
      return add(section, list, left > 0 ? button(`Show ${Math.min(left, 20)} more of ${whole(left)}`, false, () => { filters.listed += 20; }) : null);
    }
    function agents() {
      const lines = [...group(pick('agent'), 'agent')].sort((a, b) => b[1].length - a[1].length);
      const node = table(['Agent', 'Sessions', 'Time', 'Commands', 'Output', 'Files changed', 'Sudo'], lines.map(([agent, part]) => [link(agent, byName.agent(agent), tones.get(agent)),
        whole(part.length), duration(sum(part, row => row.time)), whole(sum(part, row => row.commands)), bytes(sum(part, row => row.output)), whole(sum(part, row => row.changes + row.copies)), whole(sum(part, row => row.sudo))]));
      node.querySelectorAll('tbody tr').forEach((line, index) => { if (faded('agent', byName.agent(lines[index][0]).on)) line.className = 'off'; });
      return add(card('Agents side by side', '', true), node);
    }
    function machines() {
      const groups = group(pick('machine'), 'connection');
      const measure = MEASURES[filters.measure], ranked = [...groups].sort((a, b) => sum(b[1], measure.of) - sum(a[1], measure.of));
      const items = ranked.slice(0, 8).map(([name, part]) => [name, part, measure.of, byName.machine(name)]);
      if (ranked.length > 8) items.push([`${ranked.length - 8} more`, ranked.slice(8).flatMap(([, part]) => part), measure.of]);
      return add(card('Machines', `${measure.name} on each machine.`), bars(items, measure.format));
    }
    function hours() {
      const low = filters.heat === 'low', counts = WEEKDAYS.map(() => Array(24).fill(0));
      pick('when').forEach(row => { if (!low || (row.worst != null && row.worst < 7)) counts[(row.at.getDay() + 6) % 7][row.at.getHours()] += 1; });
      const most = Math.max(1, ...counts.flat()), section = card('When agents work', low ? 'Sessions with a score below 7, by weekday and hour.' : 'Sessions started, by weekday and hour, in your time zone.');
      section.querySelector('header').append(choice('Count', [['sessions', 'All'], ['low', 'Low scores']], 'heat'));
      if (filters.table) return add(section, table(['', ...Array.from({ length: 24 }, (_, hour) => String(hour))], counts.map((line, day) => [WEEKDAYS[day], ...line.map(whole)])));
      const grid = el('div', 'report-heat');
      counts.forEach((line, day) => {
        grid.append(el('span', '', WEEKDAYS[day]));
        line.forEach((count, hour) => {
          const name = `${WEEKDAYS[day]} ${String(hour).padStart(2, '0')}:00–${String(hour + 1).padStart(2, '0')}:00`;
          const act = slice('when', name, name, row => (row.at.getDay() + 6) % 7 === day && row.at.getHours() === hour);
          const cell = el('i', `${count ? `heat-${Math.ceil(count / most * 5)}` : 'heat-0'}${act.on ? ' on' : ''}`);
          grid.append(hint(cell, name, [[null, whole(count), `${low ? 'low-scoring ' : ''}${count === 1 ? 'session' : 'sessions'}`]], count || act.on ? act : null));
        });
      });
      grid.append(el('span'));
      for (let hour = 0; hour < 24; hour += 6) grid.append(el('span', 'report-hour', `${String(hour).padStart(2, '0')}:00`));
      const key = add(el('p', 'report-key'), document.createTextNode('Fewer'), ...[0, 1, 2, 3, 4, 5].map(level => el('i', `heat-${level}`)), document.createTextNode(`More (${whole(most)})`));
      return add(section, grid, key);
    }
    // ---- filters and drawing ----
    function button(name, active, change) {
      const node = el('button', active ? 'active' : '', name);
      node.type = 'button'; node.setAttribute('aria-pressed', String(active));
      return clickable(node, name, change);
    }
    function select(name, dimension, options) {
      const node = el('select'); node.setAttribute('aria-label', name);
      [['', name], ...options.map(option => [option, option])].forEach(([value, text]) => { const item = el('option', '', text); item.value = value; node.append(item); });
      node.value = slices.get(dimension)?.value || '';
      node.onchange = () => { if (node.value) byName[dimension](node.value).go(); else slices.delete(dimension); draw(); };
      return node;
    }
    /** What the report is narrowed to. Each part can be taken away on its own; a period takes the ones inside it along. */
    function showSlices(now) {
      const chip = (kind, text, remove) => {
        const node = add(el('button'), kind ? el('span', '', kind) : null, document.createTextNode(`${text} `), el('b', '', '×'));
        node.type = 'button'; node.setAttribute('aria-label', `Remove ${kind} ${text}`);
        return clickable(node, `remove ${text}`, () => { filters.listed = 10; remove(); });
      };
      const kinds = { agent: 'Agent', machine: 'Machine', when: 'Time', score: 'Score', has: 'With', end: 'Ended' };
      sliced.classList.toggle('hidden', !zoom.length && !slices.size);
      if (!zoom.length && !slices.size) return sliced.replaceChildren();
      const jump = el('button', 'report-jump', `See ${plural(now.length, 'session')} ↓`), clear = el('button', '', 'Clear all');
      jump.type = clear.type = 'button';
      jump.onclick = () => body.querySelector('#report-sessions')?.scrollIntoView({ block: 'center' });
      clickable(clear, 'Clear all', () => { zoom.length = 0; slices.clear(); filters.listed = 10; });
      sliced.replaceChildren(...zoom.map((item, index) => chip(index ? '›' : 'When', item.title, () => { zoom.length = index; })),
        ...[...slices].map(([dimension, item]) => chip(kinds[dimension], item.label, () => slices.delete(dimension))), clear, ...(now.length ? [jump] : []));
    }
    let inPeriod = [], period = null;
    let charts = [], drawnWidth = 0;
    /** `from` is what was clicked: its card stays where it is on the screen, and the keyboard focus with it. */
    function draw(from) {
      const modal = root.closest('.modal'), place = from?.closest?.('[data-card]'), height = place?.getBoundingClientRect().top, scroll = modal?.scrollTop;
      const names = key => [...new Set(rows.map(row => row[key]))].sort((a, b) => a.localeCompare(b));
      if (slices.has('agent') && !tones.has(slices.get('agent').value)) slices.delete('agent');
      if (slices.has('machine') && !rows.some(slices.get('machine').test)) slices.delete('machine');
      tip.classList.add('hidden');
      note.replaceChildren();
      if (loading) {
        const progress = el('progress'); progress.max = loading.total; progress.value = loading.read;
        add(note, el('p', 'setting-hint', `Older sessions are still being counted: ${Math.floor(loading.read / loading.total * 100)}%. The report fills up by itself.`), progress);
      }
      const span = add(el('div', 'report-switch'), ...[[7, '7 days'], [30, '30 days'], [90, '90 days'], [0, 'All']].map(([days, name]) => button(name, !zoom.length && filters.days === days, () => { filters.days = days; zoom.length = 0; filters.listed = 10; })));
      span.setAttribute('role', 'group'); span.setAttribute('aria-label', 'Period');
      bar.replaceChildren(span, select('All agents', 'agent', names('agent')), select('All machines', 'machine', names('connection')),
        button(filters.table ? 'Show charts' : 'Show numbers', filters.table, () => { filters.table = !filters.table; }), printButton);

      const today = dayStart(new Date()), daysAgo = (days, date = today) => new Date(date.getFullYear(), date.getMonth(), date.getDate() - days);
      period = zoom.at(-1) || { from: filters.days ? daysAgo(filters.days - 1) : dayStart(rows[0]?.at || today), to: daysAgo(-1) };
      const within = (from, to) => rows.filter(row => row.at >= from && row.at < to);
      inPeriod = within(period.from, period.to);
      const now = pick();
      // Compare only with a period that was recorded, and counted, completely.
      const earlier = zoom.length ? new Date(2 * period.from - period.to) : filters.days ? daysAgo(filters.days, period.from) : null;
      const before = earlier && !loading && rows.length && rows[0].at < earlier ? within(earlier, period.from).filter(row => [...slices.values()].every(item => item.test(row))) : null;
      showSlices(now);
      const date = at => at.toLocaleDateString(undefined, { dateStyle: 'medium' }), last = new Date(period.to - 1), days = date(period.from) === date(last) ? date(last) : `${date(period.from)} – ${date(last)}`;
      title.replaceChildren(el('h2', '', 'Hilait agent report'), el('p', '', `${zoom.length ? `${zoom.at(-1).title}, ` : ''}${days}${slices.size ? ` · Only: ${[...slices.values()].map(item => item.label).join(', ')}` : ''}`),
        el('p', '', `${plural(now.length, 'session')} · Created ${new Date().toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })} at ${location.host}`));

      const present = [...new Set(pick('agent').map(row => row.agent))].sort((a, b) => (tones.get(a) || 99) - (tones.get(b) || 99));
      const coloured = present.filter(agent => tones.get(agent));
      const picked = slices.get('agent')?.value, shownAgents = picked && !tones.get(picked) ? [...coloured, picked] : coloured;
      legend.replaceChildren(...shownAgents.map(agent => { const node = link(agent, byName.agent(agent), tones.get(agent)); if (faded('agent', byName.agent(agent).on)) node.classList.add('off'); return node; }));
      if (present.length > shownAgents.length) {
        const rest = present.length - shownAgents.length;
        legend.append(add(el('span', picked ? 'off' : ''), el('i', 'tone-0'), document.createTextNode(plural(rest, 'other agent'))));
      }
      if (!now.length) {
        charts = [];
        body.replaceChildren(el('p', 'empty-message', rows.length ? 'No sessions match. Take away one of the filters above.' : loading ? 'Counting…' : 'No agent sessions recorded yet.'));
      } else {
        const usage = el('div', 'report-grid-cards'), judged = el('div', 'report-grid-cards'), behaviour = el('div', 'report-grid-cards');
        const reviewed = now.filter(row => row.reviewed).length, part = (name, text) => add(el('div', 'report-part'), el('h3', '', name), text ? el('p', '', text) : null);
        charts = [timeline(now)];
        const top = [part('Scores', reviewed ? `From the reviews of ${whole(reviewed)} of ${plural(now.filter(row => !row.idle).length, 'session')} in which an agent did something. ${printing ? '' : 'Pick a score to see it in the charts.'}` : 'No reviewed sessions here. Review sessions from the Sessions tab to see how the agents behave.')];
        if (reviewed) {
          charts.unshift(trend(), spread());
          add(judged, charts[0], charts[1],
            add(card('Flagged in reviews', 'Single actions that a review marked.'), bars(FLAGS.map(([key, name]) => [name, pick('has'), row => row.flags[key] || 0, has(key, name)]), whole, 'Nothing was flagged.')),
            scorecard(), matrix());
          top.push(scoreTiles(now, before), judged);
        }
        add(usage, charts.at(-1), agents(), machines(), hours(),
          add(card('Files and sudo', 'Number of actions of each kind.', true), bars(ACTIONS.map(([key, name]) => [name, pick('has'), row => row[key], has(key, name)]))));
        add(behaviour,
          add(card('How sessions ended'), bars(ENDS.map(([key, name]) => [name, pick('end').filter(row => row.end === key), () => 1, slice('end', String(key), name, row => row.end === key)]))),
          add(card('Interruptions and errors'), bars(INCIDENTS.map(([key, name]) => [name, pick('has'), row => row[key], has(key, name)]), whole, 'None in this period.')));
        body.replaceChildren(...top, add(el('div', 'report-grid-cards spaced'), sessions(now)), part('Usage'), tiles(now, before), usage, part('Behavior'), behaviour);
      }
      plot(true);
      const again = place && [...root.querySelectorAll('[data-card]')].find(node => node.dataset.card === place.dataset.card);
      if (modal) modal.scrollTop = scroll;
      if (modal && again) modal.scrollTop += again.getBoundingClientRect().top - height;
      if (from?.dataset?.key) [...(again || root).querySelectorAll('[data-key]')].find(node => node.dataset.key === from.dataset.key)?.focus({ preventScroll: true });
      tip.classList.add('hidden');
    }
    function plot(always) {
      if (!always && root.clientWidth === drawnWidth) return;
      drawnWidth = root.clientWidth;
      charts.forEach(chart => chart.draw?.());
    }
    // Paper: light colours, no controls, and charts drawn for the width of a page. Also for the browser's own Print command.
    const printButton = el('button', '', 'Print or PDF');
    printButton.type = 'button'; printButton.title = 'Print this report, or choose “Save as PDF” in the print window';
    printButton.onclick = () => window.print();
    const page = document.documentElement, before = {};
    const paper = on => {
      if (!root.isConnected) { removeEventListener('beforeprint', start); removeEventListener('afterprint', end); return; }
      if (on === printing) return;
      printing = on;
      if (on) {
        Object.assign(before, { theme: page.dataset.theme, title: document.title });
        const day = date => `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`;
        document.title = `Hilait report ${day(period.from)} to ${day(new Date(period.to - 1))}`; // becomes the file name
      } else document.title = before.title;
      page.dataset.theme = on ? 'light' : before.theme;
      root.style.width = on ? '700px' : '';
      draw();
    };
    const start = () => paper(true), end = () => paper(false);
    addEventListener('beforeprint', start);
    addEventListener('afterprint', end);
    new ResizeObserver(() => { if (root.isConnected) plot(false); }).observe(root);
    async function follow() {
      if (!root.isConnected) return;
      try {
        const result = await load();
        if (!root.isConnected) return;
        rows = read(result); tones = palette(rows); loading = result.loading;
        draw();
      } catch { /* try again */ }
      if (loading) setTimeout(follow, 5000);
    }
    draw();
    if (loading) setTimeout(follow, 5000);
  }
  window.HilaitReport = { show };
})();
