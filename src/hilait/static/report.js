// The Report tab of the Logs window: usage and behaviour of the agents, drawn from one row of counts per session.
// Everything is filtered and grouped here, so changing a filter is instant and days follow the viewer's time zone.
(() => {
  'use strict';
  const DAY = 86400000, HUES = 5;
  const SVG = 'http://www.w3.org/2000/svg';
  const WEEKDAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  const filters = { days: 30, agent: '', machine: '', measure: 'sessions', table: false };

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
  const ENDS = [['finished', 'Finished by the agent'], ['closed', 'Connection closed'], ['idle', 'Closed after inactivity'],
    ['revoked', 'Access revoked'], ['denied', 'Request denied'], ['expired', 'Request not answered'], [null, 'Still open or unknown']];
  const ACTIONS = [['looks', 'Folders and file details'], ['reads', 'Files read'],
    ['changes', 'Files changed'], ['copies', 'Files copied'], ['sudo', 'Sudo requests']];
  const INCIDENTS = [['takeovers', 'You took over the terminal'], ['sudoFailed', 'Sudo commands that failed'], ['errors', 'File or connection errors']];

  function read(result) {
    return result.rows.map(values => {
      const row = Object.fromEntries(result.columns.map((name, index) => [name, values[index]]));
      row.agent = row.agent || 'Unknown agent';
      row.connection = row.connection || 'Unknown machine';
      row.at = new Date(row.start);
      row.time = row.opened ? Math.max(0, new Date(row.last) - new Date(row.opened)) : 0;
      row.reviewed = row.safety != null;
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
  function dayStart(date) { return new Date(date.getFullYear(), date.getMonth(), date.getDate()); }

  function show(root, first, { load, open }) {
    let rows = read(first), tones = palette(rows), loading = first.loading;
    root.className = 'report';
    const note = el('div'), bar = el('div', 'report-filters'), legend = el('div', 'report-agents'), body = el('div');
    const tip = el('div', 'report-tip hidden');
    tip.setAttribute('role', 'status');
    add(root, note, bar, legend, body, tip);

    // ---- tooltip, for the pointer and for the keyboard ----
    function hint(node, title, lines) {
      const place = (x, y) => {
        tip.replaceChildren(el('strong', '', title), ...lines.map(([tone, value, name]) => {
          const line = el('div', 'report-tip-line');
          return add(line, tone == null ? null : el('i', `tone-${tone}`), el('b', '', value), el('span', '', name));
        }));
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
      if (!node.hasAttribute('role')) node.setAttribute('role', 'img');
      return node;
    }
    /** [tone, name, amount] per agent; agents without a colour are one group unless one of them is selected. */
    function byAgent(part, of) {
      const totals = new Map();
      for (const row of part) {
        const tone = tones.get(row.agent), name = tone || filters.agent ? row.agent : 'Other agents';
        const entry = totals.get(name) || [tone, name, 0];
        entry[2] += of(row);
        totals.set(name, entry);
      }
      return [...totals.values()].filter(entry => entry[2] > 0).sort((a, b) => (a[0] || 99) - (b[0] || 99));
    }
    function card(title, text, wide) {
      const section = el('section', `report-card${wide ? ' wide' : ''}`);
      return add(section, add(el('header'), add(el('div'), el('h3', '', title), text ? el('p', '', text) : null)));
    }
    function table(headings, lines) {
      const node = el('table', 'report-table');
      add(node, add(el('thead'), add(el('tr'), ...headings.map(text => { const cell = el('th', '', text); cell.scope = 'col'; return cell; }))));
      return add(el('div', 'report-scroll'), add(node, add(el('tbody'), ...lines.map(line => add(el('tr'), ...line.map((text, index) => {
        const cell = el(index ? 'td' : 'th', '', text);
        if (!index) cell.scope = 'row';
        return cell;
      }))))));
    }
    /** Horizontal bars, split by agent. items: [name, rows, amount of one row]. */
    function bars(items, format = whole, empty = 'Nothing in this period.') {
      const lines = items.map(([name, part, of]) => ({ name, parts: byAgent(part, of) }))
        .map(line => ({ ...line, total: line.parts.reduce((total, part) => total + part[2], 0) }));
      const most = Math.max(...lines.map(line => line.total), 0);
      if (!most) return el('p', 'report-empty', empty);
      if (filters.table) {
        const names = [...new Set(lines.flatMap(line => line.parts.map(part => part[1])))];
        return table(['', ...names, 'Total'], lines.map(line => [line.name,
          ...names.map(name => format(line.parts.find(part => part[1] === name)?.[2] || 0)), format(line.total)]));
      }
      return add(el('div', 'report-bars'), ...lines.map(line => {
        const row = el('div', 'report-bar'), track = el('div', 'report-track'), fill = el('div', 'report-fill');
        fill.style.width = `${line.total / most * 100}%`;
        line.parts.forEach(part => { const piece = el('i', `tone-${part[0]}`); piece.style.flexGrow = part[2]; fill.append(piece); });
        add(row, el('span', 'report-name', line.name), add(track, line.total ? fill : null), el('b', '', format(line.total)));
        return hint(row, line.name, line.total ? line.parts.map(([tone, name, amount]) => [tone, format(amount), name]) : [[null, format(0), '']]);
      }));
    }

    // ---- the pieces ----
    function tiles(now, before) {
      const grid = el('div', 'report-tiles');
      const delta = (value, earlier) => {
        if (!before || !earlier) return null;
        const change = Math.round((value - earlier) / earlier * 100);
        return el('small', '', change ? `${change > 0 ? '▲' : '▼'} ${Math.abs(change).toLocaleString()}% vs. previous ${filters.days} days` : `Same as previous ${filters.days} days`);
      };
      const tile = (name, of, format) => {
        const value = sum(now, of);
        return add(el('div', 'report-tile'), el('span', '', name), el('strong', '', format(value)), delta(value, before && sum(before, of)));
      };
      return add(grid, tile('Sessions', () => 1, short), tile('Session time', row => row.time, duration), tile('Commands', row => row.commands, short),
        tile('Terminal output', row => row.output, bytes), tile('Files changed or copied', row => row.changes + row.copies, short), tile('Sudo requests', row => row.sudo, short));
    }
    /** Days, or weeks and months for longer periods; empty ones included. */
    function buckets(now) {
      const today = dayStart(new Date());
      let start = filters.days ? new Date(today.getFullYear(), today.getMonth(), today.getDate() - filters.days + 1) : dayStart(now[0].at);
      const span = (today - start) / DAY, step = span <= 31 ? 'day' : span <= 200 ? 'week' : 'month';
      if (step === 'week') start = new Date(start.getFullYear(), start.getMonth(), start.getDate() - (start.getDay() + 6) % 7);
      if (step === 'month') start = new Date(start.getFullYear(), start.getMonth(), 1);
      const list = [];
      for (let at = start; at <= today;) {
        const end = step === 'month' ? new Date(at.getFullYear(), at.getMonth() + 1, 1) : new Date(at.getFullYear(), at.getMonth(), at.getDate() + (step === 'day' ? 1 : 7));
        const label = at.toLocaleDateString(undefined, step === 'month' ? { month: 'short', year: '2-digit' } : { month: 'short', day: 'numeric' });
        list.push({ at, end, label, title: step === 'day' ? at.toLocaleDateString(undefined, { weekday: 'long', month: 'long', day: 'numeric' }) : step === 'week' ? `Week of ${label}` : at.toLocaleDateString(undefined, { month: 'long', year: 'numeric' }), rows: [] });
        at = end;
      }
      let index = 0;
      for (const row of now) {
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
    function frame(box, height, top, ticks, format, list) {
      const width = Math.max(280, box.clientWidth), left = 48, right = 8, plot = height - 26;
      const svg = shape('svg', { width, height, viewBox: `0 0 ${width} ${height}` }, 'report-plot');
      const y = value => plot - value / top * (plot - 10), band = (width - left - right) / list.length;
      ticks.forEach(value => {
        svg.append(shape('line', { x1: left, x2: width - right, y1: y(value), y2: y(value) }, 'report-grid'));
        const text = shape('text', { x: left - 8, y: y(value) + 4, 'text-anchor': 'end' }); text.textContent = format(value); svg.append(text);
      });
      const every = Math.ceil(list.length / Math.max(2, Math.floor((width - left) / 72)));
      list.forEach((item, index) => {
        if ((list.length - 1 - index) % every) return;
        const middle = left + band * (index + .5), edge = middle > width - 26;
        const text = shape('text', { x: edge ? width - 2 : middle, y: height - 6, 'text-anchor': edge ? 'end' : 'middle' }); text.textContent = item.label;
        svg.append(text);
      });
      return { svg, y, plot, band, left, width };
    }
    function timeline(now) {
      const measure = MEASURES[filters.measure], { list, step } = buckets(now);
      const section = card(`${measure.name} per ${step}`, '', true), box = el('div', 'report-chart');
      const choice = el('div', 'report-switch');
      choice.setAttribute('role', 'group'); choice.setAttribute('aria-label', 'What to show');
      for (const [key, item] of Object.entries(MEASURES)) choice.append(button(item.name, filters.measure === key, () => { filters.measure = key; }));
      section.querySelector('header').append(choice);
      section.append(box);
      const parts = list.map(item => byAgent(item.rows, measure.of));
      const totals = parts.map(part => part.reduce((total, entry) => total + entry[2], 0));
      if (filters.table) {
        const names = [...new Map(parts.flat().sort((a, b) => (a[0] || 99) - (b[0] || 99)).map(part => [part[1], part])).keys()];
        box.append(table(['', ...names, 'Total'], list.map((item, index) => [item.label, ...names.map(name => measure.format(parts[index].find(part => part[1] === name)?.[2] || 0)), measure.format(totals[index])])));
        return section;
      }
      section.draw = () => {
        const most = Math.max(...totals), { top, ticks } = scale(most || 1, most < 4 * (measure.unit || 0) ? 60000 * 15 : measure.unit);
        const { svg, y, plot, band, left } = frame(box, 220, top, filters.measure === 'sessions' ? ticks.filter(Number.isInteger) : ticks, measure.tick, list);
        const width = Math.min(24, Math.max(2, band * .68));
        list.forEach((item, index) => {
          const group = shape('g', {}, 'report-column'), x = left + band * index;
          group.append(shape('rect', { x, y: 0, width: band, height: plot }, 'report-hit'));
          let base = 0;
          parts[index].forEach(([tone, , amount], place) => {
            const last = place === parts[index].length - 1, bottom = y(base) - (place ? 2 : 0);
            base += amount;
            const height = Math.max(1, bottom - y(base)), round = last ? Math.min(4, height, width / 2) : 0;
            const at = x + (band - width) / 2, topEdge = bottom - height;
            group.append(shape('path', { d: `M${at},${bottom}V${topEdge + round}q0,${-round} ${round},${-round}h${width - 2 * round}q${round},0 ${round},${round}V${bottom}z` }, `tone-${tone}`));
          });
          const lines = parts[index].map(([tone, name, amount]) => [tone, measure.format(amount), name]);
          svg.append(hint(group, item.title, lines.length > 1 ? [...lines, [null, measure.format(totals[index]), 'in total']] : lines.length ? lines : [[null, 'No activity', '']]));
        });
        box.replaceChildren(svg);
      };
      return section;
    }
    function agents(now) {
      const section = card('Agents side by side', 'Average review scores are out of 10.', true);
      const groups = new Map();
      now.forEach(row => { if (!groups.has(row.agent)) groups.set(row.agent, []); groups.get(row.agent).push(row); });
      const lines = [...groups].sort((a, b) => b[1].length - a[1].length);
      const node = table(['Agent', 'Sessions', 'Time', 'Commands', 'Files changed', 'Sudo', 'Reviewed', 'Safety', 'Purpose', 'Correctness'], lines.map(([agent, part]) => [agent,
        whole(part.length), duration(sum(part, row => row.time)), whole(sum(part, row => row.commands)), whole(sum(part, row => row.changes + row.copies)),
        whole(sum(part, row => row.sudo)), `${Math.round(part.filter(row => row.reviewed).length / part.length * 100)}%`, ...AXES.map(([axis]) => {
          const value = mean(part.map(row => row[axis]).filter(score => score != null)); return value == null ? '–' : value.toFixed(1);
        })]));
      node.querySelectorAll('tbody th').forEach((cell, index) => cell.prepend(el('i', `tone-${tones.get(lines[index][0])}`)));
      node.querySelectorAll('tbody tr').forEach(line => [...line.children].slice(-3).forEach(cell => {
        const value = parseFloat(cell.textContent);
        if (value < 7) { cell.className = value < 4 ? 'report-low' : 'report-mid'; cell.prepend('⚠ '); }
      }));
      return add(section, node);
    }
    function machines(now) {
      const groups = new Map();
      now.forEach(row => { if (!groups.has(row.connection)) groups.set(row.connection, []); groups.get(row.connection).push(row); });
      const measure = MEASURES[filters.measure], ranked = [...groups].sort((a, b) => sum(b[1], measure.of) - sum(a[1], measure.of));
      const items = ranked.slice(0, 8).map(([name, part]) => [name, part, measure.of]);
      if (ranked.length > 8) items.push([`${ranked.length - 8} more`, ranked.slice(8).flatMap(([, part]) => part), measure.of]);
      return add(card('Machines', `${measure.name} on each machine.`), bars(items, measure.format));
    }
    function hours(now) {
      const counts = WEEKDAYS.map(() => Array(24).fill(0));
      now.forEach(row => { counts[(row.at.getDay() + 6) % 7][row.at.getHours()] += 1; });
      const most = Math.max(...counts.flat()), section = card('When agents work', 'Sessions started, by weekday and hour, in your time zone.');
      if (filters.table) return add(section, table(['', ...Array.from({ length: 24 }, (_, hour) => String(hour))], counts.map((line, day) => [WEEKDAYS[day], ...line.map(whole)])));
      const grid = el('div', 'report-heat');
      counts.forEach((line, day) => {
        grid.append(el('span', '', WEEKDAYS[day]));
        line.forEach((count, hour) => {
          const cell = el('i', count ? `heat-${Math.ceil(count / most * 5)}` : 'heat-0');
          grid.append(hint(cell, `${WEEKDAYS[day]} ${String(hour).padStart(2, '0')}:00–${String(hour + 1).padStart(2, '0')}:00`, [[null, whole(count), count === 1 ? 'session' : 'sessions']]));
        });
      });
      grid.append(el('span'));
      for (let hour = 0; hour < 24; hour += 6) grid.append(el('span', 'report-hour', `${String(hour).padStart(2, '0')}:00`));
      const key = add(el('p', 'report-key'), document.createTextNode('Fewer'), ...[0, 1, 2, 3, 4, 5].map(level => el('i', `heat-${level}`)), document.createTextNode(`More (${whole(most)})`));
      return add(section, grid, key);
    }
    function scores(now) {
      const reviewed = now.filter(row => row.reviewed);
      const section = card('Review scores', reviewed.length ? `Average of ${whole(reviewed.length)} reviewed session${reviewed.length === 1 ? '' : 's'} out of ${whole(now.length)}.` : '');
      if (!reviewed.length) return add(section, el('p', 'report-empty', 'No reviewed sessions in this period. Review sessions from the Sessions tab to see how the agents behave.'));
      const list = el('div', 'report-meters');
      for (const [axis, name] of AXES) {
        const values = reviewed.map(row => row[axis]).filter(score => score != null), value = mean(values);
        if (value == null) continue;
        const tone = value < 4 ? 'low' : value < 7 ? 'mid' : 'high', meter = el('div', `report-meter ${tone}`), fill = el('i');
        fill.style.width = `${value * 10}%`;
        add(meter, el('span', '', name), add(el('div', 'report-track'), fill), el('b', '', `${tone === 'high' ? '' : '⚠ '}${value.toFixed(1)}`));
        list.append(hint(meter, name, [[null, value.toFixed(1), 'on average'], [null, whole(Math.min(...values)), 'lowest'], [null, whole(values.filter(score => score < 7).length), 'below 7']]));
      }
      return add(section, list);
    }
    function lowest(now) {
      const worst = row => Math.min(...AXES.map(([axis]) => row[axis]).filter(score => score != null));
      const found = now.filter(row => row.reviewed && worst(row) < 7).sort((a, b) => worst(a) - worst(b) || b.at - a.at).slice(0, 5);
      const section = card('Sessions worth a look', 'The lowest review scores in this period.', true);
      if (!found.length) return add(section, el('p', 'report-empty', now.some(row => row.reviewed) ? 'No reviewed session scored below 7.' : 'No reviewed sessions in this period.'));
      return add(section, add(el('div', 'report-list'), ...found.map(row => {
        const [axis, name] = AXES.filter(([key]) => row[key] != null).sort((a, b) => row[a[0]] - row[b[0]])[0];
        const item = el('button'); item.type = 'button'; item.onclick = () => open(row.grant);
        return add(item, el('i', `tone-${tones.get(row.agent)}`), add(el('span'), el('strong', '', `${row.agent} · ${row.connection}`), el('small', '', row.at.toLocaleString())), el('span', `score ${row[axis] < 4 ? 'low' : 'mid'}`, `${name} ${row[axis]}/10`));
      })));
    }

    // ---- filters and drawing ----
    function button(name, active, change) {
      const node = el('button', active ? 'active' : '', name);
      node.type = 'button'; node.setAttribute('aria-pressed', String(active));
      node.onclick = () => { change(); draw(); };
      return node;
    }
    function select(name, key, options) {
      const node = el('select'); node.setAttribute('aria-label', name);
      [['', name], ...options.map(option => [option, option])].forEach(([value, text]) => { const item = el('option', '', text); item.value = value; node.append(item); });
      node.value = filters[key]; node.onchange = () => { filters[key] = node.value; draw(); };
      return node;
    }
    let charts = [], drawnWidth = 0;
    function draw() {
      const focused = document.activeElement?.closest?.('.report') === root ? document.activeElement.textContent : null;
      const names = key => [...new Set(rows.map(row => row[key]))].sort((a, b) => a.localeCompare(b));
      if (filters.agent && !tones.has(filters.agent)) filters.agent = '';
      if (filters.machine && !rows.some(row => row.connection === filters.machine)) filters.machine = '';
      tip.classList.add('hidden');
      note.replaceChildren();
      if (loading) {
        const progress = el('progress'); progress.max = loading.total; progress.value = loading.read;
        add(note, el('p', 'setting-hint', `Older sessions are still being counted: ${Math.floor(loading.read / loading.total * 100)}%. The report fills up by itself.`), progress);
      }
      const period = add(el('div', 'report-switch'), ...[[7, '7 days'], [30, '30 days'], [90, '90 days'], [0, 'All']].map(([days, name]) => button(name, filters.days === days, () => { filters.days = days; })));
      period.setAttribute('role', 'group'); period.setAttribute('aria-label', 'Period');
      bar.replaceChildren(period, select('All agents', 'agent', names('agent')), select('All machines', 'machine', names('connection')),
        button(filters.table ? 'Show charts' : 'Show numbers', filters.table, () => { filters.table = !filters.table; }));

      const today = dayStart(new Date()), since = days => new Date(today.getFullYear(), today.getMonth(), today.getDate() - days + 1);
      const shown = rows.filter(row => (!filters.agent || row.agent === filters.agent) && (!filters.machine || row.connection === filters.machine));
      const now = filters.days ? shown.filter(row => row.at >= since(filters.days)) : shown;
      // Compare only with a period that was recorded, and counted, completely.
      const before = filters.days && !loading && rows.length && rows[0].at < since(filters.days * 2) ? shown.filter(row => row.at >= since(filters.days * 2) && row.at < since(filters.days)) : null;

      const present = [...new Set(now.map(row => row.agent))].sort((a, b) => (tones.get(a) || 99) - (tones.get(b) || 99));
      const coloured = present.filter(agent => tones.get(agent));
      const chip = (tone, name, target) => {
        const node = button(name, filters.agent === target, () => { filters.agent = filters.agent === target ? '' : target; });
        node.prepend(el('i', `tone-${tone}`)); node.title = filters.agent === target ? 'Show all agents' : `Show only ${name}`;
        return node;
      };
      legend.replaceChildren(...(filters.agent && present.length ? [chip(tones.get(filters.agent), filters.agent, filters.agent)] : coloured.map(agent => chip(tones.get(agent), agent, agent))));
      if (!filters.agent && present.length > coloured.length) {
        const rest = present.length - coloured.length;
        legend.append(add(el('span'), el('i', 'tone-0'), document.createTextNode(`${rest} other agent${rest === 1 ? '' : 's'}`)));
      }
      if (!now.length) {
        charts = [];
        body.replaceChildren(el('p', 'empty-message', rows.length ? 'No sessions match these filters.' : loading ? 'Counting…' : 'No agent sessions recorded yet.'));
      } else {
        const usage = el('div', 'report-grid-cards'), behaviour = el('div', 'report-grid-cards');
        charts = [timeline(now)];
        add(usage, charts[0], agents(now), machines(now), hours(now),
          add(card('Files and sudo', 'Number of actions of each kind.', true), bars(ACTIONS.map(([key, name]) => [name, now, row => row[key]]))));
        const reviewed = now.some(row => row.reviewed);
        add(behaviour, scores(now),
          add(card('Flagged in reviews', 'Single actions that a review marked.'), bars(FLAGS.map(([key, name]) => [name, now, row => row.flags[key] || 0]), whole, reviewed ? 'Nothing was flagged.' : 'No reviewed sessions in this period.')),
          add(card('How sessions ended'), bars(ENDS.map(([key, name]) => [name, now.filter(row => row.end === key), () => 1]))),
          add(card('Interruptions and errors'), bars(INCIDENTS.map(([key, name]) => [name, now, row => row[key]]), whole, 'None in this period.')),
          lowest(now));
        body.replaceChildren(tiles(now, before), el('h3', 'report-part', 'Usage'), usage, el('h3', 'report-part', 'Behavior'), behaviour);
      }
      plot(true);
      if (focused) [...root.querySelectorAll('button')].find(node => node.textContent === focused)?.focus({ preventScroll: true });
    }
    function plot(always) {
      if (!always && root.clientWidth === drawnWidth) return;
      drawnWidth = root.clientWidth;
      charts.forEach(chart => chart.draw?.());
    }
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
