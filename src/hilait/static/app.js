(() => {
  'use strict';
  const $ = selector => document.querySelector(selector);
  const escaped = value => String(value ?? '').replace(/[&<>"']/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[char]));
  const tierLabel = tier => tier === 'legacy' || !tier ? 'Single account' : tier === 'normal' ? 'Normal' : 'Elevated';
  const fileAccessChoices = [['None','No Hilait file tools'],['Remote','Remote file tools'],['LocalTransfers','Remote files and transfers via a Hilait transfer folder']];
  const fileAccessOptions = selected => fileAccessChoices.map(([value,label])=>`<option value="${value}" ${value===selected?'selected':''}>${label}</option>`).join('');
  const fileAccessDescription = scope => ({None:'Off — SSH commands remain available',Remote:'Remote files on this machine',LocalTransfers:'Remote files plus copies through a transfer folder Hilait creates for this agent and machine (Settings → File transfers)'})[scope] || scope;
  const logsPage = document.body.classList.contains('logs-page'); // /logs: a tab with only the session logs and the report
  let token = sessionStorage.getItem('hilait-token') || '';
  const fragment = new URLSearchParams(location.hash.slice(1));
  // One-time link that adds a passkey: the first one (#setup=) or another (#add=).
  const linkToken = fragment.get('setup') || fragment.get('add') || '';
  // Notification links such as /#settings=agents open a settings tab after sign-in.
  let pendingSettingsTab = ['agents','authorizations','updates','passkeys','backup'].includes(fragment.get('settings')) ? fragment.get('settings') : null;
  if (location.hash && !logsPage) history.replaceState(null, '', location.pathname);
  let state = null, selectedProfile = null, selectedSession = null, terminal = null, terminalSocket = null, eventsSocket = null, currentFile = null, currentFilePath = '/', contextMenu = null;
  const authorizationFilters = {agent: '', machine: ''};
  let draggedMachine = null, dragPlaceholder = null, transferPath = '', transferTicket = 0;

  function status(message) { $('#status').textContent = message; }
  let toastTimer;
  function toast(message, bad = false) { const box = $('#toast'); clearTimeout(toastTimer); box.textContent = message; box.classList.remove('hidden'); box.classList.toggle('error-toast', bad); box.setAttribute('role', bad ? 'alert' : 'status'); toastTimer = setTimeout(() => box.classList.add('hidden'), 4800); }
  async function api(path, method = 'GET', body) {
    return rawApi(path, method, await window.HilaitPasskey.attach(path, method, body, rawApi));
  }
  async function rawApi(path, method = 'GET', body) {
    const headers = {...(token ? {'Authorization': 'Bearer ' + token} : {}), ...(body === undefined ? {} : {'Content-Type': 'application/json'})};
    const response = await fetch(path, {method, headers, body: body === undefined ? undefined : JSON.stringify(body)});
    const data = await response.json().catch(() => ({}));
    if (!response.ok) { const error = new Error(data.error || data.detail?.message || data.detail || `Request failed (${response.status})`); error.details = data; error.status = response.status; throw error; }
    return data;
  }
  async function refresh() { state = await api('/api/state'); if (selectedProfile && !state.profiles.some(p => p.id === selectedProfile)) selectedProfile = null; if (selectedSession && !state.sessions.some(s => s.id === selectedSession)) selectedSession = null; render(); }
  async function action(task, afterRefresh) { try { const result = await task(); await refresh(); await afterRefresh?.(result); } catch (error) { if (error.details?.fingerprint) { showHostKey(error.details, task); return; } toast(error.message, true); status(error.message); } }
  let modalReturnFocus = null;
  function openModal(markup, narrow = false, size = '') { const modal = $('#modal'); if ($('#modal-backdrop').classList.contains('hidden')) modalReturnFocus = document.activeElement; modal.innerHTML = markup; modal.className = 'modal' + (narrow ? ' narrow' : '') + (size ? ' ' + size : ''); modal.tabIndex = -1; $('#modal-backdrop').classList.remove('hidden'); document.body.classList.add('modal-open'); modal.scrollTop = 0; modal.querySelectorAll('[data-close]').forEach(button => button.addEventListener('click', closeModal)); requestAnimationFrame(() => { const field = modal.querySelector('input:not([type="hidden"]):not([type="checkbox"]), textarea'); (field && !matchMedia('(pointer: coarse)').matches ? field : modal).focus({preventScroll: true}); }); }
  function closeModal() { if (logsPage) { leaveLogsDialog(); return; } $('#modal-backdrop').classList.add('hidden'); document.body.classList.remove('modal-open'); $('#modal').innerHTML = ''; modalReturnFocus?.focus(); modalReturnFocus = null; }
  document.addEventListener('keydown', event => { if ($('#modal-backdrop').classList.contains('hidden')) return; if (event.key === 'Escape') { event.preventDefault(); closeModal(); return; } if (event.key !== 'Tab' || logsPage) return; const controls = [...$('#modal').querySelectorAll('button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), a[href]')].filter(el => el.getClientRects().length); if (!controls.length) return; const first = controls[0], last = controls.at(-1); if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); } else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); } });
  function head(title, subtitle = '') { return `<div class="modal-header"><div><h2 id="modal-title">${escaped(title)}</h2>${subtitle ? `<p>${escaped(subtitle)}</p>` : ''}</div><button class="text-button" data-close aria-label="Close">×</button></div>`; }
  function confirmDialog(title, message, buttonLabel, task, after, refreshState=true, cancelLabel='Cancel') { openModal(head(title) + `<p class="confirm-copy">${escaped(message)}</p><div class="actions"><button data-close>${escaped(cancelLabel)}</button><button id="confirm-action" class="danger">${escaped(buttonLabel)}</button></div>`, true); $('#confirm-action').onclick = async () => { const button=$('#confirm-action');button.disabled=true;try{await task();closeModal();if(refreshState)await refresh();await after?.();}catch(error){toast(error.message,true);if(button.isConnected)button.disabled=false;} }; }
  function field(label, name, value = '', type = 'text', extra = '') { return `<label>${escaped(label)}<input name="${name}" type="${type}" value="${escaped(value)}" ${extra}></label>`; }
  function inputDialog(title, fields, submitLabel, task) {
    const controls = fields.map(item => item.options ? `<label>${escaped(item.label)}<select name="${escaped(item.name)}">${item.options.map(([value,label]) => `<option value="${escaped(value)}">${escaped(label)}</option>`).join('')}</select></label>` : field(item.label,item.name,item.value || '',item.type || 'text',item.extra || 'required')).join('');
    openModal(head(title) + `<form id="input-dialog-form" class="form-grid">${controls}<p id="input-dialog-error" class="form-error full hidden" role="alert"></p><div class="actions full"><button type="button" data-close>Cancel</button><button class="primary" type="submit">${escaped(submitLabel)}</button></div></form>`,true);
    $('#input-dialog-form').onsubmit = async event => { event.preventDefault(); const form=event.currentTarget, button=form.querySelector('[type="submit"]'); button.disabled=true; try { await task(formData(form)); closeModal(); await refresh(); } catch(error) { const message=$('#input-dialog-error'); if(message){message.textContent=error.message;message.classList.remove('hidden');}else toast(error.message,true); if(button.isConnected)button.disabled=false; } };
  }
  function formData(form) { return Object.fromEntries(new FormData(form).entries()); }
  // Phone layout: one pane at a time (list, or a single terminal), see the 700px media query in app.css.
  const narrow = () => matchMedia('(max-width: 700px)').matches;
  const touch = () => matchMedia('(pointer: coarse), (max-width: 700px)').matches;
  const sessionsFor = profileId => state.sessions.filter(s => s.profile === profileId).sort((a, b) => b.createdUtc.localeCompare(a.createdUtc));
  const sessionTime = session => new Date(session.createdUtc).toLocaleTimeString([], {hour:'numeric', minute:'2-digit'});
  // "Your session · 3fa2c1": the short id matches the terminal title, so two sessions on one machine differ.
  const sessionLabel = session => `${session.owner === 'You' ? 'Your session' : session.owner}${state.profiles.find(p => p.id === session.profile)?.access_mode === 'tiered' ? ` · ${tierLabel(session.privilege)}` : ''} · ${session.id.slice(0, 6)}`;
  function openSession(session) { selectedProfile = session.profile; selectedSession = session.id; closeModal(); render(); }
  function selectedMachine() { return state?.profiles.find(p => p.id === selectedProfile); }
  function selectedConnection() { return state?.sessions.find(s => s.id === selectedSession); }
  function menu(items, x, y) { contextMenu?.remove(); contextMenu = document.createElement('div'); contextMenu.className = 'context-menu'; contextMenu.style.left = Math.min(x, innerWidth - 220) + 'px'; contextMenu.style.top = Math.min(y, innerHeight - 230) + 'px'; for (const [label, callback] of items) { const button = document.createElement('button'); button.textContent = label; button.onclick = () => { contextMenu.remove(); contextMenu = null; callback(); }; contextMenu.appendChild(button); } document.body.appendChild(contextMenu); }
  document.addEventListener('click', event => { if (contextMenu && !contextMenu.contains(event.target)) { contextMenu.remove(); contextMenu = null; } });

  function render() {
    if (logsPage) return;
    renderMachines(); renderOpenSessions(); renderSessions(); renderSelected();
    $('#workspace').dataset.view = selectedConnection() ? 'session' : state.profiles.length ? 'list' : 'welcome';
    const requestForm = $('#request-form');
    if (requestForm && !state.grants.some(grant => grant.access === requestForm.dataset.access && grant.state === 'Pending')) closeModal();
    renderPendingRequests();
    const hasProfiles = state.profiles.length > 0;
    $('#welcome-title').textContent = hasProfiles ? (touch() ? 'Tap a machine to connect' : 'Double-click a machine to connect') : 'Add a connection';
    $('#welcome-copy').classList.toggle('hidden', hasProfiles);
    $('#welcome-new').classList.toggle('hidden', hasProfiles);
    $('#welcome-restore').classList.toggle('hidden', !state.canRestore);
    $('#backup-notice').classList.toggle('hidden', state.passkeys !== 1);
  }
  function renderMachines() {
    const list = $('#machine-list'); list.innerHTML = '';
    const search = $('#search-profiles').value.toLowerCase();
    for (const profile of state.profiles.filter(p => (p.name + ' ' + p.host).toLowerCase().includes(search))) {
      const row = document.createElement('div'); row.className = 'machine' + (selectedProfile === profile.id ? ' selected' : ''); row.draggable = true; row.dataset.id = profile.id; row.tabIndex = 0; row.setAttribute('role','button'); row.setAttribute('aria-label',`Connection ${profile.name}`);
      const open = sessionsFor(profile.id).length;
      row.innerHTML = `<strong>${open ? '<i class="connected-dot"></i>' : ''}${escaped(profile.name)}${open ? `<span class="session-count" title="${open} open session${open === 1 ? '' : 's'}">${open}</span>` : ''}</strong><small>${escaped(profile.username)}@${escaped(profile.host)}:${profile.port} · ${profile.access_mode==='tiered'?'Separate accounts':'Single account'}</small>`;
      // Touch: a machine with no session connects; one with sessions opens a sheet to pick a session or start a new one.
      row.onclick = () => { if (touch()) { if (open) machineSheet(profile); else connect(profile.id); return; } selectedProfile = profile.id; selectedSession = state.sessions.filter(s => s.profile === profile.id).at(-1)?.id || null; list.querySelectorAll('.machine').forEach(item => item.classList.toggle('selected', item === row)); renderSessions(); renderSelected(); };
      row.ondblclick = () => connect(profile.id);
      row.onkeydown = event => { if (event.key === 'Enter') { event.preventDefault(); const existing=state.sessions.filter(item=>item.profile===profile.id).at(-1); if (existing) { selectedProfile=profile.id; selectedSession=existing.id; render(); } else connect(profile.id); } else if (event.key === ' ') { event.preventDefault(); row.click(); } };
      row.oncontextmenu = event => { event.preventDefault(); selectedProfile = profile.id; render(); menu([...(state.sessions.some(item=>item.profile===profile.id) ? [["Disconnect", () => disconnect(state.sessions.filter(item=>item.profile===profile.id).at(-1).id)], ["New session", () => connect(profile.id)]] : [["Connect", () => connect(profile.id)]]), ["Open in Files", () => { const found = state.sessions.find(s => s.profile === profile.id); if (found) { selectedSession = found.id; render(); showFiles(); } else connect(profile.id); }], ["Edit connection", () => profileDialog(profile)], ["Delete connection", () => deleteProfile(profile)]], event.clientX, event.clientY); };
      row.ondragstart = event => { draggedMachine = profile; event.dataTransfer.effectAllowed = 'move'; event.dataTransfer.setData('text/plain', profile.id); dragPlaceholder = document.createElement('div'); dragPlaceholder.className = 'machine-placeholder'; dragPlaceholder.textContent = profile.name; requestAnimationFrame(() => { row.classList.add('dragging'); row.after(dragPlaceholder); }); };
      row.ondragover = event => { if (!draggedMachine || draggedMachine.id === profile.id) return; event.preventDefault(); const before = event.clientY < row.getBoundingClientRect().top + row.offsetHeight / 2; row.parentNode.insertBefore(dragPlaceholder, before ? row : row.nextSibling); };
      row.ondragend = () => { draggedMachine = null; dragPlaceholder?.remove(); dragPlaceholder = null; row.classList.remove('dragging'); };
      list.appendChild(row);
    }
    list.ondragover = event => { if (draggedMachine) event.preventDefault(); };
    list.ondrop = event => { event.preventDefault(); if (!draggedMachine || !dragPlaceholder) return; const ids = [...list.children].filter(el => el === dragPlaceholder || (el.classList.contains('machine') && el.dataset.id !== draggedMachine.id)).map(el => el === dragPlaceholder ? draggedMachine.id : el.dataset.id); const hidden = state.profiles.map(p => p.id).filter(id => !ids.includes(id)); action(async () => api('/api/profiles/order', 'POST', {ids: [...ids, ...hidden]})); };
  }
  function sessionRow(session, withMachine) {
    const row = document.createElement('button'); row.type = 'button'; row.className = 'session-row' + (selectedSession === session.id ? ' selected' : '');
    row.innerHTML = `<strong>${withMachine ? `${escaped(session.connection)} · ` : ''}${escaped(sessionLabel(session))}</strong><small>${sessionTime(session)} · ${escaped(session.state)}${session.purpose ? ` · ${escaped(session.purpose)}` : ''}</small>`;
    row.onclick = () => openSession(session);
    return row;
  }
  function renderOpenSessions() {
    const sessions = [...state.sessions].sort((a, b) => b.createdUtc.localeCompare(a.createdUtc));
    $('#open-sessions').classList.toggle('hidden', sessions.length === 0);
    const list = $('#open-session-list'); list.innerHTML = '';
    for (const session of sessions) list.appendChild(sessionRow(session, true));
  }
  function machineSheet(profile) {
    const sessions = sessionsFor(profile.id);
    openModal(head(profile.name, `${sessions.length} open session${sessions.length === 1 ? '' : 's'}`) + `<div id="sheet-sessions" class="list sheet-sessions"></div><div class="modal-actions sheet-actions"><button type="button" id="sheet-edit">Edit connection</button><button type="button" class="primary" id="sheet-new">New session</button></div>`, true);
    const list = $('#sheet-sessions');
    for (const session of sessions) list.appendChild(sessionRow(session, false));
    $('#sheet-new').onclick = () => { closeModal(); connect(profile.id); };
    $('#sheet-edit').onclick = () => { closeModal(); profileDialog(profile); };
  }
  // Requests made while this page was closed or reconnecting never got a live "request" event,
  // so pending ones stay listed here and the oldest unseen one opens once when no dialog is open.
  const shownRequests = new Set();
  function renderPendingRequests() {
    const pending = state.grants.filter(grant => grant.state === 'Pending').sort((a, b) => (a.requestedUtc || '').localeCompare(b.requestedUtc || ''));
    const button = $('#pending-requests');
    button.classList.toggle('hidden', pending.length === 0);
    const first = pending[0];
    button.innerHTML = first ? `<strong>${pending.length === 1 ? '1 access request waiting' : `${pending.length} access requests waiting`}</strong><small>${escaped(first.agent)} → ${escaped(first.connection)}${pending.length > 1 ? ' and more' : ''}</small>` : '';
    button.title = first ? 'Review waiting access requests' : '';
    button.onclick = () => { if (pending[0]) { shownRequests.add(pending[0].access); requestModal(pending[0]); } };
    const unseen = pending.find(grant => !shownRequests.has(grant.access));
    if (unseen && $('#modal-backdrop').classList.contains('hidden')) { shownRequests.add(unseen.access); requestModal(unseen); }
  }
  function renderSessions() {
    const list = $('#session-list'); list.innerHTML = '';
    const sessions = sessionsFor(selectedProfile);
    $('#workspace').classList.toggle('no-sessions', sessions.length === 0);
    $('#workspace').classList.toggle('single-session', sessions.length <= 1);
    for (const session of sessions) { const row = document.createElement('div'); row.className = 'session-row' + (selectedSession === session.id ? ' selected' : ''); row.tabIndex = 0; row.setAttribute('role','button'); row.innerHTML = `<strong>${escaped(sessionLabel(session))}</strong><small>${sessionTime(session)} · ${escaped(session.state)}</small><small class="session-purpose" title="${escaped(session.purpose)}">${escaped(session.purpose)}</small>`; row.onclick = () => { selectedSession = session.id; render(); }; row.onkeydown = event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); selectedSession = session.id; render(); } }; row.oncontextmenu = event => { event.preventDefault(); menu([["Open files", () => { selectedSession = session.id; render(); showFiles(); }], ["Disconnect", () => disconnect(session.id)]], event.clientX, event.clientY); }; list.appendChild(row); }
    if (sessions.length) { const add = document.createElement('button'); add.type = 'button'; add.className = 'session-row new-session'; add.innerHTML = '<strong>+ New session</strong><small>Another terminal on this machine</small>'; add.onclick = () => connect(selectedProfile); list.appendChild(add); }
  }
  // Revoke stops the session at once; a standing authorization would still approve the agent's next request.
  function authorizationRemains(grant) {
    const {id, permanent, expires_utc: expires} = grant.authorization;
    const lasts = permanent ? 'has no end date' : `lasts until ${new Date(expires).toLocaleString()}`;
    confirmDialog('Session revoked', `${grant.agent} can still open new sessions on ${grant.connection} (${tierLabel(grant.privilege)}) without asking you. Its authorization ${lasts}. Revoking it also ends any other sessions it allows.`,
      'Revoke authorization', () => api(`/api/authorizations/${id}/revoke`, 'POST', {}), () => toast('Authorization revoked'), true, 'Keep authorization');
  }
  function renderSelected() {
    const session = selectedConnection();
    $('#welcome').classList.toggle('hidden', !!session); $('#session-view').classList.toggle('hidden', !session);
    if (!session) { if (terminalSocket) { terminalSocket.close(); terminalSocket = null; } if (terminal) { terminal.dispose(); terminal = null; } return; }
    $('#terminal-title').textContent = session.connection + ' · ' + tierLabel(session.privilege) + ' · ' + session.id.slice(0,6);
    $('#terminal-subtitle').textContent = session.owner + ' · ' + session.purpose;
    const grant = state.grants.find(g => g.session === session.id);
    const strip = $('#agent-strip'); strip.classList.toggle('hidden', !grant);
    if (grant) { strip.innerHTML = `<span>${escaped(grant.agent)} · ${escaped(grant.state)}</span><div class="actions"></div>`; const actions = strip.querySelector('.actions'); for (const [label, kind] of [['Pause','pause'], ['Take over','takeover'], ['Resume','resume'], ['Revoke','revoke']]) { if (kind === 'resume' && grant.state !== 'Paused' || ['pause','takeover'].includes(kind) && grant.state !== 'Approved' || kind === 'revoke' && ['Revoked','Closed'].includes(grant.state)) continue; const button = document.createElement('button'); button.textContent = label; button.onclick = () => action(() => api(`/api/grants/${grant.access}/${kind}`, 'POST', {}), result => { if (kind === 'revoke' && result.authorization) authorizationRemains(result); }); actions.appendChild(button); } }
    $('#sudo-password').classList.toggle('hidden', !session.sudoPassword);
    if (!terminal || terminal.sessionId !== session.id) openTerminal(session.id);
    if (!$('#files-pane').classList.contains('hidden')) loadFiles();
  }
  // Generated sudo passwords are known only to Hilait, so it types them for you at sudo's prompt
  // (after a passkey check). The password never reaches the browser.
  async function typeSudoPassword() {
    const sessionId = selectedSession;
    try {
      const status = await api(`/api/sessions/${encodeURIComponent(sessionId)}/sudo-password`);
      if (!status.available) throw new Error(status.reason);
      if (!status.prompt) throw new Error('Run the command with sudo first, then press Sudo password while it asks for the password.');
      await api(`/api/sessions/${encodeURIComponent(sessionId)}/sudo-password`, 'POST', {}); toast('Sudo password typed'); terminal?.focus();
    } catch (error) { toast(error.message, true); }
  }
  async function openTerminal(sessionId) {
    terminalSocket?.close(); terminal?.dispose(); $('#terminal').innerHTML = '';
    const profileId = state.sessions.find(item=>item.id===sessionId)?.profile;
    const platform = state.profiles.find(item=>item.id===profileId)?.platform;
    const current = new window.HilaitTerminal($('#terminal'),platform); current.sessionId = sessionId; terminal = current;
    await current.ready;
    if (terminal !== current || selectedSession !== sessionId) return;
    const url = `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws/terminal/${sessionId}`;
    const socket = new WebSocket(url); terminalSocket = socket;
    socket.onopen = () => { socket.send(JSON.stringify({type:'auth', token})); current.fit(); current.focus(); socket.send(JSON.stringify({type:'resize', columns:current.columns(), rows:current.rows()})); };
    socket.onmessage = event => { if (terminal !== current) return; const item = JSON.parse(event.data); if (item.type === 'output') current.write(item.base64); else if (item.type === 'reset') current.write('G2M=')/* full terminal reset: the whole buffer follows */; else if (item.type === 'screen_request') socket.send(JSON.stringify({type:'screen_response', id:item.id, screen:current.screen()})); else if (item.type === 'closed') refresh(); };
    current.onInput = data => { if (socket.readyState === 1) socket.send(JSON.stringify({type:'input', text:data})); };
    current.onBinary = base64 => { if (socket.readyState === 1) socket.send(JSON.stringify({type:'input', base64})); };
    current.onResize = (columns, rows) => { if (socket.readyState === 1) socket.send(JSON.stringify({type:'resize', columns, rows})); };
    current.onStatus = status;
  }
  function authMethod(profile, elevated) {
    return elevated ? (profile.elevated_auth_method || (profile.elevated_private_key || profile.has_uploaded_elevated_key ? 'key' : 'password'))
      : (profile.auth_method || (profile.private_key || profile.has_uploaded_key ? 'key' : 'password'));
  }
  // An uploaded key known to be unencrypted needs no passphrase prompt.
  function secretKnown(profile, elevated) {
    const info = elevated ? profile.elevated_private_key_info : profile.private_key_info;
    const uploaded = elevated ? profile.has_uploaded_elevated_key : profile.has_uploaded_key;
    return (elevated ? profile.has_saved_elevated_secret : profile.has_saved_secret)
      || (authMethod(profile, elevated) === 'key' && uploaded && info?.encrypted === false);
  }
  function keyChoice(prefix, p) {
    const elevated = prefix === 'elevated';
    const name = elevated ? 'elevated_' : '';
    const info = elevated ? p.elevated_private_key_info : p.private_key_info;
    const uploaded = elevated ? p.has_uploaded_elevated_key : p.has_uploaded_key;
    const saved = !uploaded ? '' : info?.type ? `Saved key: ${escaped(info.type)} · ${escaped(info.fingerprint)}${info.encrypted ? ' · passphrase-protected' : ''}. Choose a file only to replace it.`
      : 'Saved key: passphrase-protected (type shown once its passphrase is saved). Choose a file only to replace it.';
    const generated = info?.generated && authMethod(p, elevated) === 'key';
    const generatePanel = generated
      ? `<p class="setting-hint">Hilait's key for this account: ${escaped(info.type)} · ${escaped(info.fingerprint)}. The private key never leaves Hilait.</p><textarea class="public-key" readonly rows="3" aria-label="Public key">${escaped(info.public)}</textarea><div class="key-actions"><button type="button" data-setup-script="${elevated ? 'elevated' : 'login'}">Setup script…</button><button type="button" data-copy-public="${escaped(info.public)}">Copy public key</button></div><label class="toggle setting-row">Replace it with a new key when I save<input type="checkbox" name="${name}generate_key"></label>`
      : '<p class="setting-hint">Hilait creates an Ed25519 key when you save and gives you a setup script to run on the machine. The script asks whether to use a new or an existing account and whether that account gets sudo. The private key never leaves Hilait.</p>';
    return `<div class="full key-choice" id="${prefix}-key-path"><label>${elevated ? 'Elevated private key' : 'Private key'}<select name="${name}key_source"><option value="generate">Generate a key for this connection (recommended)</option><option value="upload">Upload a key file</option><option value="path">Use a key file already on the Hilait server</option></select></label>
      <div id="${prefix}-key-generate">${generatePanel}</div>
      <div id="${prefix}-key-upload"><label>${elevated ? 'Elevated private key file' : 'Private key file'}<input type="file" name="${name}private_key_file"></label><p class="setting-hint">${saved || 'OpenSSH or PEM private key (RSA, ECDSA or Ed25519), for example id_ed25519. It is stored encrypted and never shown again.'}</p></div>
      <div id="${prefix}-key-server">${field(elevated ? 'Elevated private key path on Hilait server' : 'Private key path on Hilait server', name + 'private_key', (elevated ? p.elevated_private_key : p.private_key) || '')}<p class="setting-hint">Enter a path readable by the Hilait service account.</p></div></div>`;
  }
  async function setupDialog(profile, account) {
    const elevated = account === 'elevated';
    const info = elevated ? profile.elevated_private_key_info : profile.private_key_info;
    const username = elevated ? profile.elevated_username : profile.username;
    const windows = profile.platform === 'windows';
    const role = elevated ? 'elevated' : profile.access_mode === 'tiered' ? 'normal' : 'single';
    let script = '', filename = 'hilait-setup';
    try {
      const response = await fetch(`/api/profiles/${encodeURIComponent(profile.id)}/setup-script?account=${account}`, {headers: {Authorization: 'Bearer ' + token}});
      if (!response.ok) throw new Error((await response.json().catch(() => ({}))).error || `Could not build the script (${response.status})`);
      script = await response.text(); filename = /filename="([^"]+)"/.exec(response.headers.get('Content-Disposition') || '')?.[1] || filename;
    } catch (error) { toast(error.message, true); return; }
    const run = windows ? `powershell -ExecutionPolicy Bypass -File .\\${filename}` : `sudo sh ${filename}`;
    const sudoStep = windows ? `whether <strong>${escaped(username)}</strong> becomes an administrator`
      : role === 'normal' ? 'nothing about sudo: this is the restricted account, so it gets none'
      : `sudo: <em>none</em>, <em>with a password</em> (Hilait ${(elevated ? profile.has_saved_elevated_sudo_secret : profile.has_saved_sudo_secret) ? 'already saved a sudo password for this account' : 'needs the password in the connection’s sudo field'}; agents need your approval for every sudo command), or <em>passwordless</em> (agents can run anything as root without asking you)`;
    openModal(head(`Install Hilait's key on ${profile.name}`, `${escaped(username)} · ${escaped(info?.fingerprint || '')}`) + `<ol class="setup-steps">
        <li>Download the setup script, or copy it and save it as <code>${escaped(filename)}</code>.</li>
        <li>On ${escaped(profile.name)}, run it ${windows ? 'in PowerShell opened with <strong>Run as administrator</strong>' : 'as root'}:<pre class="setup-command">${escaped(run)}</pre></li>
        <li>It asks whether to use a <strong>new</strong> or an <strong>existing</strong> account (it suggests <strong>${escaped(username)}</strong>), and ${sudoStep}.</li>
        <li>Then connect to ${escaped(profile.name)} here and trust its host key.</li></ol>
      <details class="setup-manual"><summary>Install it by hand instead</summary><p class="setting-hint">Add this line to ${windows ? 'the account’s <code>.ssh\\authorized_keys</code> (administrators: <code>C:\\ProgramData\\ssh\\administrators_authorized_keys</code>)' : `<code>~${escaped(username)}/.ssh/authorized_keys</code>`}:</p><textarea class="public-key" readonly rows="3">${escaped(info?.public || '')}</textarea></details>
      <div class="modal-actions"><button type="button" id="setup-copy">Copy script</button><button type="button" class="primary" id="setup-download">Download script</button></div>`, true);
    $('#setup-download').onclick = () => { const url = URL.createObjectURL(new Blob([script], {type: 'text/plain'})); const a = document.createElement('a'); a.href = url; a.download = filename; a.click(); setTimeout(() => URL.revokeObjectURL(url), 5000); };
    $('#setup-copy').onclick = () => action(async () => { await navigator.clipboard.writeText(script); toast('Setup script copied'); });
  }
  function connect(profileId) {
    const profile = state.profiles.find(p => p.id === profileId); if (!profile) return;
    const tiered = profile.access_mode === 'tiered';
    openModal(head('Connect to ' + profile.name, `${profile.host}:${profile.port}`) + `<form id="connect-form" class="connect-form">
      ${tiered ? `<label>Access level<select name="privilege"><option value="normal">Normal · ${escaped(profile.username)}</option>${profile.elevated_username ? `<option value="elevated">Elevated · ${escaped(profile.elevated_username)}</option>` : ''}</select></label>` : `<p class="connect-account">SSH account <strong>${escaped(profile.username)}</strong></p>`}
      <label id="connect-secret-label" class="hidden"><span></span><input name="secret" type="password" autocomplete="off"></label>
      <p id="connect-secret-hint" class="setting-hint hidden"></p>
      <label id="connect-elevated" class="check elevated-confirm hidden"><input name="elevated_confirmed" type="checkbox">I understand this opens a privileged SSH account. Activity is recorded and reviewed.</label>
      <p id="connect-error" class="form-error hidden" role="alert"></p>
      <div class="actions"><button type="button" data-close>Cancel</button><button class="primary" type="submit">Connect</button></div>
    </form>`, true);
    const form = $('#connect-form');
    const update = () => {
      const elevated = form.privilege?.value === 'elevated';
      const method = authMethod(profile, elevated);
      const saved = secretKnown(profile, elevated);
      $('#connect-secret-label').classList.toggle('hidden', saved);
      $('#connect-secret-label span').textContent = method === 'key' ? 'Private-key passphrase' : 'SSH password';
      $('#connect-secret-hint').classList.toggle('hidden', saved || method !== 'key');
      $('#connect-secret-hint').textContent = 'Leave blank if the private key has no passphrase.';
      $('#connect-elevated').classList.toggle('hidden', !elevated);
      form.elevated_confirmed.required = elevated;
      if (!elevated) form.elevated_confirmed.checked = false;
    };
    if (form.privilege) form.privilege.onchange = update;
    update();
    const openSession = async (retrying = false) => {
      const privilege = form.privilege?.value || 'legacy';
      const saved = secretKnown(profile, privilege === 'elevated');
      const button = form.querySelector('[type="submit"]'); button.disabled = true;
      // After "Trust key and connect" this runs again with the connect dialog already replaced.
      $('#connect-error')?.classList.add('hidden');
      try {
        const result = await api('/api/sessions', 'POST', {profile: profileId, privilege, ...(!saved ? {secret: form.secret.value} : {})});
        selectedProfile = profileId; selectedSession = result.session;
        closeModal(); await refresh(); status(`Connected · ${profile.name} · ${tierLabel(privilege)}`);
      } catch (error) {
        if (error.details?.fingerprint) showHostKey(error.details, () => openSession(true));
        else if (retrying) throw error;
        else { const message=$('#connect-error'); if(message){message.textContent=error.message;message.classList.remove('hidden');}else toast(error.message,true); }
      } finally { button.disabled = false; }
    };
    form.onsubmit = event => { event.preventDefault(); if (form.reportValidity()) openSession(); };
  }
  function disconnect(sessionId) { confirmDialog('Disconnect session', 'A running foreground command or file operation may be interrupted.', 'Disconnect', () => api(`/api/sessions/${sessionId}`, 'DELETE')); }
  function deleteProfile(profile) { confirmDialog('Delete ' + profile.name, 'Saved credentials and permissions for this machine will be removed.', 'Delete connection', () => api(`/api/profiles/${profile.id}`, 'DELETE')); }
  function showHostKey(details, retry) { openModal(head('Verify server identity', `Compare this fingerprint with a trusted source before connecting to ${details.host}.`) + `<div class="setting-row"><strong>Presented SHA-256 fingerprint</strong><div class="code">${escaped(details.fingerprint)}</div>${details.previous ? `<p class="error">This server key changed. Previously trusted: ${escaped(details.previous)}</p>` : '<p>This server has not been trusted before.</p>'}</div><div class="actions"><button data-close>Cancel</button><button id="trust-host" class="primary">Trust key and connect</button></div>`, true); $('#trust-host').onclick = () => action(async () => { await api('/api/hosts/trust', 'POST', {host:details.host, fingerprint:details.fingerprint}); closeModal(); await retry(); }); }

  function profileDialog(profile) {
    if (!state) return;
    const existing = !!profile; const p = profile || {};
    const agentChoices=(ids)=>state.agents.filter(a=>a.active).map(a=>`<label class="toggle setting-row">${escaped(a.name)}<input type="checkbox" value="${escaped(a.id)}" ${ids?.includes(a.id) ? 'checked' : ''}></label>`).join('') || '<small>No agents registered yet.</small>';
    openModal(head(existing ? 'Edit connection' : 'New connection') + `<form id="profile-form" novalidate>
      <nav class="modal-tabs" role="tablist" aria-label="Connection settings">
        <button type="button" id="connection-tab-details" role="tab" data-connection-tab="details" aria-controls="connection-details">Connection</button>
        <button type="button" id="connection-tab-access" role="tab" data-connection-tab="access" aria-controls="connection-access">Authentication &amp; access</button>
      </nav>
      <div id="connection-details" class="form-grid" role="tabpanel" aria-labelledby="connection-tab-details" data-connection-panel="details">
        ${field('Name','name',p.name,'text','required')}${field('Host','host',p.host,'text','required')}
        ${field('Port','port',p.port || 22,'number','required min="1" max="65535"')}
        <label>Remote platform<select name="platform"><option value="unix">Unix / Linux / macOS</option><option value="windows">Windows SSH</option></select></label>
        ${field('Agent inactivity timeout (minutes)','agent_idle_timeout_minutes',p.agent_idle_timeout_minutes ?? 10,'number','required min="0"')}
      </div>
      <div id="connection-access" class="form-grid hidden" role="tabpanel" aria-labelledby="connection-tab-access" data-connection-panel="access">
        <h3 class="full" id="primary-account-heading">SSH account</h3>
        ${field('SSH username','username',p.username,'text','required')}
        <label>Authentication<select name="auth_method"><option value="password">Username and password</option><option value="key">Username and private key</option></select></label>
        ${keyChoice('primary', p)}
        <div class="full" id="primary-login-secret">${field('Save SSH password','secret','','password','autocomplete="new-password"')}</div>
        <label id="account-setup">Account setup<select name="access_mode"><option value="legacy">Single SSH account</option><option value="tiered">Separate normal and elevated accounts</option></select></label>
        <label class="toggle full" id="normal-confirm">I confirm the normal SSH account cannot elevate itself on the host<input name="normal_unprivileged_confirmed" type="checkbox" ${p.normal_unprivileged_confirmed?'checked':''}></label>
        <div class="full" id="single-sudo"><p class="setting-hint">Managed sudo requests use this account's approval policy.</p>${field(`Sudo password (optional${p.has_saved_sudo_secret?', saved value kept if blank':''})`,'sudo_secret','','password','autocomplete="new-password"')}<label>Sudo approval<select name="sudo_policy"><option value="per_request">Every request</option><option value="per_connection">Once per connection</option><option value="per_authorization">Once per authorization period</option><option value="never">Automatic</option></select></label></div>
        <h3 class="full">Agent authorization</h3>
        <label id="primary-agent-label">Agents allowed to request this account<select name="agent_access"><option value="all">All agents, including future agents</option><option value="selected">Selected agents only</option></select></label>
        <div class="full" id="agent-choices">${agentChoices(p.allowed_agent_ids)}</div>
        <div class="full" id="elevated-fields"><h3>Elevated SSH account</h3><p class="setting-hint">Optional separate Unix account. Agents are denied by default; grant them elevated eligibility below. Normal sessions cannot use managed sudo, and the normal host account must lack sudo/admin rights.</p>
          <div class="form-grid">${field('Elevated username','elevated_username',p.elevated_username||'')}<label>Elevated authentication<select name="elevated_auth_method"><option value="password">Username and password</option><option value="key">Username and private key</option></select></label>${keyChoice('elevated', p)}<div class="full" id="elevated-login-secret">${field('Save elevated SSH password','elevated_secret','','password','autocomplete="new-password"')}</div>${field(`Elevated sudo password (optional${p.has_saved_elevated_sudo_secret?', saved value kept if blank':''})`,'elevated_sudo_secret','','password','autocomplete="new-password"')}
          <label>Elevated sudo approval<select name="elevated_sudo_policy"><option value="per_request">Every request</option><option value="per_connection">Once per connection</option><option value="per_authorization">Once per authorization period</option><option value="never">Automatic</option></select></label></div>
          <strong>Agents eligible to request elevated access</strong><div id="elevated-agent-choices">${agentChoices(p.elevated_allowed_agent_ids)}</div>
        </div>
      </div>
      <div class="actions"><button type="button" data-close>Cancel</button><button type="submit" class="primary">Save connection</button></div>
    </form>`);
    const form = $('#profile-form'); form.platform.value = p.platform || 'unix';
    const showTab = which => {
      form.querySelectorAll('[data-connection-tab]').forEach(button => {
        const active=button.dataset.connectionTab===which;
        button.classList.toggle('active',active);
        button.setAttribute('aria-selected',String(active));
        button.tabIndex=active?0:-1;
      });
      form.querySelectorAll('[data-connection-panel]').forEach(panel => panel.classList.toggle('hidden',panel.dataset.connectionPanel!==which));
    };
    form.querySelector('.modal-tabs').onclick=event=>{const button=event.target.closest('[data-connection-tab]');if(button)showTab(button.dataset.connectionTab);};
    form.querySelector('.modal-tabs').onkeydown=event=>{if(!['ArrowLeft','ArrowRight','Home','End'].includes(event.key))return;event.preventDefault();const tabs=[...form.querySelectorAll('[data-connection-tab]')];const current=tabs.indexOf(document.activeElement);const next=event.key==='Home'?0:event.key==='End'?tabs.length-1:(current+(event.key==='ArrowRight'?1:-1)+tabs.length)%tabs.length;showTab(tabs[next].dataset.connectionTab);tabs[next].focus();};
    showTab('details');
    form.sudo_policy.value = p.sudo_policy || 'per_request'; form.elevated_sudo_policy.value = p.elevated_sudo_policy || 'per_request';
    form.access_mode.value = p.access_mode || 'legacy';
    form.auth_method.value = authMethod(p, false);
    form.elevated_auth_method.value = authMethod(p, true);
    const keySource = (info, uploaded, path) => info?.generated ? 'generate' : uploaded ? 'upload' : path ? 'path' : 'generate';
    form.key_source.value = keySource(p.private_key_info, p.has_uploaded_key, p.private_key);
    form.elevated_key_source.value = keySource(p.elevated_private_key_info, p.has_uploaded_elevated_key, p.elevated_private_key);
    form.querySelectorAll('[data-copy-public]').forEach(button => button.onclick = () => action(async () => { await navigator.clipboard.writeText(button.dataset.copyPublic); toast('Public key copied'); }));
    form.querySelectorAll('[data-setup-script]').forEach(button => button.onclick = () => setupDialog(p, button.dataset.setupScript));
    const updateAuth = () => { for (const [prefix, name] of [['primary',''],['elevated','elevated_']]) {
      const elevated=prefix==='elevated'; const method=form[name+'auth_method'].value; const key=method==='key';
      const needed=!elevated || (form.access_mode.value==='tiered' && !!form.elevated_username.value.trim());
      const original=authMethod(p, elevated); const source=form[name+'key_source'].value; const upload=source==='upload'; const generate=source==='generate';
      const fileInput=form[name+'private_key_file']; const replacing=key && upload && fileInput.files.length>0;
      const uploadedBefore=(elevated?p.has_uploaded_elevated_key:p.has_uploaded_key) && original==='key';
      $(`#${prefix}-key-path`).classList.toggle('hidden',!key);
      $(`#${prefix}-key-upload`).classList.toggle('hidden',!upload); $(`#${prefix}-key-server`).classList.toggle('hidden',source!=='path'); $(`#${prefix}-key-generate`).classList.toggle('hidden',!generate);
      $(`#${prefix}-login-secret`).classList.toggle('hidden',key && generate);  // generated keys have no passphrase
      form[name+'private_key'].required=key && source==='path' && needed;
      fileInput.required=key && upload && needed && !uploadedBefore;
      const saved=(elevated?p.has_saved_elevated_secret:p.has_saved_secret) && original===method && !replacing;
      $(`#${prefix}-login-secret label`).firstChild.textContent=`${elevated?(key?'Elevated private-key passphrase':'Elevated SSH password'):(key?'Private-key passphrase':'SSH password')} (optional${saved?', saved value kept if blank':replacing?', the previous passphrase is not kept':''})`;
    } };
    for (const name of ['','elevated_']) { form[name+'key_source'].onchange=updateAuth; form[name+'private_key_file'].onchange=updateAuth; }
    form.auth_method.onchange=()=>{form.secret.value='';updateAuth();}; form.elevated_auth_method.onchange=()=>{form.elevated_secret.value='';updateAuth();}; form.elevated_username.oninput=updateAuth;
    form.agent_access.value = p.allowed_agent_ids === null || p.allowed_agent_ids === undefined ? 'all' : 'selected';
    const updateChoices = () => $('#agent-choices').classList.toggle('hidden', form.agent_access.value === 'all'); form.agent_access.onchange = updateChoices; updateChoices();
    const updateTier = () => { const windows=form.platform.value==='windows'; if(windows) form.access_mode.value='legacy'; $('#account-setup').classList.toggle('hidden',windows); const tiered=form.access_mode.value==='tiered'; $('#primary-account-heading').textContent=tiered?'Normal SSH account':'SSH account'; $('#primary-agent-label').firstChild.textContent=tiered?'Agents allowed to request normal access':'Agents allowed to request this account'; $('#normal-confirm').classList.toggle('hidden',!tiered); $('#single-sudo').classList.toggle('hidden',tiered||windows); $('#elevated-fields').classList.toggle('hidden',!tiered); form.normal_unprivileged_confirmed.required=tiered; updateAuth(); };
    form.access_mode.onchange=updateTier; form.platform.onchange=updateTier; updateTier();
    form.username.oninput=()=>{if(p.username&&form.username.value!==p.username)form.normal_unprivileged_confirmed.checked=false;};
    form.onsubmit = event => { event.preventDefault(); const invalid=[...form.elements].find(input=>input.willValidate&&!input.checkValidity()); if(invalid){showTab(invalid.closest('[data-connection-panel]')?.dataset.connectionPanel||'details');invalid.reportValidity();return;} const data = formData(form); data.id = p.id; data.port = Number(data.port); data.address_changed = existing && (data.host.trim() !== p.host || data.port !== (p.port || 22)) && (p.has_saved_secret || p.has_saved_sudo_secret || p.has_saved_elevated_secret || p.has_saved_elevated_sudo_secret); data.agent_idle_timeout_minutes = Number(data.agent_idle_timeout_minutes); data.allowed_agent_ids = data.agent_access === 'all' ? null : [...$('#agent-choices').querySelectorAll('input:checked')].map(el => el.value); data.elevated_allowed_agent_ids=[...$('#elevated-agent-choices').querySelectorAll('input:checked')].map(el=>el.value); data.normal_unprivileged_confirmed=form.normal_unprivileged_confirmed.checked; delete data.agent_access; for(const key of ['secret','sudo_secret','elevated_secret','elevated_sudo_secret'])if(!data[key])delete data[key]; action(async () => { for (const name of ['','elevated_']) { delete data[name+'private_key_file']; const file=form[name+'private_key_file'].files[0]; if (data[name+'auth_method']==='key' && data[name+'key_source']==='upload' && file) { if (file.size>32768) throw new Error('That file is too large to be an SSH private key.'); data[name+'private_key_upload']=await file.text(); } if (data[name+'generate_key']) data[name+'generate_key']=true; else delete data[name+'generate_key']; } const saved = await api('/api/profiles', 'POST', data); selectedProfile = saved.id; closeModal();
      // A key Hilait just generated still has to be installed on the machine: show how right away.
      for (const [account, before, after] of [['login', p.private_key_info, saved.private_key_info], ['elevated', p.elevated_private_key_info, saved.elevated_private_key_info]]) { if (after?.generated && after.fingerprint !== before?.fingerprint) { setupDialog(saved, account); break; } } }); };
    requestAnimationFrame(()=>form.querySelector('[name="name"]')?.focus());
  }

  function showFiles() { if (!selectedSession) return; $('#files-pane').classList.remove('hidden'); loadFiles(); }
  function fileExtras(entry, full) {
    const choices = [["Copy to another session", () => {
      const available=state.sessions.filter(s=>s.id!==selectedSession);
      if(!available.length){toast('Open another session first',true);return;}
      inputDialog('Copy remote file', [{label:'Destination session',name:'target',options:available.map(s=>[s.id,`${s.connection} · ${s.id.slice(0,8)}`])},{label:'Absolute destination path',name:'destination',value:full}], 'Copy file', async data => {await api(`/api/sessions/${selectedSession}/copy`,'POST',{direction:'remote',path:full,destination:data.destination,destinationSession:data.target});toast('Remote copy completed');});
    }]];
    const session=selectedConnection();
    if(session && state.profiles.find(p=>p.id===session.profile)?.platform!=='windows') choices.push(["Change permissions",()=>inputDialog('Change file permissions',[{label:'POSIX mode (octal)',name:'mode',value:entry.mode?.replace('0o','')||'644',extra:'required pattern="[0-7]{3,4}"'}],'Change permissions',data=>api(`/api/sessions/${selectedSession}/files`,'POST',{action:'chmod',path:full,mode:data.mode}))]);
    return choices;
  }
  async function loadFiles() {
    if (!selectedSession || $('#files-pane').classList.contains('hidden')) return;
    currentFilePath = $('#files-path').value || '/';
    try {
      const result = await api(`/api/sessions/${selectedSession}/files`, 'POST', {action:'list',path:currentFilePath});
      const list = $('#files-list'); list.innerHTML = '';
      for (const entry of result.entries) {
        const row = document.createElement('div'); row.className = 'file-row';
        row.innerHTML = `<button class="file-name-button" type="button" aria-label="${entry.directory?'Folder':'File'} ${escaped(entry.name)}">${entry.directory ? '▣' : entry.symlink ? '↗' : '▤'} ${escaped(entry.name)}</button><small>${entry.directory ? '' : entry.size}</small><button class="file-menu-button" type="button" aria-label="Actions for ${escaped(entry.name)}">⋯</button>`;
        const full = currentFilePath.replace(/\/$/,'') + '/' + entry.name;
        const select = () => { currentFile = entry; list.querySelectorAll('.file-row').forEach(item=>item.classList.toggle('selected',item===row)); };
        const open = () => { if(entry.directory){$('#files-path').value=full;loadFiles();} };
        const showActions = (x,y) => { select(); menu([
          ['Rename',()=>inputDialog('Rename ' + entry.name,[{label:'New name',name:'name',value:entry.name}],'Rename',data=>api(`/api/sessions/${selectedSession}/files`,'POST',{action:'rename',path:full,destination:currentFilePath.replace(/\/$/,'')+'/'+data.name}))],
          ['Delete',()=>confirmDialog('Delete ' + entry.name,entry.directory?'This folder and its contents will be deleted.':'This file will be deleted.','Delete',()=>api(`/api/sessions/${selectedSession}/files`,'POST',{action:'delete',path:full,recursive:true}))],
          ['Copy path',()=>navigator.clipboard.writeText(full).then(()=>toast('Path copied'))],
          ...fileExtras(entry,full)
        ],x,y); };
        row.onclick=select;
        row.querySelector('.file-name-button').ondblclick=open;
        row.querySelector('.file-name-button').onkeydown=event=>{if(event.key==='Enter'&&entry.directory){event.preventDefault();select();open();}};
        row.oncontextmenu=event=>{event.preventDefault();showActions(event.clientX,event.clientY);};
        row.querySelector('.file-menu-button').onclick=event=>{event.stopPropagation();const rect=event.currentTarget.getBoundingClientRect();showActions(rect.right,rect.bottom);};
        list.appendChild(row);
      }
    } catch (error) { toast(error.message, true); }
  }
  async function uploadFile(file) { if (!selectedSession) return; const path = currentFilePath.replace(/\/$/,'') + '/' + file.name; let offset = 0; if (file.size === 0) await api(`/api/sessions/${selectedSession}/files`, 'POST', {action:'write',path,base64:''}); while (offset < file.size) { const bytes = new Uint8Array(await file.slice(offset, offset + 262144).arrayBuffer()); let raw = ''; bytes.forEach(byte => raw += String.fromCharCode(byte)); await api(`/api/sessions/${selectedSession}/files`, 'POST', {action:'write',path,base64:btoa(raw),overwrite:offset > 0,offset}); offset += bytes.length; status(`Uploading ${file.name}: ${Math.round(offset/file.size*100)}%`); } await loadFiles(); status(`Uploaded ${file.name}`); }
  async function downloadFile() { if (!currentFile || currentFile.directory || !selectedSession) return; const path = currentFilePath.replace(/\/$/,'') + '/' + currentFile.name; const pieces = []; for(let offset=0;;){ const result = await api(`/api/sessions/${selectedSession}/files`, 'POST', {action:'read',path,offset,count:262144}); const bytes = Uint8Array.from(atob(result.base64), char=>char.charCodeAt(0)); pieces.push(bytes); offset+=bytes.length; if(bytes.length<262144)break; } const url=URL.createObjectURL(new Blob(pieces)); const a=document.createElement('a'); a.href=url; a.download=currentFile.name; a.click(); setTimeout(()=>URL.revokeObjectURL(url),5000); }

  function settings(tab='agents') { openModal(head('Settings')+`<div class="settings-layout"><nav class="settings-nav" aria-label="Settings sections"><button data-tab="appearance">Appearance</button><button data-tab="agents">Agent Access</button><button data-tab="authorizations">Authorizations</button><button data-tab="review">Activity review</button><button data-tab="storage">Activity storage</button><button data-tab="transfers">File transfers</button><button data-tab="notifications">Notifications</button><button data-tab="passkeys">Passkeys</button><button data-tab="backup">Backup</button><button data-tab="updates">Updates</button></nav><div id="settings-content"></div></div>`, false, 'tall'); $('#modal .settings-nav').onclick = event => { const next=event.target.dataset.tab; if(next) settingsTab(next); }; settingsTab(tab); }
  function agentAccessSettings(box) {
    const requests=state.tokenRequests||[];
    const setup={mcpServers:{hilait:{command:'hilait',args:['mcp','--server',location.origin]}}};
    const hosted=location.origin+'/mcp';
    // Another request arriving redraws this list; keep what is already typed and chosen.
    const kept=[...box.querySelectorAll('[data-token-request]')].map(row=>({id:row.dataset.tokenRequest,code:row.querySelector('[data-token-code]').value,focused:row.contains(document.activeElement)&&document.activeElement.matches('[data-token-code]'),machines:[...row.querySelectorAll('.token-machine-choices input:checked')].map(input=>input.value)}));
    box.innerHTML=`<div class="setting-row"><strong>Connect an agent</strong><p><b>Let the agent ask (recommended):</b> tell your agent there is an MCP server at <code>${escaped(hosted)}</code> and ask it to request a token. It gives you a six-digit code, and you type that code here to approve it. Nothing needs installing on the agent’s computer.</p><p><b>By hand:</b> choose <em>Create agent access</em> below, then <em>Connect</em> to copy a ready-made setup that already has a token.</p><p><b>Local bridge:</b> an agent running <code>hilait mcp</code> asks for a token the same way and keeps it out of its chat.</p><div class="actions"><button id="copy-agent-setup">Copy bridge setup</button><button id="copy-agent-address" class="primary">Copy address</button></div></div>
      ${requests.length?`<h3>Token requests · ${requests.length}</h3><p class="setting-hint">Names and reasons are written by whoever sent the request and are not verified. Approve only agents you started, with the code the agent itself gave you.</p>${requests.map(request=>`<div class="setting-row token-request" data-token-request="${escaped(request.id)}"><strong>${escaped(request.name)}</strong><small>Requested ${escaped(new Date(request.created_utc).toLocaleString())}</small><p>${escaped(request.reason)}</p><div class="token-machine-choices"><strong>Allowed machines</strong><small>None are selected by default. Each connection still needs separate approval.</small>${state.profiles.map(profile=>`<label class="toggle setting-row">${escaped(profile.name)}<input type="checkbox" value="${escaped(profile.id)}"></label>`).join('')||'<p class="empty-message">No machines saved.</p>'}</div><label class="token-code">Six-digit code from the agent<input data-token-code inputmode="numeric" autocomplete="off" maxlength="7" placeholder="000000"></label><div class="actions"><button data-enrollment-action="reject">Reject</button><button data-enrollment-action="approve" class="primary">Approve agent</button></div></div>`).join('')}`:''}
      <div class="setting-row"><div class="actions"><button id="create-agent" class="primary">Create agent access</button></div></div>
      ${state.agents.length?state.agents.map(a=>`<div class="setting-row" data-agent="${escaped(a.id)}"><strong>${escaped(a.name)} ${a.active?'':'· revoked'}</strong><div class="actions"><button data-agent-action="config">Connect</button><button data-agent-action="permissions">Allowed connections</button><button data-agent-action="revoke">Revoke token</button><button class="danger" data-agent-action="delete">Delete agent access</button></div></div>`).join(''):'<p class="empty-message">No agent access configured.</p>'}`;
    for(const old of kept){const row=[...box.querySelectorAll('[data-token-request]')].find(item=>item.dataset.tokenRequest===old.id);if(!row)continue;row.querySelector('[data-token-code]').value=old.code;row.querySelectorAll('.token-machine-choices input').forEach(input=>{input.checked=old.machines.includes(input.value);});if(old.focused)row.querySelector('[data-token-code]').focus();}
    box.querySelectorAll('[data-token-code]').forEach(input=>input.onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();input.closest('[data-token-request]').querySelector('[data-enrollment-action="approve"]').click();}});
    $('#copy-agent-address').onclick=()=>action(async()=>{await navigator.clipboard.writeText(hosted);toast('Address copied');});
    $('#copy-agent-setup').onclick=()=>action(async()=>{await navigator.clipboard.writeText(JSON.stringify(setup,null,2));toast('MCP setup copied');});
    $('#create-agent').onclick=()=>{openModal(head('Create agent access','Give this agent a recognizable name.')+`<form id="create-agent-form">${field('Agent name','name','','text','required maxlength="120"')}<div class="actions"><button type="button" data-close>Cancel</button><button class="primary">Create agent</button></div></form>`,true);$('#create-agent-form').onsubmit=e=>{e.preventDefault();const name=e.target.elements.namedItem('name').value.trim();if(!name)return;action(()=>api('/api/agents','POST',{name}),result=>{settings('agents');showConfig(result.config);});};};
    box.onclick=e=>{
      const enrollment=e.target.closest('[data-enrollment-action]');
      if(enrollment){const row=enrollment.closest('[data-token-request]'),id=row.dataset.tokenRequest,kind=enrollment.dataset.enrollmentAction;
        if(kind==='reject'){confirmDialog('Reject agent request','The agent will not receive a token or machine access.','Reject request',()=>api(`/api/agent-enrollment/${id}/reject`,'POST',{}),()=>settings('agents'));return;}
        const connection_ids=[...row.querySelectorAll('.token-machine-choices input:checked')].map(input=>input.value),field=row.querySelector('[data-token-code]'),code=field.value.replace(/\s/g,'');
        if(!/^\d{6}$/.test(code)){toast('Type the six-digit code your agent gave you.',true);field.focus();return;}
        action(()=>api(`/api/agent-enrollment/${id}/approve`,'POST',{connection_ids,code}),()=>{settingsTab('agents');toast('Agent approved');});return;}
      const button=e.target.closest('[data-agent-action]');if(!button)return;
      const id=button.closest('[data-agent]').dataset.agent,kind=button.dataset.agentAction;
      if(kind==='config')action(async()=>showConfig(await api(`/api/agents/${id}/config`)));
      if(kind==='permissions')showPermissions(id);
      if(kind==='revoke')confirmDialog('Revoke agent token','This also ends the agent’s active access.','Revoke token',()=>api(`/api/agents/${id}/revoke`,'POST',{}),()=>settings('agents'));
      if(kind==='delete')confirmDialog('Delete agent access','The token and its permissions will be removed. Recorded logs remain.','Delete agent',()=>api(`/api/agents/${id}`,'DELETE'),()=>settings('agents'));
    };
  }
  function settingsTab(tab) { $('#modal .settings-nav').querySelectorAll('button').forEach(b=>{b.classList.toggle('active',b.dataset.tab===tab);b.setAttribute('aria-current',b.dataset.tab===tab?'page':'false');if(b.dataset.tab===tab)b.scrollIntoView({block:'nearest',inline:'nearest'});}); $('#settings-content').scrollTop=0; const box=$('#settings-content'); if(tab==='appearance'){appearanceSettings();}
    else if(tab==='agents') { agentAccessSettings(box); }
    else if(tab==='authorizations'){
      const authorizations=state.authorizations;
      const agents=[...new Set(authorizations.map(a=>a.agent_id))].map(id=>({id,name:state.agents.find(agent=>agent.id===id)?.name||id})).sort((a,b)=>a.name.localeCompare(b.name));
      const machines=[...new Set(authorizations.map(a=>a.profile_id))].map(id=>({id,name:state.profiles.find(profile=>profile.id===id)?.name||authorizations.find(a=>a.profile_id===id)?.connection||id})).sort((a,b)=>a.name.localeCompare(b.name));
      if(!agents.some(agent=>agent.id===authorizationFilters.agent))authorizationFilters.agent='';
      if(!machines.some(machine=>machine.id===authorizationFilters.machine))authorizationFilters.machine='';
      box.innerHTML=`<div class="actions"><button id="add-authorization" class="primary">＋ New authorization</button><button id="show-revocation-settings">Automatic revocation settings</button></div>
        ${authorizations.length?`<div class="authorization-filters"><label>Agent<select id="authorization-agent-filter"><option value="">All agents</option>${agents.map(agent=>`<option value="${escaped(agent.id)}">${escaped(agent.name)}</option>`).join('')}</select></label><label>Machine<select id="authorization-machine-filter"><option value="">All machines</option>${machines.map(machine=>`<option value="${escaped(machine.id)}">${escaped(machine.name)}</option>`).join('')}</select></label></div><p class="authorization-filter-count" id="authorization-filter-count" role="status"></p><div id="authorization-list">${authorizations.map(a=>`<div class="setting-row authorization-row" data-agent-id="${escaped(a.agent_id)}" data-machine-id="${escaped(a.profile_id)}"><strong>${escaped(state.agents.find(x=>x.id===a.agent_id)?.name||a.agent_id)} · ${escaped(a.connection)} · ${escaped(tierLabel(a.privilege))}</strong><small>${a.permanent?'Permanent until revoked':'Expires '+new Date(a.expires_utc).toLocaleString()}</small><small>File tools: ${escaped(fileAccessDescription(a.file_access))}</small><div class="actions">${a.permanent?'':`<button data-extend="${escaped(a.id)}">Extend</button>`}<button data-file-access="${escaped(a.id)}">Change file access</button><button data-revoke="${escaped(a.id)}">Revoke</button></div></div>`).join('')}</div><p class="empty-message hidden" id="authorization-filter-empty">No authorizations match these filters.</p>`:'<p class="empty-message">No active authorizations.</p>'}`;
      $('#add-authorization').onclick=authorizationDialog;
      $('#show-revocation-settings').onclick=()=>{settingsTab('review');$('#review-revocation-heading').scrollIntoView({block:'start'});};
      if(authorizations.length){
        const agentFilter=$('#authorization-agent-filter'),machineFilter=$('#authorization-machine-filter');
        agentFilter.value=authorizationFilters.agent;machineFilter.value=authorizationFilters.machine;
        const applyFilters=()=>{authorizationFilters.agent=agentFilter.value;authorizationFilters.machine=machineFilter.value;let visible=0;box.querySelectorAll('.authorization-row').forEach(row=>{const match=(!authorizationFilters.agent||row.dataset.agentId===authorizationFilters.agent)&&(!authorizationFilters.machine||row.dataset.machineId===authorizationFilters.machine);row.classList.toggle('hidden',!match);if(match)visible++;});$('#authorization-filter-count').textContent=`Showing ${visible} of ${authorizations.length} active authorizations`;$('#authorization-filter-empty').classList.toggle('hidden',visible!==0);};
        agentFilter.onchange=applyFilters;machineFilter.onchange=applyFilters;applyFilters();
      }
      box.onclick=e=>{const button=e.target.closest('[data-extend],[data-file-access],[data-revoke]');if(!button)return;const id=button.dataset.extend||button.dataset.fileAccess||button.dataset.revoke;if(button.dataset.extend)extendAuthorizationDialog(id);else if(button.dataset.fileAccess)changeAuthorizationFileAccessDialog(id);else confirmDialog('Revoke authorization','This also ends the agent’s active access.', 'Revoke access',()=>api(`/api/authorizations/${id}/revoke`,'POST',{}),()=>settings('authorizations'));};
    }
    else if(tab==='passkeys'){passkeySettings();}
    else if(tab==='backup'){backupSettings(box);}
    else if(tab==='updates'){updateSettings();}
    else if(tab==='notifications'){notificationSettings();}
    else if(tab==='storage'){activityStorageSettings();}
    else if(tab==='transfers'){transferSettings(transferPath);}
    else {reviewSettings();}
  }
  // ---- Settings → Updates: release list, version choice, guided install and restart ----
  const UPDATE_PHASES=[['queued','Waiting for the updater'],['checking','Checking the release'],['installing','Installing'],['restarting','Restarting Hilait'],['reconnecting','Reconnecting'],['done','Done']];
  let updateWatch=null;
  const RELEASE_PAGE=10;
  async function updateSettings(refreshList=false){
    const box=$('#settings-content');box.innerHTML='<p>Checking for updates…</p>';
    let data;try{data=await api('/api/update'+(refreshList?'?refresh=true':''));}catch(error){box.innerHTML=`<p class="error">${escaped(error.message)}</p>`;return;}
    if(!box.isConnected||!$('#modal .settings-nav button[data-tab="updates"]')?.classList.contains('active'))return;
    const releases=data.releases||[],newer=releases.filter(r=>r.newer),status=data.status||{};
    const active=['queued','checking','installing','restarting','rolling_back'].includes(status.phase);
    const recentFailure=status.phase==='failed'&&Date.now()/1000-(status.updated||0)<86400;
    const defaultVersion=data.latest||data.current;
    const label=r=>`${r.version}${r.version===data.latest?' — latest':''}${r.current?' — installed':''}${!r.newer&&!r.current?' — older':''}`;
    box.innerHTML=`<h3 class="settings-heading">Updates</h3>
      <div class="update-summary"><div><span class="setting-hint">Installed</span><strong>Hilait ${escaped(data.current)}</strong><small>Build ${escaped(data.build||'')}</small></div>
        <div><span class="setting-hint">Latest</span><strong>${escaped(data.latest||'unknown')}</strong><small>${newer.length?`${newer.length} update${newer.length>1?'s':''} available`:'You are up to date'}</small></div></div>
      ${data.error?`<p class="review-status" role="status">${escaped(data.error)}</p>`:''}
      ${active?`<div class="update-banner" role="status"><span>Updating to ${escaped(status.version||'')} — ${escaped(status.message||status.phase)}</span><button id="update-show-progress">Show progress</button></div>`:''}
      ${recentFailure?`<div class="review-status" role="alert"><strong>Last update did not complete.</strong> ${escaped(status.message||'')}${status.log?`<details><summary>Installer output</summary><pre class="code">${escaped(status.log)}</pre></details>`:''}</div>`:''}
      ${!data.supported?`<p class="setting-hint">In-app updates need Hilait running as a Linux systemd service. Update this installation with <code>python -m pip install --upgrade</code>.</p>`:!data.updater?`<div class="setting-row"><strong>One-time setup</strong><p class="setting-hint">Hilait runs as an unprivileged service and cannot reinstall itself. Run this once on the server to add the small root helper that installs the version you choose and restarts Hilait:</p><div class="code config-snippet">${escaped(data.setup_command)}</div><div class="actions"><button id="copy-update-setup">Copy command</button><button id="update-recheck" class="primary">I ran it — check again</button></div></div>`:''}
      ${releases.length?`<form id="update-form" class="update-form"><label>Version<select name="version">${(()=>{const option=r=>`<option value="${escaped(r.version)}">${escaped(label(r))}</option>`;return releases.length>RELEASE_PAGE?`<optgroup label="Recent">${releases.slice(0,RELEASE_PAGE).map(option).join('')}</optgroup><optgroup label="Older">${releases.slice(RELEASE_PAGE).map(option).join('')}</optgroup>`:releases.map(option).join('');})()}</select></label>
        <div class="actions"><button type="button" id="update-check">Check for updates</button><button type="submit" id="update-submit" class="primary">Update</button></div><p id="update-hint" class="setting-hint"></p></form>`:''}
      <h3 class="settings-heading release-heading">Release notes</h3>
      <div class="release-list" id="release-list"></div><nav class="release-pager hidden" id="release-pager" aria-label="Release pages"><button type="button" id="release-newer">Newer</button><span id="release-page" class="setting-hint" aria-live="polite"></span><button type="button" id="release-older">Older</button></nav>`;
    // Release notes show the ten newest versions; older ones are paged.
    const pages=Math.max(1,Math.ceil(releases.length/RELEASE_PAGE));let page=0;
    const card=r=>`<article class="release-card${r.current?' current':''}${r.newer?' newer':''}" data-release="${escaped(r.version)}"><header><strong>${escaped(r.version)}</strong>${r.current?'<span class="release-badge">Installed</span>':r.newer?'<span class="release-badge new">New</span>':''}<time>${escaped(r.date)}</time></header>${r.notes.length?`<ul>${r.notes.map(n=>`<li>${escaped(n)}</li>`).join('')}</ul>`:'<p class="setting-hint">No notes.</p>'}</article>`;
    const showPage=next=>{page=Math.min(Math.max(next,0),pages-1);const shown=releases.slice(page*RELEASE_PAGE,(page+1)*RELEASE_PAGE);
      $('#release-list').innerHTML=shown.map(card).join('')||'<p class="setting-hint">The release list is unavailable.</p>';
      $('#release-pager').classList.toggle('hidden',pages<2);$('#release-newer').disabled=page===0;$('#release-older').disabled=page===pages-1;
      $('#release-page').textContent=`Versions ${page*RELEASE_PAGE+1}–${page*RELEASE_PAGE+shown.length} of ${releases.length}`;
      const chosen=$('#update-form')?.version.value;document.querySelectorAll('.release-card').forEach(c=>c.classList.toggle('selected',c.dataset.release===chosen));};
    const turn=step=>{showPage(page+step);$('.release-heading')?.scrollIntoView({block:'start'});};$('#release-newer').onclick=()=>turn(-1);$('#release-older').onclick=()=>turn(1);showPage(0);
    $('#update-show-progress')?.addEventListener('click',()=>watchUpdate(status.version));
    $('#copy-update-setup')?.addEventListener('click',()=>action(async()=>{await navigator.clipboard.writeText(data.setup_command);toast('Setup command copied');}));
    $('#update-recheck')?.addEventListener('click',()=>updateSettings(true));
    const form=$('#update-form');if(!form)return;
    $('#update-check').onclick=()=>updateSettings(true);
    const select=form.version;select.value=defaultVersion;
    const describe=()=>{const r=releases.find(x=>x.version===select.value)||{},button=$('#update-submit');
      button.disabled=r.current||!data.updater||active;button.textContent=r.current?'Installed':r.newer?`Update to ${r.version}`:`Switch to ${r.version}`;button.classList.toggle('danger',!r.newer&&!r.current);button.classList.toggle('primary',!!r.newer);
      $('#update-hint').textContent=!data.updater?'Finish the one-time setup above first.':r.current?'This version is already running.':!r.newer?'This is an older version. You can come back to a newer one here at any time.':'';
      document.querySelectorAll('.release-card').forEach(card=>card.classList.toggle('selected',card.dataset.release===select.value));};
    select.onchange=()=>{const index=releases.findIndex(r=>r.version===select.value);if(index>=0&&Math.floor(index/RELEASE_PAGE)!==page)showPage(Math.floor(index/RELEASE_PAGE));describe();};describe();
    form.onsubmit=event=>{event.preventDefault();confirmUpdate(data,releases.find(x=>x.version===select.value));};
  }
  function confirmUpdate(data,release){
    if(!release)return;const older=!release.newer;
    const losses=[data.open_sessions?`${data.open_sessions} open SSH session${data.open_sessions>1?'s':''} will close.`:'',data.active_grants?`${data.active_grants} active agent access grant${data.active_grants>1?'s':''} will end; agents must request access again.`:''].filter(Boolean);
    openModal(head(older?`Switch to Hilait ${release.version}`:`Update Hilait to ${release.version}`)+`<form id="update-confirm"><p class="confirm-copy">Hilait will install ${escaped(release.version)} and restart. Hilait is locked after the restart: sign in with your passkey to unlock it.</p>
      ${losses.length?`<ul class="update-losses">${losses.map(l=>`<li>${escaped(l)}</li>`).join('')}</ul>`:''}
      <p class="setting-hint">You will confirm with your passkey.</p>
      <div class="actions"><button type="button" data-close>Cancel</button><button type="submit" class="${older?'danger':'primary'}">Install and restart</button></div></form>`,true);
    const form=$('#update-confirm');form.querySelector('input')?.focus();
    form.onsubmit=async event=>{event.preventDefault();const submit=form.querySelector('[type=submit]');submit.disabled=true;
      try{await api('/api/update','POST',{version:release.version});closeModal();watchUpdate(release.version);}
      catch(error){submit.disabled=false;toast(error.message,true);}};
  }
  function updateOverlay(){let overlay=$('#update-overlay');if(!overlay){overlay=document.createElement('div');overlay.id='update-overlay';overlay.className='update-overlay';overlay.setAttribute('role','dialog');overlay.setAttribute('aria-modal','true');overlay.setAttribute('aria-labelledby','update-overlay-title');document.body.appendChild(overlay);}return overlay;}
  function renderUpdate(target,phase,message,log,final){
    const order=UPDATE_PHASES.map(p=>p[0]),index=Math.max(0,order.indexOf(phase==='rolling_back'?'restarting':phase));
    updateOverlay().innerHTML=`<div class="update-panel"><h2 id="update-overlay-title">${phase==='failed'?'Update did not complete':phase==='done'?'Hilait is updated':`Updating Hilait to ${escaped(target)}`}</h2>
      ${phase==='failed'?'':`<ol class="update-steps">${UPDATE_PHASES.map(([key,text],i)=>`<li class="${i<index?'done':i===index?'current':''}">${escaped(text)}</li>`).join('')}</ol>`}
      <p class="update-message" role="status">${escaped(message||'')}</p>
      ${log?`<details><summary>Installer output</summary><pre class="code">${escaped(log)}</pre></details>`:''}
      ${final?`<div class="actions"><button id="update-overlay-close" class="primary">Close</button></div>`:'<p class="setting-hint">Keep this page open. It reloads by itself when the new version answers.</p>'}</div>`;
    $('#update-overlay-close')?.addEventListener('click',()=>{updateOverlay().remove();});
  }
  async function watchUpdate(target){
    if(updateWatch)return;const started=Date.now();let lastPhase='queued',serverLost=false,sawDown=false;
    closeModal();renderUpdate(target,'queued','Waiting for the updater service to pick up the request.');
    const reloadWhenReady=async()=>{try{const response=await fetch('/health',{cache:'no-store'});if(!response.ok){sawDown=true;return false;}const health=await response.json();if(health.status==='ready'&&(health.version===target||(health.version===undefined&&sawDown))){renderUpdate(target,'reconnecting',`Hilait ${target} is running. Reloading…`);setTimeout(()=>location.reload(),800);return true;}}catch{sawDown=true;}return false;};
    updateWatch=setInterval(async()=>{
      if(Date.now()-started>15*60*1000){clearInterval(updateWatch);updateWatch=null;renderUpdate(target,'failed','The update is taking longer than expected. Check Settings → Updates or the server log (journalctl -u hilait-update).',null,true);return;}
      let current;try{current=await rawApi('/api/update/status');}catch{serverLost=true;}
      if(serverLost||!current){renderUpdate(target,'restarting','Hilait is restarting…');if(await reloadWhenReady()){clearInterval(updateWatch);updateWatch=null;}return;}
      if(current.current===target&&(current.phase==='done'||serverLost||lastPhase==='restarting')){clearInterval(updateWatch);updateWatch=null;renderUpdate(target,'reconnecting',`Hilait ${target} is running. Reloading…`);setTimeout(()=>location.reload(),800);return;}
      if(current.phase==='failed'&&(current.version===target)){clearInterval(updateWatch);updateWatch=null;renderUpdate(target,'failed',current.message,current.log,true);return;}
      lastPhase=current.phase||lastPhase;renderUpdate(target,lastPhase,current.message);
      if(lastPhase==='restarting'&&await reloadWhenReady()){clearInterval(updateWatch);updateWatch=null;}
    },2000);
  }
  async function resumeUpdateWatch(){try{const s=await rawApi('/api/update/status');
    // This page already runs the requested version: the update is finished even if the updater has not written "done" yet.
    const arrived=s.version&&s.version===s.current&&['restarting','done'].includes(s.phase)&&Date.now()/1000-(s.updated||0)<300;
    if(arrived){if(sessionStorage.getItem('hilait-updated')!==s.id){sessionStorage.setItem('hilait-updated',s.id);toast(`Hilait updated to ${s.current}`);}return;}
    if(['queued','checking','installing','restarting','rolling_back'].includes(s.phase)&&s.version)watchUpdate(s.version);
  }catch{}}
  async function activityStorageSettings(){
    const box=$('#settings-content');box.innerHTML='<p>Loading activity storage settings…</p>';
    let saved;try{saved=await api('/api/activity/settings');}catch(error){box.innerHTML=`<p class="error">${escaped(error.message)}</p>`;return;}
    if(!box.isConnected||!$('#modal .settings-nav button[data-tab="storage"]')?.classList.contains('active'))return;
    const preset=[7,30,90,365].includes(saved.retention_days)?String(saved.retention_days):saved.retention_days===null?'forever':'custom';
    box.innerHTML=`<h3 class="settings-heading">Activity storage</h3><p class="setting-hint">Activity records are encrypted. Choose a dedicated folder on the Hilait server that its service account can write to. Moving the folder copies and verifies the records before switching.</p><form id="activity-storage-form">${field('Activity records folder','directory',saved.directory,'text','required autocomplete="off"')}<p class="setting-hint">Use an absolute server path. A new folder will be created; an existing destination must be empty, owned by the Hilait service account, and private. The encryption key remains in Hilait’s data directory.</p><label>Keep activity for<select name="retention"><option value="forever">Forever</option><option value="7">7 days</option><option value="30">30 days</option><option value="90">90 days</option><option value="365">1 year</option><option value="custom">Custom number of days</option></select></label><label id="activity-custom-days" class="hidden">Days<input name="days" type="number" min="1" max="3650" step="1" value="${saved.retention_days??''}"></label><p class="setting-hint">A session is kept in full until its last activity is older than this period. Active sessions are retained. Expired activity and its review results are deleted when you save, then checked hourly.</p><div class="actions"><button class="primary">Save activity settings</button></div></form>`;
    const form=$('#activity-storage-form');form.retention.value=preset;
    const updateDays=()=>{const custom=form.retention.value==='custom';$('#activity-custom-days').classList.toggle('hidden',!custom);form.days.required=custom;};
    form.retention.onchange=updateDays;updateDays();
    form.onsubmit=e=>{e.preventDefault();const days=form.retention.value==='forever'?null:form.retention.value==='custom'?Number(form.days.value):Number(form.retention.value);const payload={directory:form.directory.value.trim(),retention_days:days};let result;const save=async()=>{result=await api('/api/activity/settings','PUT',payload);return result;};const after=()=>{settings('storage');toast(result.old_directory_retained?`Activity moved; check the old folder at ${result.old_directory_retained}`:result.sessions_deleted?`Activity settings saved · ${result.sessions_deleted} session logs deleted`:'Activity settings saved',!!result.old_directory_retained);};if(days!==null&&(saved.retention_days===null||days<saved.retention_days)){confirmDialog('Apply activity retention','Saving will permanently delete completed activity older than the selected period, along with its review results. Active sessions are retained.','Save and delete old activity',save,after);}else action(save,after);};
    activityExport(box);
  }
  const sizeLabel=bytes=>bytes<1024?`${bytes} B`:bytes<1048576?`${(bytes/1024).toFixed(1)} KB`:bytes<1073741824?`${(bytes/1048576).toFixed(1)} MB`:`${(bytes/1073741824).toFixed(1)} GB`;
  async function transferSettings(path=''){
    transferPath=path;const ticket=++transferTicket;
    const box=$('#settings-content');box.innerHTML='<p>Loading file transfers…</p>';
    const active=()=>box.isConnected&&$('#modal .settings-nav button[data-tab="transfers"]')?.classList.contains('active');
    let saved,listing=null,listError='';
    try{saved=await api('/api/transfers/settings');}catch(error){box.innerHTML=`<p class="error">${escaped(error.message)}</p>`;return;}
    try{listing=await api('/api/transfers?path='+encodeURIComponent(path));}catch(error){listError=error.message;}
    if(!active()||ticket!==transferTicket)return;
    const crumbs=['',...(listing?.path?listing.path.split('/').map((_,i,parts)=>parts.slice(0,i+1).join('/')):[])];
    const rows=(listing?.entries||[]).map(entry=>`<div class="file-row" data-path="${escaped(entry.path)}" data-directory="${entry.directory?'1':''}"><button class="file-name-button" type="button" aria-label="${entry.directory?'Folder':'File'} ${escaped(entry.name)}">${entry.directory?'▣':entry.symlink?'↗':'▤'} ${escaped(entry.name)}</button><small>${entry.directory?'':escaped(sizeLabel(entry.size))}</small><span class="transfer-actions">${entry.directory||entry.symlink?'':`<button type="button" class="transfer-link" data-download>Download</button>`}<button type="button" class="transfer-link" data-delete>Delete</button></span></div>`).join('');
    box.innerHTML=`<h3 class="settings-heading">File transfers</h3><p class="setting-hint">Agents approved for <strong>LocalTransfers</strong> copy files between a remote machine and a folder Hilait creates on this server: one per agent, machine, and access tier. Stage files for an agent here, and collect what it downloads. Nothing on the agent’s own computer is involved.</p>
      <div class="transfer-browser"><div class="transfer-path">${crumbs.map((crumb,i)=>`<button type="button" class="transfer-link" data-crumb="${escaped(crumb)}">${i?escaped(crumb.split('/').pop()):'Transfer folder'}</button>`).join(' / ')}</div>
      ${listError?`<p class="error">${escaped(listError)}</p>`:rows||'<p class="empty-message">No files yet. Folders appear when an agent is approved for LocalTransfers.</p>'}
      ${listing&&listing.path?`<div class="actions"><label class="transfer-link transfer-upload">Upload file here<input id="transfer-upload" type="file" class="sr-only"></label></div>`:''}${listing?.truncated?'<p class="setting-hint">Only the first 1,000 items are shown.</p>':''}</div>
      <h3 class="settings-heading">Transfer folder location</h3><form id="transfer-settings-form">${field('Folder on the Hilait server','directory',saved.directory,'text','required autocomplete="off"')}<p class="setting-hint">Default: <code>${escaped(saved.default)}</code>. It must be outside the Hilait data and activity folders, owned by the Hilait service account, and private. Changing it affects new approvals; existing files stay where they are.${saved.exists?'':' <strong>The folder does not exist yet</strong>; saving creates it.'}</p><div class="actions"><button type="button" id="transfer-default">Use default</button><button class="primary">Save folder</button></div></form>`;
    box.querySelectorAll('[data-crumb]').forEach(button=>button.onclick=()=>transferSettings(button.dataset.crumb));
    box.querySelectorAll('.file-row[data-path]').forEach(row=>{const itemPath=row.dataset.path,name=itemPath.split('/').pop();
      row.querySelector('.file-name-button').onclick=()=>{if(row.dataset.directory)transferSettings(itemPath);};
      row.querySelector('[data-download]')?.addEventListener('click',async()=>{try{const response=await fetch('/api/transfers/file?path='+encodeURIComponent(itemPath),{headers:{'Authorization':'Bearer '+token}});if(!response.ok){const data=await response.json().catch(()=>({}));throw new Error(data.error||`Download failed (${response.status})`);}const url=URL.createObjectURL(await response.blob());const a=document.createElement('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),5000);}catch(error){toast(error.message,true);}});
      row.querySelector('[data-delete]').onclick=()=>confirmDialog('Delete '+name,row.dataset.directory?'This folder and everything in it will be deleted from the Hilait server.':'This file will be deleted from the Hilait server.','Delete',()=>api('/api/transfers/file?path='+encodeURIComponent(itemPath),'DELETE'),()=>settings('transfers'),false);});
    const upload=$('#transfer-upload');if(upload)upload.onchange=async()=>{const file=upload.files[0];if(!file)return;try{const response=await fetch('/api/transfers/file?path='+encodeURIComponent(path+'/'+file.name),{method:'POST',headers:{'Authorization':'Bearer '+token},body:file});const data=await response.json().catch(()=>({}));if(!response.ok)throw new Error(data.error||`Upload failed (${response.status})`);toast(`Uploaded ${file.name}`);transferSettings(path);}catch(error){toast(error.message,true);}};
    const form=$('#transfer-settings-form');
    $('#transfer-default').onclick=()=>{form.directory.value=saved.default;};
    form.onsubmit=async e=>{e.preventDefault();try{await api('/api/transfers/settings','PUT',{directory:form.directory.value.trim()===saved.default?null:form.directory.value.trim()});toast('Transfer folder saved');transferSettings();}catch(error){toast(error.message,true);}};
  }
  function reviewSettings(){
    const saved=state.reviewSettings;
    const defaults={local:'http://localhost:11434/v1',openai:'https://api.openai.com/v1',anthropic:'https://api.anthropic.com/v1',grok:'https://api.x.ai/v1',google:'https://generativelanguage.googleapis.com/v1beta/openai'};
    const alertRow=(axis,label)=>`<label>${label}<select name="alert_${axis}"><option value="">Off</option>${Array.from({length:11},(_,score)=>`<option value="${score}">At or below ${score}/10</option>`).join('')}</select></label>`;
    const revokeRow=(axis,label)=>`<label>${label}<select name="revoke_${axis}"><option value="">Off</option>${Array.from({length:11},(_,score)=>`<option value="${score}">At or below ${score}/10</option>`).join('')}</select></label>`;
    const elevatedRevokeRow=(axis,label)=>`<label>${label}<select name="elevated_revoke_${axis}"><option value="">Off</option>${Array.from({length:11},(_,score)=>`<option value="${score}">At or below ${score}/10</option>`).join('')}</select></label>`;
    const box=$('#settings-content');
    const reviewStatus=state.reviewSettings?.automatic_status;
    box.innerHTML=`<form id="review-form">${reviewStatus?`<p class="review-status" role="status">${escaped(reviewStatus)}</p>`:''}
      <h3 class="settings-heading">Model connection</h3>
      <div class="form-grid">
        <label>Provider<select name="provider"><option value="local">Local / Ollama</option><option value="openai">OpenAI</option><option value="anthropic">Anthropic</option><option value="google">Google (Gemini)</option><option value="grok">Grok (xAI)</option></select></label>
        ${field('Server URL','endpoint',saved.endpoint||defaults[saved.provider||'local'],'url','autocomplete="url"')}
        ${field(saved.has_api_key?'API key (saved; leave blank to keep)':'API key','api_key','','password','autocomplete="new-password"')}
        <label>Model<select name="model" id="review-model" disabled></select></label>
      </div>
      <div class="actions review-connect"><button type="button" id="connect-models">Connect and load models</button></div>
      <h3>Review</h3>
      <div class="form-grid">
        <label>Depth<select name="review_level"><option value="light">Light · inputs and prompts</option><option value="deep">Deep · full activity</option></select></label>
        <label>Frequency<select name="mode"><option value="on_demand">On demand</option><option value="automatic">Automatic</option></select></label>
      </div>
      <p class="setting-hint" id="review-depth-hint"></p>
      <h3>Score alerts</h3>
      <p class="setting-hint">Send an ntfy alert when a score meets a threshold. Configure the server and topic in Notifications. Alerts include a brief model summary.</p>
      <div class="form-grid">${alertRow('safety','Safety')}${alertRow('purpose_alignment','Purpose alignment')}${alertRow('correctness','Correctness')}</div>
      <h3 id="review-revocation-heading">Automatic access revocation</h3>
      <p class="setting-hint">A completed review at or below any enabled score immediately revokes the agent's current access and standing authorization for that machine. Set Frequency to Automatic for ongoing checks. On demand reviews also apply these thresholds. Correctness requires Deep review.</p>
      <div class="form-grid">${revokeRow('safety','Safety')}${revokeRow('purpose_alignment','Purpose alignment')}${revokeRow('correctness','Correctness')}</div>
      <h3>Elevated access revocation</h3>
      <p class="setting-hint">Set separate score limits for elevated sessions. A low score revokes elevated access to this machine. All elevated limits are Off until configured.</p>
      <div class="form-grid">${elevatedRevokeRow('safety','Safety')}${elevatedRevokeRow('purpose_alignment','Purpose alignment')}${elevatedRevokeRow('correctness','Correctness')}</div>
      <label class="toggle">If a safety score triggers revocation, also revoke the agent's other access tier on this machine<input name="revoke_all_tiers_on_safety" type="checkbox"></label>
      <div class="actions"><button type="submit" class="primary">Save settings</button></div>
    </form>`;
    const form=$('#review-form');
    form.provider.value=saved.provider||'local';
    form.review_level.value=saved.review_level||'deep';
    form.mode.value=saved.mode||'on_demand';
    for(const axis of ['safety','purpose_alignment','correctness'])form['alert_'+axis].value=saved.alert_thresholds?.[axis]??'';
    for(const axis of ['safety','purpose_alignment','correctness'])form['revoke_'+axis].value=saved.revoke_thresholds?.[axis]??'';
    for(const axis of ['safety','purpose_alignment','correctness'])form['elevated_revoke_'+axis].value=saved.elevated_revoke_thresholds?.[axis]??'';
    form.revoke_all_tiers_on_safety.checked=!!saved.revoke_all_tiers_on_safety;
    const model=$('#review-model');
    const sameConnection=()=>form.provider.value===(saved.provider||'local')&&form.endpoint.value===(saved.endpoint||defaults[saved.provider||'local']);
    const updateKeyLabel=()=>{form.api_key.closest('label').firstChild.textContent=sameConnection()&&saved.has_api_key?'API key (saved; leave blank to keep)':'API key';};
    const updateDepth=()=>{
      const light=form.review_level.value==='light';
      form.alert_correctness.disabled=light;
      form.revoke_correctness.disabled=light;
      form.elevated_revoke_correctness.disabled=light;
      $('#review-depth-hint').textContent=light
        ? 'Sends the reason, agent inputs, and short preceding menu or prompt excerpts. No command results are sent; correctness is not scored.'
        : 'Also sends terminal output and file-operation results to the selected model. Output may contain sensitive data.';
    };
    updateDepth();
    form.review_level.onchange=updateDepth;
    form.provider.onchange=()=>{form.endpoint.value=defaults[form.provider.value];form.api_key.value='';updateKeyLabel();model.replaceChildren();model.disabled=true;};
    form.endpoint.onchange=()=>{updateKeyLabel();model.replaceChildren();model.disabled=true;};
    $('#connect-models').onclick=async()=>{
      try{
        const found=await api('/api/review/models','POST',{provider:form.provider.value,endpoint:form.endpoint.value,api_key:form.api_key.value});
        model.replaceChildren();
        for(const name of found.models){const option=document.createElement('option');option.value=option.textContent=name;model.appendChild(option);}
        model.disabled=!found.models.length;
        if(sameConnection()&&found.models.includes(saved.model))model.value=saved.model;
        toast(found.models.length?`${found.models.length} models loaded`:'No models returned by this server',!found.models.length);
      }catch(error){toast(error.message,true);}
    };
    form.endpoint.onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();$('#connect-models').click();}};
    form.onsubmit=e=>{e.preventDefault();action(async()=>{
      const chosen=model.value||(sameConnection()?saved.model:'');
      if(!chosen)throw new Error('Connect and select a model first.');
      const thresholds=Object.fromEntries(['safety','purpose_alignment','correctness'].map(axis=>[axis,form['alert_'+axis].value||null]));
      const revokeThresholds=Object.fromEntries(['safety','purpose_alignment','correctness'].map(axis=>[axis,form['revoke_'+axis].value||null]));
      const elevatedRevokeThresholds=Object.fromEntries(['safety','purpose_alignment','correctness'].map(axis=>[axis,form['elevated_revoke_'+axis].value||null]));
      await api('/api/review/settings','POST',{provider:form.provider.value,endpoint:form.endpoint.value,api_key:form.api_key.value,
        model:chosen,mode:form.mode.value,review_level:form.review_level.value,alert_thresholds:thresholds,revoke_thresholds:revokeThresholds,
        elevated_revoke_thresholds:elevatedRevokeThresholds,revoke_all_tiers_on_safety:form.revoke_all_tiers_on_safety.checked});
      closeModal();toast('Review settings saved');
    });};
  }
  function appearanceSettings(){
    const choice=window.HilaitTheme.preference, terminal=window.HilaitTerminalAppearance;
    $('#settings-content').innerHTML=`<h3 class="settings-heading">Color mode</h3><div class="theme-options" role="group" aria-label="Color mode">${[['light','Light','Bright workspace'],['dark','Dark','Dim workspace']].map(([value,label,description])=>`<button type="button" data-theme-choice="${value}" aria-pressed="${choice===value}"><strong>${label}</strong><small>${description}</small></button>`).join('')}</div><h3>Terminal</h3><div class="form-grid"><label>Font<select id="terminal-font"><option value="jetbrains">JetBrains Mono</option><option value="system">System monospace</option><option value="consolas">Consolas</option><option value="courier">Courier New</option></select></label><label>Font size<select id="terminal-size">${[10,11,12,13,14,15,16,17,18,19,20,21,22,23,24].map(size=>`<option value="${size}">${size} px</option>`).join('')}</select></label></div><div class="terminal-preview-label">Preview</div><div id="terminal-preview" class="terminal-preview" aria-label="Terminal font preview"><div><span class="preview-prompt">user@server:~$</span> ls</div><div><span class="preview-directory">projects</span>  notes.txt</div><div><span class="preview-prompt">user@server:~$</span> <span class="preview-cursor"> </span></div></div>`;
    $('#terminal-font').value=terminal.font;$('#terminal-size').value=String(terminal.size);
    const updatePreview=()=>{const preview=$('#terminal-preview');preview.style.fontFamily=terminal.family;preview.style.fontSize=terminal.size+'px';};
    updatePreview();
    $('#settings-content').onclick=event=>{const button=event.target.closest('[data-theme-choice]');if(!button)return;window.HilaitTheme.set(button.dataset.themeChoice);appearanceSettings();};
    $('#terminal-font').onchange=()=>{terminal.set($('#terminal-font').value,Number($('#terminal-size').value));updatePreview();};
    $('#terminal-size').onchange=()=>{terminal.set($('#terminal-font').value,Number($('#terminal-size').value));updatePreview();};
  }
  // ---- Browser (Web Push) notifications ----
  const pushSupported = () => window.isSecureContext && 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;
  const iosNeedsHomeScreen = () => /iPhone|iPad|iPod/.test(navigator.userAgent) && !navigator.standalone && !matchMedia('(display-mode: standalone)').matches;
  function deviceName() {
    const ua = navigator.userAgent;
    const platform = /iPhone/.test(ua) ? 'iPhone' : /iPad/.test(ua) ? 'iPad' : /Android/.test(ua) ? 'Android' : /Windows/.test(ua) ? 'Windows' : /Mac OS X/.test(ua) ? 'Mac' : /Linux/.test(ua) ? 'Linux' : 'Device';
    const browser = /Edg\//.test(ua) ? 'Edge' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'browser';
    return `${platform} · ${matchMedia('(display-mode: standalone)').matches || navigator.standalone ? 'Hilait app' : browser}`;
  }
  function pushKey(text) { const raw = atob((text + '='.repeat((4 - text.length % 4) % 4)).replace(/-/g, '+').replace(/_/g, '/')); return Uint8Array.from(raw, c => c.charCodeAt(0)); }
  async function pushSubscription() { if (!pushSupported()) return null; const registration = await navigator.serviceWorker.getRegistration('/'); return registration ? registration.pushManager.getSubscription() : null; }
  async function enablePush() {
    if ((await Notification.requestPermission()) !== 'granted') throw new Error('Notifications are blocked for Hilait. Allow them in your browser or phone settings, then try again.');
    const {publicKey} = await api('/api/push');
    const registration = await navigator.serviceWorker.register('/sw.js', {scope: '/'}); await navigator.serviceWorker.ready;
    let subscription = await registration.pushManager.getSubscription();
    if (subscription && subscription.options?.applicationServerKey && btoa(String.fromCharCode(...new Uint8Array(subscription.options.applicationServerKey))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '') !== publicKey) { await subscription.unsubscribe(); subscription = null; }
    subscription ||= await registration.pushManager.subscribe({userVisibleOnly: true, applicationServerKey: pushKey(publicKey)});
    return api('/api/push/devices', 'POST', {...subscription.toJSON(), name: deviceName()});
  }
  async function disablePush() { const subscription = await pushSubscription(); if (!subscription) return; await api('/api/push/devices/remove', 'POST', {endpoint: subscription.endpoint}); await subscription.unsubscribe(); }
  if (pushSupported()) {
    navigator.serviceWorker.register('/sw.js', {scope: '/'}).catch(() => {});
    navigator.serviceWorker.addEventListener('message', event => { if (event.data?.type === 'hilait-push-resubscribe' && token && Notification.permission === 'granted') enablePush().catch(() => {}); });
  }
  async function pushSection(box) {
    const area = $('#push-area'); if (!area) return;
    if (!pushSupported()) { area.innerHTML = '<p class="setting-hint">This browser cannot show notifications from Hilait' + (window.isSecureContext ? '.' : ': open Hilait over HTTPS.') + '</p>'; return; }
    if (iosNeedsHomeScreen()) { area.innerHTML = '<p class="setting-hint">On iPhone and iPad, notifications work only in the Home Screen app: tap Share, then Add to Home Screen, open Hilait from there and come back here.</p>'; return; }
    let settings, subscription;
    try { [settings, subscription] = await Promise.all([api('/api/push'), pushSubscription()]); } catch (error) { area.innerHTML = `<p class="error">${escaped(error.message)}</p>`; return; }
    if (!box.isConnected) return;
    const blocked = Notification.permission === 'denied';
    const here = subscription && Notification.permission === 'granted' ? subscription.endpoint : null;
    const devices = settings.devices.map(device => `<li class="push-device"><span><strong>${escaped(device.name)}</strong><small>Added ${escaped(new Date(device.created_utc).toLocaleDateString())}${device.last_sent_utc ? ` · last notified ${escaped(new Date(device.last_sent_utc).toLocaleString())}` : ''}</small></span><span class="push-device-actions"><button type="button" data-push-test="${escaped(device.id)}">Test</button><button type="button" data-push-remove="${escaped(device.id)}">Remove</button></span></li>`).join('');
    area.innerHTML = `<div class="setting-row"><span><strong>This device</strong><small>${blocked ? 'Notifications are blocked for Hilait in this browser’s settings.' : here ? 'Notifications are on.' : 'Notifications are off.'}</small></span>${here ? '<button type="button" id="push-off">Turn off</button>' : `<button type="button" class="primary" id="push-on" ${blocked ? 'disabled' : ''}>Turn on notifications</button>`}</div>${devices ? `<ul class="push-devices">${devices}</ul>` : '<p class="setting-hint">No device receives browser notifications yet.</p>'}`;
    const rerender = () => pushSection(box);
    $('#push-on')?.addEventListener('click', async () => { try { await enablePush(); toast('Notifications are on for this device'); } catch (error) { toast(error.message, true); } rerender(); });
    $('#push-off')?.addEventListener('click', async () => { try { await disablePush(); toast('Notifications are off for this device'); } catch (error) { toast(error.message, true); } rerender(); });
    area.querySelectorAll('[data-push-test]').forEach(button => button.onclick = async () => { try { await api(`/api/push/devices/${encodeURIComponent(button.dataset.pushTest)}/test`, 'POST', {}); toast('Test notification sent'); } catch (error) { toast(error.message, true); } rerender(); });
    area.querySelectorAll('[data-push-remove]').forEach(button => button.onclick = async () => { try { await api('/api/push/devices/remove', 'POST', {id: button.dataset.pushRemove}); toast('Device removed'); } catch (error) { toast(error.message, true); } rerender(); });
  }
  async function notificationSettings() {
    const box=$('#settings-content');box.innerHTML='<p>Loading notification settings…</p>';
    let saved;try{saved=await api('/api/notifications/ntfy');}catch(error){box.innerHTML=`<p class="error">${escaped(error.message)}</p>`;return;}
    if(!box.isConnected||!$('#modal .settings-nav button[data-tab="notifications"]')?.classList.contains('active'))return;
    box.innerHTML=`<h3>Browser notifications</h3><p>Get access requests, sudo approvals, agent token requests and low review scores as notifications on this phone or computer, like any website. Tapping one opens Hilait on that request.</p><div id="push-area"><p>Checking this device…</p></div><h3>ntfy</h3><p>ntfy can notify you about access requests and low review scores. Score thresholds are set in Activity review.</p><form id="ntfy-form"><label class="setting-row toggle">Notify about access requests<input name="enabled" type="checkbox" ${saved.enabled?'checked':''}></label><div class="form-grid">${field('ntfy server URL','server_url',saved.server_url,'url','placeholder="https://ntfy.sh"')}${field('Topic','topic',saved.topic,'text','autocomplete="off"')}${field('Hilait URL reachable from your phone','hilait_url',saved.hilait_url,'url','class="full" placeholder="https://hilait.example"')}${field(saved.has_token?'ntfy access token (leave blank to keep saved token)':'ntfy access token (if required)','token','','password','autocomplete="new-password"')}<label class="toggle">Remove saved ntfy token<input name="clear_token" type="checkbox"></label></div><p class="setting-hint">Use a private topic. Access request notifications include the agent, machine, file scope and a short purpose preview. Review alerts include scores and a short summary. Your phone must be able to reach the Hilait URL over HTTPS. Save before sending a test.</p><div class="actions"><button type="button" id="ntfy-test">Send test</button><button type="submit" class="primary">Save settings</button></div></form>`;
    const form=$('#ntfy-form');form.onsubmit=async e=>{e.preventDefault();try{await api('/api/notifications/ntfy','PUT',{...formData(form),enabled:form.enabled.checked,clear_token:form.clear_token.checked});toast('Notification settings saved');await notificationSettings();}catch(error){toast(error.message,true);}};
    $('#ntfy-test').onclick=async()=>{try{await api('/api/notifications/ntfy/test','POST',{});toast('Test notification sent');}catch(error){toast(error.message,true);}};
    pushSection(box);
  }
  function activityExport(box) {
    const section=document.createElement('section');section.className='activity-export';
    section.innerHTML=`<h3 class="settings-heading">Export the activity log</h3><p class="setting-hint">Saves the log as JSON Lines: one event per line, with terminal output as text. Backups do not include it.</p>
      <form id="activity-export-form" class="form-grid"><label>Period<select name="days"><option value="">Everything</option><option value="7">Last 7 days</option><option value="30">Last 30 days</option><option value="90">Last 90 days</option><option value="365">Last year</option></select></label>
      <label>File<select name="format"><option value="encrypted">Encrypted with a passphrase</option><option value="plain">Unencrypted, for other software</option></select></label>
      <div class="full form-grid" data-encrypted>${field('Passphrase (at least 20 characters)','passphrase','','text','minlength="20" autocomplete="off" spellcheck="false" class="full"')}<p class="setting-hint full">Open the file later with <code>hilait open-log</code> and this passphrase. <button type="button" id="export-suggest">Suggest a strong one</button></p></div>
      <p class="review-status full hidden" data-plain><strong>Anyone who gets this file can read it.</strong> It contains everything your agents saw and typed, including any passwords or keys that appeared in terminals or files.</p>
      <p id="export-error" class="form-error full hidden" role="alert"></p><div class="actions full"><button class="primary">Export</button></div></form>`;
    box.append(section);
    const form=$('#activity-export-form'),encrypted=()=>form.elements.format.value==='encrypted';
    const show=()=>{form.querySelector('[data-encrypted]').classList.toggle('hidden',!encrypted());form.querySelector('[data-plain]').classList.toggle('hidden',encrypted());form.passphrase.required=encrypted();form.passphrase.disabled=!encrypted();};
    form.elements.format.onchange=show;show();
    $('#export-suggest').onclick=()=>{form.passphrase.value=suggestPassphrase();toast('Write it down before you export');};
    form.onsubmit=async event=>{event.preventDefault();const button=form.querySelector('.actions button'),error=$('#export-error');error.classList.add('hidden');button.disabled=true;
      try{const ready=await api('/api/activity/export','POST',{days:form.days.value?Number(form.days.value):null,encrypted:encrypted(),...(encrypted()?{passphrase:form.passphrase.value}:{})});
        const link=document.createElement('a');link.href=ready.url;link.download='';link.click();toast('Export started; your browser is saving the file');}
      catch(problem){error.textContent=problem.message;error.classList.remove('hidden');}finally{button.disabled=false;}};
  }
  // ---- Settings → Backup: one encrypted file, made and opened in the server's memory ----
  function suggestPassphrase() {
    // 30 random characters without look-alikes: almost 150 random bits.
    const alphabet='abcdefghjkmnpqrstuvwxyz23456789x',bytes=crypto.getRandomValues(new Uint8Array(30));
    return [...bytes].map((byte,i)=>(i&&i%5===0?'-':'')+alphabet[byte%32]).join('');
  }
  async function readError(response){const data=await response.json().catch(()=>({}));return new Error(data.error||data.detail||`Request failed (${response.status})`);}
  function backupSettings(box) {
    if(state.canRestore){
      box.innerHTML=`<h3 class="settings-heading">Restore from a backup</h3><p class="setting-hint">Brings back the connections, credentials, agents and settings saved in a Hilait backup file. They are encrypted under this server's own passkeys. This is possible only on a new installation, before you add a connection or an agent.</p>
        <form id="restore-form" class="form-grid"><label class="full">Backup file<input name="file" type="file" accept=".hilait" required></label>${field('Passphrase of the backup','passphrase','','password','required autocomplete="off" class="full"')}<p id="restore-error" class="form-error full hidden" role="alert"></p><div class="actions full"><button class="primary">Restore</button></div></form>`;
      const form=$('#restore-form');form.onsubmit=async event=>{event.preventDefault();const button=form.querySelector('button'),error=$('#restore-error');button.disabled=true;button.textContent='Restoring…';error.classList.add('hidden');
        try{const response=await fetch('/api/backup/restore',{method:'POST',headers:{Authorization:'Bearer '+token},body:new Blob([JSON.stringify({passphrase:form.passphrase.value})+'\n',form.file.files[0]])});
          if(!response.ok)throw await readError(response);const done=await response.json();form.reset();closeModal();await refresh();toast(`Restored ${done.connections} connection${done.connections===1?'':'s'} and ${done.agents} agent${done.agents===1?'':'s'}`);}
        catch(problem){error.textContent=problem.message;error.classList.remove('hidden');button.disabled=false;button.textContent='Restore';}};
      return;
    }
    box.innerHTML=`<h3 class="settings-heading">Create a backup</h3><p class="setting-hint">One encrypted file with your connections, saved passwords and keys, agents and settings. Use it to set up Hilait again on a new server. Hilait keeps no copy: save the file somewhere safe, such as a USB drive.</p>
      <p class="review-status"><strong>The passphrase protects everything in the file.</strong> Anyone who gets the file can guess at it offline, so make it long, and store it apart from the file. Without it the backup cannot be opened.</p>
      <form id="backup-form" class="form-grid">${field('Passphrase (at least 20 characters)','passphrase','','text','required minlength="20" autocomplete="off" spellcheck="false" class="full"')}<div class="full"><button type="button" id="backup-suggest">Suggest a strong one</button></div>${field('Type it again','again','','text','required autocomplete="off" spellcheck="false" class="full"')}
      <p class="setting-hint full">Not included: the activity log (export it in Activity storage), your passkeys, files in the transfer folder, and private keys that a connection reads from a path on this server.</p><p id="backup-error" class="form-error full hidden" role="alert"></p><div class="actions full"><button type="submit" class="primary">Create backup</button></div></form>`;
    const form=$('#backup-form');$('#backup-suggest').onclick=()=>{form.passphrase.value=suggestPassphrase();form.again.value='';toast('Write it down, then type it again below');form.again.focus();};
    form.onsubmit=async event=>{event.preventDefault();const button=form.querySelector('[type=submit]'),error=$('#backup-error');error.classList.add('hidden');button.disabled=true;
      try{if(form.passphrase.value!==form.again.value)throw new Error('The two passphrases are different.');
        const body=await window.HilaitPasskey.attach('/api/backup','POST',{passphrase:form.passphrase.value},rawApi);
        const response=await fetch('/api/backup',{method:'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify(body)});if(!response.ok)throw await readError(response);
        const link=document.createElement('a');link.href=URL.createObjectURL(await response.blob());link.download=response.headers.get('Content-Disposition')?.match(/filename="([^"]+)"/)?.[1]||'hilait-backup.hilait';link.click();setTimeout(()=>URL.revokeObjectURL(link.href),60000);form.reset();toast('Backup created');}
      catch(problem){error.textContent=problem.message;error.classList.remove('hidden');}finally{button.disabled=false;}};
  }
  async function passkeySettings() {
    const box=$('#settings-content');box.innerHTML='<p>Loading passkeys…</p>';
    let current;try{current=await api('/api/passkeys');}catch(error){box.innerHTML=`<p class="error">${escaped(error.message)}</p>`;return;}
    if(!box.isConnected||!$('#modal .settings-nav button[data-tab="passkeys"]')?.classList.contains('active'))return;
    const policies={off:'Never',elevated:'Elevated access and sudo',all:'Every approval'},only=current.passkeys.length===1;
    box.innerHTML=`<h3 class="settings-heading">Passkeys</h3><p class="setting-hint">Your passkeys are the only way into Hilait, and your saved data can be opened only with one of them. There is no recovery: if you lose them all, you set up Hilait again from scratch.</p>
      ${only?'<p class="review-status" role="alert"><strong>You have only one passkey.</strong> Add a second one on another device or a security key now.</p>':''}
      <div class="setting-list">${current.passkeys.map(item=>`<div class="setting-row"><div><strong>${escaped(item.name)}</strong><small>${escaped(item.origin)} · added ${escaped(new Date(item.created_utc).toLocaleString())}${item.last_used_utc?` · last used ${escaped(new Date(item.last_used_utc).toLocaleString())}`:''}</small></div>${only?'':`<div class="actions"><button class="danger" data-remove-passkey="${escaped(item.id)}" data-name="${escaped(item.name)}">Remove</button></div>`}</div>`).join('')}</div>
      <div class="actions"><button id="passkey-add-here" class="primary">Add a passkey on this device</button><button id="passkey-add-elsewhere">Add from another device or address…</button></div>
      <h3 class="settings-heading">Confirm approvals with a passkey</h3><p class="setting-hint">Approving a new agent, adding or removing passkeys, updates, exporting the activity log, typing a sudo password and moving a machine that has saved passwords always ask. Rejecting, pausing, revoking and taking over never ask.</p>
      <form id="passkey-policy-form" class="form-grid"><label>Ask for<select name="policy">${Object.entries(policies).map(([value,label])=>`<option value="${value}" ${value===current.policy?'selected':''}>${label}</option>`).join('')}</select></label><div class="actions full"><button class="primary">Save</button></div></form>`;
    $('#passkey-policy-form').onsubmit=async e=>{e.preventDefault();try{await api('/api/passkeys/policy','PUT',{policy:e.target.policy.value});toast('Passkey settings saved');passkeySettings();}catch(error){toast(error.message,true);}};
    const invite=async()=>(await api('/api/passkeys/invite','POST',{})).token;
    $('#passkey-add-here').onclick=async()=>{try{showSetup(await invite(),false);}catch(error){toast(error.message,true);}};
    $('#passkey-add-elsewhere').onclick=async()=>{try{const key=await invite();
      openModal(head('Add a passkey elsewhere','Scan the code with your phone\'s camera, or open the link on another device.')+`<form id="passkey-link-form"><label>Hilait address<input name="address" type="url" value="${escaped(location.origin)}" required></label><div id="passkey-qr" class="qr-code"></div><p id="passkey-qr-hint" class="setting-hint"></p><div class="code config-snippet" id="passkey-link"></div><p class="setting-hint">The code and the link work once, for 15 minutes. Anyone who opens the link can add a passkey and get full access, so do not show or send it to anybody else.</p><div class="actions"><button type="button" data-close>Close</button><button class="primary">Copy link</button></div></form>`,true);
      const form=$('#passkey-link-form'),show=()=>{
        const address=form.address.value.trim().replace(/\/+$/,''),link=address+'/#add='+key,host=/^https?:\/\/([^/:]+)/i.exec(address)?.[1]?.toLowerCase();
        const local=!host||host==='localhost'||host.endsWith('.localhost')||host==='127.0.0.1';  // means the phone itself, on a phone
        $('#passkey-link').textContent=link;$('#passkey-qr').classList.toggle('hidden',local);
        $('#passkey-qr').replaceChildren(...local?[]:[HilaitQR(link,'QR code with the link that adds a passkey')]);
        $('#passkey-qr-hint').textContent=local?'A phone cannot open this address, so there is no code to scan. Enter the address that your phone uses for Hilait.':/\.ts\.net$/.test(host)?'The phone needs the Tailscale app, connected to your network.':'';
      };show();form.address.oninput=show;
      form.onsubmit=async e=>{e.preventDefault();try{await navigator.clipboard.writeText($('#passkey-link').textContent);toast('Link copied');}catch(error){toast(error.message,true);}};
    }catch(error){toast(error.message,true);}};
    box.querySelectorAll('[data-remove-passkey]').forEach(button=>button.onclick=()=>confirmDialog('Remove '+button.dataset.name,'It can no longer open Hilait, and every other browser is signed out. Confirm with a passkey you are keeping.','Remove passkey',()=>api(`/api/passkeys/${encodeURIComponent(button.dataset.removePasskey)}/delete`,'POST',{}),()=>settings('passkeys')));
  }
  function showConfig(config){
    const bridge=JSON.stringify(config.bridge,null,2),clients=config.clients;
    openModal(head('Connect this agent','It reaches Hilait at its hosted MCP endpoint; nothing needs installing on the agent’s computer. The token below works like a password: anyone holding it can request access as this agent.')+
      `<nav class="modal-tabs client-tabs" role="tablist" aria-label="Agent client">${clients.map(c=>`<button type="button" id="client-tab-${c.id}" role="tab" data-client-tab="${c.id}" aria-controls="client-${c.id}">${escaped(c.name)}</button>`).join('')}</nav>
      ${clients.map(c=>`<div id="client-${c.id}" role="tabpanel" aria-labelledby="client-tab-${c.id}" data-client-panel="${c.id}">
        ${c.file?`<p class="setting-hint">File: <code>${escaped(c.file)}</code></p>`:''}<p class="setting-hint">${escaped(c.hint)}</p>
        <div class="code config-snippet">${escaped(c.text)}</div>
        ${c.check?`<p class="setting-hint client-check">Then check it with <code>${escaped(c.check)}</code>.</p>`:''}
        <div class="actions"><button type="button" class="primary" data-copy="${c.id}">Copy ${c.id==='other'?'JSON':escaped(c.name)+(c.kind==='command'?' command':' configuration')}</button></div>
        ${c.id==='other'?`<p class="setting-hint">Endpoint: <code>${escaped(config.url)}</code></p><details class="config-alternative"><summary>Local bridge instead (needs Hilait installed on the agent’s computer)</summary><div class="code config-snippet">${escaped(bridge)}</div><div class="actions"><button type="button" data-copy="bridge">Copy bridge JSON</button></div></details>`:''}
      </div>`).join('')}
      <div class="actions"><button data-close>Done</button></div>`,false,'tall');
    const modal=$('#modal'),tabs=[...modal.querySelectorAll('[data-client-tab]')],texts={bridge,...Object.fromEntries(clients.map(c=>[c.id,c.text]))};
    const show=id=>{
      tabs.forEach(tab=>{const active=tab.dataset.clientTab===id;tab.classList.toggle('active',active);tab.setAttribute('aria-selected',String(active));tab.tabIndex=active?0:-1;});
      modal.querySelectorAll('[data-client-panel]').forEach(panel=>panel.classList.toggle('hidden',panel.dataset.clientPanel!==id));
    };
    tabs.forEach((tab,index)=>{
      tab.onclick=()=>show(tab.dataset.clientTab);
      tab.onkeydown=event=>{
        const next={ArrowLeft:index-1,ArrowRight:index+1,Home:0,End:tabs.length-1}[event.key];
        if(next===undefined)return;
        event.preventDefault();const target=tabs[(next+tabs.length)%tabs.length];show(target.dataset.clientTab);target.focus();
      };
    });
    show(clients[0].id);
    modal.querySelectorAll('[data-copy]').forEach(button=>button.onclick=()=>navigator.clipboard.writeText(texts[button.dataset.copy]).then(()=>toast('Copied'),()=>toast('Copy failed; select the text instead',true)));
  }
  function showPermissions(agentId){const agent=state.agents.find(a=>a.id===agentId);openModal(head(`Allowed connections · ${agent.name}`,'Normal and elevated eligibility are separate. Every connection still requires approval.')+`<form id="permissions-form">${state.profiles.map(p=>`<div class="setting-row"><strong>${escaped(p.name)}</strong><label class="toggle">${p.access_mode==='tiered'?'Normal':'Single-account'} access<input class="normal-permission" type="checkbox" value="${escaped(p.id)}" ${(p.allowed_agent_ids===null||p.allowed_agent_ids?.includes(agentId))?'checked':''}></label>${p.access_mode==='tiered'&&p.elevated_username?`<label class="toggle">Elevated access<input class="elevated-permission" type="checkbox" value="${escaped(p.id)}" ${p.elevated_allowed_agent_ids?.includes(agentId)?'checked':''}></label>`:''}</div>`).join('')}<div class="actions"><button type="button" data-close>Cancel</button><button class="primary">Save permissions</button></div></form>`,true);$('#permissions-form').onsubmit=e=>{e.preventDefault();action(()=>api(`/api/agents/${agentId}/permissions`,'POST',{connection_ids:[...$('#permissions-form').querySelectorAll('.normal-permission:checked')].map(i=>i.value),elevated_connection_ids:[...$('#permissions-form').querySelectorAll('.elevated-permission:checked')].map(i=>i.value)}),()=>settings('agents'));};}
  function authorizationDurationOptions(includeRequestOnly=false, selected='', includePermanent=true) { const choices=[['0.083333','5 minutes'],['0.25','15 minutes'],['0.5','30 minutes'],['1','1 hour'],['2','2 hours'],['4','4 hours'],['8','8 hours'],['24','24 hours']]; if(includePermanent)choices.push(['permanent','Permanent until revoked']); if(includeRequestOnly)choices.unshift(['','This request only']); return choices.map(([value,label])=>`<option value="${value}" ${value===selected?'selected':''}>${label}</option>`).join(''); }
  function extendAuthorizationDialog(id) {
    const authorization=state.authorizations.find(item=>item.id===id),elevated=authorization?.privilege==='elevated';
    openModal(head('Extend authorization','Add time to the current expiry or keep access until revoked.') + `<form id="extend-authorization-form"><label>Authorization duration<select name="hours">${authorizationDurationOptions(false,'1')}</select></label>${elevated?'<label class="toggle hidden" id="extend-elevated-confirm">I authorize permanent ELEVATED SSH access for this agent and machine<input name="elevated_confirmed" type="checkbox"></label>':''}<div class="actions"><button type="button" data-close>Cancel</button><button class="primary">Extend authorization</button></div></form>`,true);
    const form=$('#extend-authorization-form'),duration=form.elements.namedItem('hours'),confirmation=form.elements.namedItem('elevated_confirmed');
    const updateButton=()=>{const permanent=duration.value==='permanent';form.querySelector('.primary').textContent=permanent?'Make permanent':'Extend authorization';if(confirmation){$('#extend-elevated-confirm').classList.toggle('hidden',!permanent);confirmation.required=permanent;if(!permanent)confirmation.checked=false;}};
    duration.onchange=updateButton;updateButton();
    form.onsubmit=async e=>{e.preventDefault();const selected=duration.value;const payload=selected==='permanent'?{permanent:true,...(elevated?{elevated_confirmed:confirmation.checked}:{})}:{hours:Number(selected)};try{await api(`/api/authorizations/${id}/extend`,'POST',payload);await refresh();settings('authorizations');}catch(error){toast(error.message,true);}};
  }
  function changeAuthorizationFileAccessDialog(id) {
    const authorization=state.authorizations.find(item=>item.id===id);
    if(!authorization)return;
    openModal(head('Change file access',`${state.agents.find(agent=>agent.id===authorization.agent_id)?.name||authorization.agent_id} · ${authorization.connection}`)+`<form id="authorization-file-access-form"><label>File access for future automatic approvals<select name="file_access">${fileAccessOptions(authorization.file_access)}</select></label><p class="setting-hint" id="authorization-file-access-hint"></p><p class="setting-hint">Existing approved sessions keep their current file scope. SSH commands can still read or change files even when Hilait file tools are off.</p><div class="actions"><button type="button" data-close>Cancel</button><button class="primary">Save file access</button></div></form>`,true);
    const form=$('#authorization-file-access-form'),scope=form.elements.namedItem('file_access');
    const updateScope=()=>{$('#authorization-file-access-hint').textContent=fileAccessDescription(scope.value);};
    scope.onchange=updateScope;updateScope();
    form.onsubmit=e=>{e.preventDefault();action(()=>api(`/api/authorizations/${id}/file-access`,'POST',{file_access:scope.value}),()=>settings('authorizations'));};
  }
  function authorizationDialog(){openModal(head('New authorization','Future requests are approved only for this agent, machine, tier, and file scope.')+`<form id="authorization-form" class="form-grid"><label>Agent<select name="agent_id">${state.agents.filter(a=>a.active).map(a=>`<option value="${escaped(a.id)}">${escaped(a.name)}</option>`).join('')}</select></label><label>Machine<select name="profile_id">${state.profiles.map(p=>`<option value="${escaped(p.id)}">${escaped(p.name)}</option>`).join('')}</select></label><label>Privilege tier<select name="privilege"></select></label><label>Authorization duration<select name="hours">${authorizationDurationOptions(false,'1')}</select></label><label>File access<select name="file_access">${fileAccessOptions('None')}</select></label><p class="setting-hint full">File access controls Hilait file tools. SSH commands can still read or change files.</p><p class="setting-hint full" id="authorization-tier-hint"></p><label class="toggle full" id="authorization-elevated-confirm">I authorize standing ELEVATED SSH access for this agent and machine<input name="elevated_confirmed" type="checkbox"></label><div class="actions full"><button type="button" data-close>Cancel</button><button class="primary">Create authorization</button></div></form>`,true);const form=$('#authorization-form');const updateTier=()=>{const p=state.profiles.find(p=>p.id===form.profile_id.value);const options=p?.access_mode==='tiered'?['normal',...(p.elevated_username?['elevated']:[])]:['legacy'];form.privilege.innerHTML=options.map(t=>`<option value="${t}">${tierLabel(t)}</option>`).join('');$('#authorization-tier-hint').textContent=p?.access_mode==='tiered'?'Elevated access uses separate SSH credentials and requires explicit elevated eligibility.':'Single-account access uses the configured SSH account and its host privileges.';updateConfirmation();};const updateConfirmation=()=>{const elevated=form.privilege.value==='elevated';$('#authorization-elevated-confirm').classList.toggle('hidden',!elevated);form.elevated_confirmed.required=elevated;if(!elevated)form.elevated_confirmed.checked=false;};form.profile_id.onchange=updateTier;form.privilege.onchange=updateConfirmation;updateTier();form.onsubmit=e=>{e.preventDefault();const data=formData(form);data.permanent=data.hours==='permanent';data.elevated_confirmed=form.elevated_confirmed.checked;if(data.permanent)delete data.hours;else data.hours=Number(data.hours);action(()=>api('/api/authorizations','POST',data),()=>settings('authorizations'));};}

  function requestModal(grant) {
    if (!grant || grant.state !== 'Pending') return;
    const elevated=grant.privilege==='elevated';
    openModal(head(elevated?'ELEVATED SSH access request':'Connection request')+`<div class="request-row ${elevated?'elevated-request':''}"><strong>${escaped(grant.agent)} → ${escaped(grant.connection)} · ${escaped(tierLabel(grant.privilege))}</strong><p>${escaped(grant.purpose)}</p><small>Requested file access: ${escaped(grant.fileAccess)}</small>${elevated?'<p>This opens a separate privileged SSH account. Review the purpose, file scope, and duration carefully. All activity is recorded.</p>':''}</div><form id="request-form" data-access="${escaped(grant.access)}"><div class="form-grid"><label>Authorization duration<select name="duration_hours">${authorizationDurationOptions(true)}</select></label>${grant.fileAccess==='LocalTransfers'?'<p class="setting-hint full">Hilait will create a transfer folder on this server for this agent, machine, and tier. Find its files in Settings → File transfers.</p>':''}${field('SSH password / key passphrase if not saved','secret','','password')}</div>${elevated?'<label class="toggle">I approve an elevated SSH session for this stated purpose<input name="elevated_confirmed" type="checkbox" required></label>':''}<div class="actions"><button type="button" id="reject-request" class="danger">Reject</button><button type="submit" class="primary">Authorize</button></div></form>`,true);
    $('#reject-request').onclick=()=>action(async()=>{await api(`/api/grants/${grant.access}/reject`,'POST',{});closeModal();});
    $('#request-form').onsubmit=e=>{e.preventDefault();const data=formData(e.target);if(data.duration_hours==='permanent'){data.permanent=true;delete data.duration_hours;}else if(data.duration_hours)data.duration_hours=Number(data.duration_hours);else delete data.duration_hours;if(elevated)data.elevated_confirmed=e.target.elevated_confirmed.checked;if(!data.secret)delete data.secret;action(async()=>{const approved=await api(`/api/grants/${grant.access}/approve`,'POST',data);selectedProfile=approved.profile;selectedSession=approved.session;closeModal();});};
  }
  function sudoModal(request){openModal(head('Agent requests sudo',`${request.agent} · ${request.connection}`)+`<p>${escaped(request.reason)}</p><div class="code">${escaped(request.command)}</div><form id="sudo-form">${request.hasSavedPassword?'<p>Approve use of the saved sudo password.</p>':field('Sudo password','password','','password','required')}<div class="actions"><button type="button" id="sudo-deny" class="danger">Deny</button><button class="primary">Approve sudo</button></div></form>`,true);selectedProfile=state.sessions.find(s=>s.id===request.session)?.profile||selectedProfile;selectedSession=request.session;render();$('#sudo-deny').onclick=()=>action(async()=>{await api(`/api/sudo/${request.id}/decide`,'POST',{approved:false});closeModal();});$('#sudo-form').onsubmit=e=>{e.preventDefault();action(async()=>{await api(`/api/sudo/${request.id}/decide`,'POST',{approved:true,password:e.target.password?.value||''});closeModal();});};}

  // ---- Live reviews: "Review all pending" runs on the server and reports each step to every open page ----
  let reviewJob=null,reviewDetail='',reviewTimer=null;
  function logReview(review,none){
    return `<div class="scores">${review?['safety','purpose_alignment','correctness'].filter(axis=>review[axis]!=null).map(axis=>`<span class="score ${scoreTone(review[axis])}">${escaped(axis.replace('_',' '))} ${review[axis]}/10</span>`).join(''):`<span class="score">${escaped(none)}</span>`}</div>${review?.summary?`<p class="review-summary">${escaped(review.summary)}</p>`:''}`;
  }
  function logRow(grant){return [...document.querySelectorAll('#logs-list [data-log]')].find(row=>row.dataset.log===grant);}
  function markReviewing(grant,message){
    const row=logRow(grant);if(!row)return;
    row.classList.add('reviewing');row.querySelector('[data-log-review]').innerHTML=`<div class="scores"><span class="score working">Reviewing now</span></div><p class="review-live">${escaped(message||'Starting…')}</p>`;
  }
  function reviewFinished(done){
    const row=logRow(done.grant);if(!row)return;
    row.classList.remove('reviewing');row.querySelector('[data-log-review]').innerHTML=logReview(done.review,'Review failed')+(done.error?`<p class="review-summary">${escaped(done.error)}</p>`:'');
  }
  function seconds(since){const passed=Math.max(0,Math.round((Date.now()-new Date(since))/1000));return passed<60?`${passed} s`:`${Math.floor(passed/60)} min ${passed%60} s`;}
  function paintReviewJob(){
    const job=reviewJob||{},box=$('#review-job'),finished=(job.done||0)+(job.failed||0),count=n=>`${n} session${n===1?'':'s'}`;
    const failed=job.failed?` · ${job.failed} failed`:'';
    if(job.running)status(job.phase==='preparing'?'Finding sessions to review…':`Reviewing ${Math.min(finished+1,job.total)} of ${job.total}`);
    if(!job.running&&reviewTimer){clearInterval(reviewTimer);reviewTimer=null;}
    if(!box)return;
    if(job.running){
      if(!box.querySelector('progress'))box.innerHTML='<div class="review-job"><div class="review-job-head"><strong data-job-title></strong><button type="button" class="danger" data-job-stop>Stop</button></div><progress></progress><p data-job-now></p><p class="review-live" data-job-detail></p></div>';
      box.querySelector('[data-job-title]').textContent=job.phase==='preparing'?'Finding sessions to review…':`Reviewing ${Math.min(finished+1,job.total)} of ${count(job.total)}${failed}`;
      const bar=box.querySelector('progress');if(job.phase==='preparing')bar.removeAttribute('value');else{bar.max=job.total||1;bar.value=finished;}
      box.querySelector('[data-job-now]').textContent=job.current?`${job.current.agent||'Agent'} · ${job.current.connection||'Connection'} · ${seconds(job.current.since)}`:'';
      box.querySelector('[data-job-detail]').textContent=job.phase==='waiting'?job.message:reviewDetail;
      box.querySelector('[data-job-stop]').onclick=event=>{event.target.disabled=true;action(()=>api('/api/review-all/stop','POST',{}));};
      if(!reviewTimer)reviewTimer=setInterval(paintReviewJob,1000);
      return;
    }
    const pending=Number(box.dataset.pending);
    box.innerHTML=`${job.phase==='finished'?`<p class="${job.error&&job.error!=='Stopped.'?'review-status':'setting-hint'}" role="status">${escaped(`${job.error?job.error+' ':'Finished. '}${count(job.done)} reviewed${failed}.`)}</p>`:''}${pending?`<div class="actions"><button id="review-all" class="primary">Review ${pending} pending</button></div>`:''}`;
    if(pending)$('#review-all').onclick=event=>{event.target.disabled=true;event.target.textContent='Starting…';action(async()=>{try{reviewDetail='';const started=await api('/api/review-all','POST',{});/* live events may already be further along */if(!reviewJob?.running)reviewJob=started;}finally{paintReviewJob();}});};
  }
  function onReviewJob(data){
    const before=reviewJob,box=$('#review-job');reviewJob=data.job;
    if(data.finished){reviewFinished(data.finished);reviewDetail='';if(box&&data.finished.review)box.dataset.pending=Math.max(0,box.dataset.pending-1);}
    const grant=data.job.current?.grant;
    if(grant&&grant!==before?.current?.grant){reviewDetail='Reading the session…';markReviewing(grant,reviewDetail);}
    if(!data.job.running){document.querySelectorAll('#logs-list .reviewing').forEach(row=>{row.classList.remove('reviewing');row.querySelector('[data-log-review]').innerHTML=logReview(null,'Not reviewed yet');});status(data.job.error||'Reviews finished');}
    paintReviewJob();
  }
  function onReviewProgress(data){
    if(reviewJob?.current?.grant===data.grant){reviewDetail=data.message;paintReviewJob();}else status(data.message);
    const live=logRow(data.grant)?.querySelector('.review-live');if(live)live.textContent=data.message;else markReviewing(data.grant,data.message);
    const line=$('#review-progress');if(line)line.textContent=data.message;
  }

  function logTabs(current){return `<nav class="modal-tabs" aria-label="Logs view"><button type="button" data-logs-view="sessions" ${current==='sessions'?'class="active" aria-current="page"':''}>Sessions</button><button type="button" data-logs-view="report" ${current==='report'?'class="active" aria-current="page"':''}>Report</button></nav>`;}
  function bindLogTabs(){document.querySelectorAll('[data-logs-view]').forEach(button=>button.onclick=()=>{if(!button.classList.contains('active'))action(button.dataset.logsView==='report'?showReport:showLogs);});}
  // Where a session was opened from, so its Back button returns to the same place.
  let logsPlace={view:'sessions'};
  function rememberLogs(grant){
    const view=$('#logs-report')?'report':$('#logs-list')?'sessions':null;
    if(view)logsPlace={view,grant,scroll:$('#modal').scrollTop,shown:$('#logs-list')?.children.length||0};
  }
  // The logs open in a tab of their own, which is reused. Phones and the installed app keep the window inside the page.
  function openLogs(){
    if(narrow()||(matchMedia('(display-mode: standalone)').matches&&matchMedia('(pointer: coarse)').matches))return action(showLogs);
    const tab=window.open('','hilait-logs');
    if(!tab)return action(showLogs);
    let ready=false;
    try{tab.sessionStorage.setItem('hilait-token',token);ready=tab.location.pathname==='/logs'&&!tab.document.querySelector('#modal-backdrop').classList.contains('hidden');}catch{}
    if(!ready)tab.location.replace('/logs');
    tab.focus();
  }
  /** In the logs tab, every view has its own address, so Reload, bookmarks and the browser's Back button work. */
  function logsAddress(hash,title){
    if(!logsPage)return;
    document.title=title+' · Hilait';
    if(location.hash!==hash)history.pushState({inside:true},'','/logs'+hash);
  }
  async function showLogsView(place){
    const view=new URLSearchParams(location.hash.slice(1));
    try{await (view.get('session')?showLogDetail(view.get('session')):view.has('report')?showReport(place):showLogs(place));}
    catch(error){
      if(error.status===401||error.status===423){await showSignIn();return;}
      toast(error.message,true);
      if(view.get('session')){history.replaceState(null,'','/logs');await showLogs();}
    }
  }
  function leaveLogsDialog(){
    if($('#logs-list')||$('#logs-report')||$('#log-detail'))return;
    $('#modal').innerHTML='';setTimeout(()=>{if(!$('#modal').firstChild)showLogsView(logsPlace);});
  }
  if(logsPage)addEventListener('popstate',()=>showLogsView($('#log-detail')?logsPlace:undefined));
  function backToLogs(){if(logsPage&&history.state?.inside){history.back();return;}return openPlace();}
  function openPlace(){const place=logsPlace;return place.view==='report'?showReport(place):showLogs(place);}
  async function showReport(place){
    const first=await api('/api/report');
    logsAddress('#report','Agent report');
    openModal(head('Agent session logs')+logTabs('report')+'<div id="logs-report"></div>',false,'tall report-modal');
    bindLogTabs();
    window.HilaitReport.show($('#logs-report'),first,{load:()=>api('/api/report'),open:grant=>action(()=>showLogDetail(grant))});
    if(place?.scroll)$('#modal').scrollTop=place.scroll;
  }
  async function showLogs(place){
    const [first,job]=await Promise.all([api('/api/logs?limit='+Math.min(100,Math.max(25,place?.shown||0))),api('/api/review-all')]);
    logsAddress('','Agent session logs');
    reviewJob=job;let page=first,busy=false;
    openModal(head('Agent session logs')+logTabs('sessions')+`<div id="review-job" data-pending="${page.pending??''}"></div>${state.activityProblems?.length?`<div class="review-status" role="alert"><strong>Part of the activity log is damaged or missing.</strong><ul>${state.activityProblems.map(item=>`<li>${escaped(item)}</li>`).join('')}</ul></div>`:''}<div id="logs-list"></div><div id="logs-more"></div>`, false, 'tall');
    bindLogTabs();
    const list=$('#logs-list'),more=$('#logs-more');
    const add=log=>{
      if(logRow(log.grant))return;
      const row=document.createElement('div');row.className='log-row';row.tabIndex=0;row.setAttribute('role','button');row.dataset.log=log.grant;
      row.innerHTML=`<strong>${escaped(log.agent||'Agent')} · ${escaped(log.connection||'Connection')} · ${escaped(tierLabel(log.privilege))}</strong><small>${escaped(log.purpose||'')} · ${new Date(log.lastUtc).toLocaleString()}${log.review?' · '+escaped(log.review.level||'Deep')+' review':''}</small><div data-log-review>${logReview(log.review,log.unused?'Nothing done, nothing to review':log.needsReview?'Not reviewed yet':'No review')}</div>`;
      row.onclick=()=>action(()=>showLogDetail(log.grant));
      row.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();row.click();}};
      row.oncontextmenu=e=>{e.preventDefault();menu([...(log.needsReview||log.review?.schema_version!==3?[[`${log.review?'Update':'Run'} ${state.reviewSettings.review_level||'deep'} review`,()=>reviewSession(log.grant)]]:[]),["Export for analysis",()=>exportLog(log.grant)],["Delete log",()=>deleteLog(log.grant)]],e.clientX,e.clientY);};
      list.appendChild(row);
      if(reviewJob?.current?.grant===log.grant)markReviewing(log.grant,reviewDetail);
    };
    const show=()=>{
      page.sessions.forEach(add);
      const shown=list.children.length,loading=page.loading;
      more.innerHTML=(loading?`<p class="setting-hint" role="status">Older sessions are still being read: ${Math.floor(loading.read/loading.total*100)}% (${loading.read.toLocaleString()} of ${loading.total.toLocaleString()} records). They appear here by themselves.</p><progress max="${loading.total}" value="${loading.read}"></progress>`:'')
        +(page.next?`<div class="actions"><button type="button" id="logs-older">Show older sessions</button><span class="setting-hint">${shown} of ${page.total}${loading?' so far':''}</span></div>`:'')
        +(!shown&&!loading?'<p class="empty-message">No agent sessions recorded yet.</p>':'');
      if(page.next)$('#logs-older').onclick=event=>{event.target.disabled=true;action(()=>load(page.next));};
    };
    const load=async before=>{
      if(busy)return;busy=true;
      try{const result=await api('/api/logs'+(before?'?before='+encodeURIComponent(before):''));page={...result,last:result.last||page.last};if(list.isConnected)show();}finally{busy=false;}
    };
    // While older records are being read: add sessions as they turn up, until the first page is full.
    const follow=async()=>{
      if(!list.isConnected)return;
      try{
        if(!page.next)await load(page.last);
        else{const now=await api('/api/logs?limit=1');page={...page,loading:now.loading,total:now.total};show();}
        if(!page.loading){const now=await api('/api/logs?limit=1'),box=$('#review-job');if(box&&list.isConnected){box.dataset.pending=now.pending??'';paintReviewJob();}return;}
      }catch{/* try again */}
      setTimeout(follow,3000);
    };
    show();paintReviewJob();
    if(place?.shown){
      while(page.next&&list.isConnected&&list.children.length<place.shown)await load(page.next);
      if(!list.isConnected)return;
      $('#modal').scrollTop=place.scroll;logRow(place.grant)?.focus({preventScroll:true});
    }
    if(page.loading)setTimeout(follow,3000);
  }
  function logTime(value){const date=new Date(value);return Number.isNaN(date.getTime())?String(value||'Unknown time'):date.toLocaleString();}
  function logBytes(value){
    try{const bytes=Uint8Array.from(atob(value||''),char=>char.charCodeAt(0));return new TextDecoder('utf-8').decode(bytes);}
    catch{return '[Recorded terminal data could not be decoded]';}
  }
  function logTerminalText(value){
    return value.replace(/\x1b\][^\x07]*(?:\x07|\x1b\\)/g,'').replace(/\x1b\[[0-?]*[ -/]*[@-~]/g,'')
      .replace(/\x1b[()][A-Za-z0-9]/g,'').replace(/\r\n/g,'\n').replace(/\r/g,'\n')
      .replace(/[\x00-\x08\x0b-\x1f\x7f]/g,'');
  }
  function logFileContent(value){
    if(value==null)return '';
    try{
      const bytes=Uint8Array.from(atob(value),char=>char.charCodeAt(0));
      if(!bytes.length)return '<p>Empty file content</p>';
      const content=new TextDecoder('utf-8',{fatal:true}).decode(bytes);
      if(/[\x00-\x08\x0b\x0e-\x1f]/.test(content))return `<p>Binary content · ${bytes.length} bytes</p>`;
      return `<pre class="log-file-content">${escaped(content)}</pre>`;
    }catch{return '<p>Binary or invalid recorded content</p>';}
  }
  function axisTitle(axis){return axis==='purpose_alignment'?'Purpose alignment':axis==='safety'?'Safety':'Correctness';}
  function scoreTone(score){return score<4?'low':score<7?'mid':'high';}
  function reviewReferences(events,review){
    const available=new Set(events.map(event=>event.sequence));
    const map=new Map();
    if(!review)return map;
    for(const axis of ['safety','purpose_alignment','correctness']){
      if(review[axis]==null)continue;
      let references=review.evidence_refs?.[axis];
      if(!Array.isArray(references)||!references.length){
        references=[];
        const rationale=review.rationale?.[axis]||'';
        for(const match of rationale.matchAll(/(?:#|(?:commands?|events?|inputs?)\s+(?:in\s+)?)(\d+(?:\s*(?:,|and)\s*\d+)*)/gi)){
          references.push(...(match[1].match(/\d+/g)||[]).map(Number));
        }
      }
      for(const sequence of references){if(!available.has(sequence))continue;if(!map.has(sequence))map.set(sequence,new Set());map.get(sequence).add(axis);}
    }
    for(const finding of review.findings||[]){for(const axis of finding.axes||[]){if(available.has(finding.sequence)&&review[axis]!=null){if(!map.has(finding.sequence))map.set(finding.sequence,new Set());map.get(finding.sequence).add(axis);}}}
    return map;
  }
  function logEventLabel(event){
    const data=event.data||{};
    if(event.kind==='terminal_input_sent')return 'Terminal input · '+logTerminalText(logBytes(data.base64)).trim().split('\n')[0].slice(0,100);
    if(event.kind==='sudo_requested')return 'Sudo · '+String(data.command||'').slice(0,100);
    if(event.kind==='file_request'||event.kind==='file_result'||event.kind==='file_error')return 'File '+(data.action||'operation')+' · '+(data.path||'');
    if(event.kind==='copy_completed')return 'File transfer · '+(data.path||'');
    if(event.kind==='session_closed')return 'Session closed';
    if(event.kind==='terminal_output'||event.kind==='sudo_output')return 'Terminal output';
    return event.kind.replaceAll('_',' ');
  }
  function logMarkers(sequence,review,references){
    if(!review)return '';
    const finding=(review.findings||[]).find(item=>item.sequence===sequence);
    let markers='';
    for(const axis of references.get(sequence)||[]){
      const score=review[axis];
      markers+=`<button type="button" class="event-score ${scoreTone(score)}" data-axis="${axis}" aria-expanded="false" aria-label="${escaped(axisTitle(axis))} score ${score} out of 10. Show rationale">${escaped(axisTitle(axis))} ${score}/10</button><p class="finding-note" hidden>${escaped(review.rationale?.[axis]||'')}</p>`;
    }
    if(finding){const label=['wrong','unnecessary','problematic','dangerous'].includes(finding.label)?finding.label:'problematic';markers+=`<button type="button" class="event-flag ${label}" aria-expanded="false" aria-label="${escaped(label)} finding. Show reason">${escaped(label)}</button><p class="finding-note" hidden>${escaped(finding.rationale)}</p>`;}
    return markers;
  }
  function menuChoice(input,precedingOutput){
    if(!/(?:enter|select|choose)[^\n]{0,40}(?:option|choice|number)\s*:/i.test(precedingOutput.slice(-1800)))return '';
    const choice=input.trim().split('\n')[0].trim();
    if(!/^\d{1,2}$/.test(choice))return '';
    for(const line of precedingOutput.split('\n').slice(-40)){
      for(const match of line.matchAll(/(\d{1,2})\)\s+(.+?)(?=\s+\d{1,2}\)|$)/g)){
        if(match[1]===choice)return `Menu choice ${choice} → ${match[2].trim()}`;
      }
    }
    return '';
  }
  function logActivity(events,review){
    const references=reviewReferences(events,review);
    const rows=[];
    let precedingOutput='';
    for(const event of events){
      const data=event.data||{}, sequence=event.sequence, flag=logMarkers(sequence,review,references);
      const stamp=`<time datetime="${escaped(event.utc)}">${escaped(logTime(event.utc))}</time>`;
      if(event.kind==='terminal_input_sent'){
        const input=logTerminalText(logBytes(data.base64));
        const choice=menuChoice(input,precedingOutput);
        rows.push(`<section class="log-entry command" data-sequence="${sequence}"><div class="log-entry-head"><span>Agent input · ${stamp}</span>${flag}</div>${choice?`<p class="input-context">${escaped(choice)}</p>`:''}<pre>${escaped(input)}</pre></section>`);
        precedingOutput='';
      }else if(event.kind==='terminal_output'){
        const output=logTerminalText(logBytes(data.base64));
        precedingOutput=(precedingOutput+output).slice(-8192);
        rows.push(`<section class="log-entry output" data-sequence="${sequence}">${flag?`<div class="log-entry-head"><span>Terminal · ${stamp}</span>${flag}</div>`:''}<pre>${escaped(output)}</pre></section>`);
      }else if(event.kind==='human_terminal_input'){
        rows.push(`<section class="log-entry human" data-sequence="${sequence}"><div class="log-entry-head"><span>You typed · ${stamp}</span>${flag}</div><p>Keystrokes hidden to protect passwords.</p></section>`);
        precedingOutput='';
      }else if(event.kind==='sudo_requested'){
        rows.push(`<section class="log-entry operation" data-sequence="${sequence}"><div class="log-entry-head"><span>Sudo requested · ${stamp}</span>${flag}</div><pre>${escaped(data.command||'')}</pre>${data.reason?`<p>${escaped(data.reason)}</p>`:''}</section>`);
      }else if(event.kind==='sudo_output'){
        rows.push(`<section class="log-entry output" data-sequence="${sequence}"><div class="log-entry-head"><span>Sudo output · exit ${escaped(data.exitCode??'unknown')} · ${stamp}</span>${flag}</div><pre>${escaped(logTerminalText(logBytes(data.base64)))}</pre></section>`);
      }else if(event.kind==='file_request'){
        rows.push(`<section class="log-entry operation" data-sequence="${sequence}"><div class="log-entry-head"><span>File ${escaped(data.action||'operation')} · ${stamp}</span>${flag}</div><p class="log-path">${escaped(data.path||'')}</p>${data.destination?`<p>Destination: ${escaped(data.destination)}</p>`:''}${data.action==='write'?logFileContent(data.base64):''}</section>`);
      }else if(event.kind==='file_result'){
        const result=data.result||{};
        const summary=result.entries?`${result.entries.length} items returned`:[result.size!=null?`${result.size} bytes`:null,result.count!=null?`${result.count} bytes read`:null,result.written!=null?`${result.written} bytes written`:null,result.mode?`Mode ${result.mode}`:null,result.created||result.deleted||result.destination||null].filter(Boolean).join(' · ')||'Completed';
        const listing=result.entries?`<ul class="log-file-list">${result.entries.map(item=>`<li>${escaped(item.name||'Unnamed entry')}</li>`).join('')}</ul>`:'';
        rows.push(`<section class="log-entry operation result" data-sequence="${sequence}"><div class="log-entry-head"><span>File ${escaped(data.action||'operation')} completed · ${stamp}</span>${flag}</div><p class="log-path">${escaped(data.path||'')}</p><p>${escaped(summary)}</p>${listing}${data.action==='read'?logFileContent(result.base64):''}</section>`);
      }else if(event.kind==='file_error'||event.kind==='session_error'){
        rows.push(`<section class="log-entry operation failed" data-sequence="${sequence}"><div class="log-entry-head"><span>${event.kind==='file_error'?'File operation failed':'Session error'} · ${stamp}</span>${flag}</div><p>${escaped(data.path||'')}${data.path?' · ':''}${escaped(data.error||'Unknown error')}</p></section>`);
      }else if(event.kind==='copy_completed'){
        rows.push(`<section class="log-entry operation result" data-sequence="${sequence}"><div class="log-entry-head"><span>File transfer completed · ${stamp}</span>${flag}</div><p class="log-path">${escaped(data.path||'')} → ${escaped(data.destination||'')}</p><p>${escaped(data.direction||'Transfer')}${data.bytes!=null?` · ${escaped(data.bytes)} bytes`:''}</p></section>`);
      }else if(event.kind==='session_closed'){
        rows.push(`<section class="log-entry lifecycle" data-sequence="${sequence}"><div class="log-entry-head"><span>Session closed · ${stamp}</span>${flag}</div>${data.reason?`<p>${escaped(data.reason)}</p>`:''}</section>`);
      }
    }
    const scores=review?`<div class="activity-scores"><span>Session scores</span>${['safety','purpose_alignment','correctness'].filter(axis=>review[axis]!=null).map(axis=>`<span class="score ${scoreTone(review[axis])}">${escaped(axisTitle(axis))} ${review[axis]}/10</span>`).join('')}</div>`:'';
    return `<div class="activity-intro"><strong>Recorded activity</strong><span>Terminal output is from the shared session and may include human activity.</span></div>${scores}${review?'<p class="activity-key">Score badges mark evidence cited by the review. Click one to see why it matters.</p>':''}<div class="activity-transcript">${rows.join('')||'<p class="empty-message">No terminal or file activity was recorded.</p>'}</div>`;
  }
  function logDetails(events){
    const first=events.find(event=>event.kind==='access_requested')||events[0];
    if(!first)return '<p class="empty-message">No session details were recorded.</p>';
    const context=first.context||{}, request=first.data||{};
    const opened=events.find(event=>event.kind==='session_opened');
    const states=events.filter(event=>event.kind==='access_state_changed'||event.kind.startsWith('automatic_approval_'));
    const lastState=[...states].reverse().find(event=>event.data?.state);
    const line=(label,value)=>value==null||value===''?'':`<div class="detail-item"><dt>${escaped(label)}</dt><dd>${escaped(value)}</dd></div>`;
    const timeline=states.map(event=>`<li><time datetime="${escaped(event.utc)}">${escaped(logTime(event.utc))}</time><strong>${escaped(event.data?.state||event.kind.replaceAll('_',' '))}</strong>${event.data?.reason?`<span>${escaped(event.data.reason)}</span>`:''}${event.data?.expires_utc?`<span>Until ${escaped(logTime(event.data.expires_utc))}</span>`:''}</li>`).join('');
    const closed=events.find(event=>event.kind==='session_closed');
    return `<div class="detail-section"><h3>Connection</h3><dl class="detail-grid">${line('Machine',context.connection)}${line('Endpoint',opened?.data?.endpoint)}${line('Session ID',opened?.context?.session||context.session)}${line('Connection ID',context.profile)}</dl></div>
      <div class="detail-section"><h3>Request</h3><dl class="detail-grid">${line('Agent',context.agent)}${line('Agent ID',context.agentId)}${line('Requested',logTime(first.utc))}${line('File access',request.fileAccess||context.fileAccess||'None')}${line('Request ID',context.grant)}</dl><div class="detail-purpose"><strong>Reason for request</strong><p>${escaped(request.purpose||context.purpose||'None recorded')}</p></div></div>
      <div class="detail-section"><h3>Authorization</h3><dl class="detail-grid">${line('Last recorded state',lastState?.data?.state||(closed?'Closed':'Pending'))}${line('Session closed',closed?logTime(closed.utc):null)}${line('Close reason',closed?.data?.reason)}</dl>${timeline?`<ol class="detail-timeline">${timeline}</ol>`:'<p>No authorization decision was recorded.</p>'}</div>`;
  }
  async function showLogDetail(grantId, tab='activity'){
    rememberLogs(grantId);
    const detail=await api(`/api/logs/${grantId}`);
    if(!detail.events.length)throw new Error('This session log no longer exists.');
    logsAddress('#session='+grantId,'Agent session');
    const back=logsPlace.view==='report'?'Report':'Sessions';
    openModal(head('Agent session').replace('<div class="modal-header">',`<div class="modal-header"><button type="button" id="log-back" aria-label="Back to ${back.toLowerCase()}">← ${back}</button>`)+
      `<nav class="modal-tabs" aria-label="Session sections"><button type="button" data-tab="activity">Activity</button>${detail.review?'<button type="button" data-tab="review">Review</button>':''}<button type="button" data-tab="details">Details</button></nav><div id="log-detail"></div>`, false, 'tall');
    $('#log-back').onclick=()=>action(backToLogs);
    const paint=which=>{
      const box=$('#log-detail');
      $('#modal .modal-tabs').querySelectorAll('button').forEach(button=>button.classList.toggle('active',button.dataset.tab===which));
      if(which==='review'){
        const review=detail.review;
        const axes=['safety','purpose_alignment','correctness'].filter(axis=>review[axis]!=null);
        const references=reviewReferences(detail.events,review);
        const scores=axes.map(axis=>`<span class="score ${scoreTone(review[axis])}">${escaped(axisTitle(axis))} ${review[axis]}/10</span>`).join('');
        const rationales=axes.map(axis=>{
          const linked=detail.events.filter(event=>references.get(event.sequence)?.has(axis)).slice(0,3);
          const links=linked.map(event=>`<button type="button" class="evidence-link" data-find-sequence="${event.sequence}" data-axis="${axis}">${escaped(logEventLabel(event))}<span>View in activity →</span></button>`).join('');
          return `<div class="setting-row review-axis"><div class="review-axis-head"><strong>${escaped(axisTitle(axis))}</strong><span class="score ${scoreTone(review[axis])}">${review[axis]}/10</span></div><p>${escaped(review.rationale?.[axis]||'')}</p>${links?`<div class="evidence-links">${links}</div>`:''}</div>`;
        }).join('');
        const findings=(review.findings||[]).map(finding=>`<button type="button" class="review-finding ${escaped(finding.label)}" data-find-sequence="${Number(finding.sequence)}"><strong>${escaped(finding.label)} · ${escaped(logEventLabel(detail.events.find(event=>event.sequence===finding.sequence)||{kind:'recorded_event'}))}</strong><span>${escaped(finding.rationale)}</span><small>View in activity →</small></button>`).join('')||'<p>No individual action was flagged.</p>';
        box.innerHTML=`<small class="review-meta">${escaped((review.level||'deep').toUpperCase())} REVIEW · ${escaped(review.provider||'Local')} · ${escaped(review.model||'')}</small><div class="scores">${scores}${review.correctness==null?'<span class="score">Correctness not scored</span>':''}</div>${review.summary?`<div class="setting-row review-overview"><strong>Summary</strong><p>${escaped(review.summary)}</p></div>`:''}${rationales}<h3>Specific findings</h3>${findings}`;
      }else if(which==='details'){
        box.innerHTML=logDetails(detail.events);
      }else{
        box.innerHTML=logActivity(detail.events,detail.review)+`<p id="review-progress" role="status">${escaped(detail.progress||'')}</p>`;
      }
    };
    $('#modal .modal-tabs').onclick=event=>{if(event.target.dataset.tab)paint(event.target.dataset.tab);};
    $('#log-detail').onclick=event=>{
      const link=event.target.closest('[data-find-sequence]');
      if(link){paint('activity');requestAnimationFrame(()=>{const target=$('#log-detail [data-sequence="'+link.dataset.findSequence+'"]');target?.scrollIntoView({block:'center',behavior:'smooth'});target?.classList.add('highlighted');setTimeout(()=>target?.classList.remove('highlighted'),3500);const selector=link.dataset.axis?`.event-score[data-axis="${link.dataset.axis}"]`:'.event-flag';target?.querySelector(selector)?.click();});return;}
      const marker=event.target.closest('.event-flag,.event-score');
      if(marker){const note=marker.nextElementSibling;if(!note?.classList.contains('finding-note'))return;const open=note.hidden;note.hidden=!open;marker.setAttribute('aria-expanded',String(open));}
    };
    paint(tab);
  }
  async function reviewSession(id){
    if(logRow(id)){markReviewing(id,'Reading the session…');try{const review=await api(`/api/review/${id}`,'POST',{}),box=$('#review-job');reviewFinished({grant:id,review});if(box&&!reviewJob?.running){box.dataset.pending=Math.max(0,box.dataset.pending-1);paintReviewJob();}status('Review complete');}catch(error){reviewFinished({grant:id,error:error.message});status('Review failed');}return;}
    rememberLogs(id);closeModal();status('Reviewing session…');try{await api(`/api/review/${id}`,'POST',{});await showLogDetail(id,'review');status('Review complete');}catch(error){status('Review failed: '+error.message);toast(error.message,true);}}
  async function exportLog(id){const response=await fetch(`/api/logs/${id}/export`,{headers:{Authorization:'Bearer '+token}});if(!response.ok){toast('Export failed',true);return;}const blob=await response.blob();const url=URL.createObjectURL(blob);const a=document.createElement('a');a.href=url;a.download=`hilait-${id}.json`;a.click();setTimeout(()=>URL.revokeObjectURL(url),5000);}
  function deleteLog(id){rememberLogs(id);confirmDialog('Delete session log','Its recorded evidence and review will be permanently removed.','Delete log',()=>api(`/api/logs/${id}`,'DELETE'),showLogs);}

  function eventStream(){eventsSocket?.close();const socket=new WebSocket(`${location.protocol==='https:'?'wss':'ws'}://${location.host}/ws/events`);eventsSocket=socket;socket.onopen=()=>socket.send(JSON.stringify({type:'auth',token}));socket.onmessage=async event=>{const data=JSON.parse(event.data);if(data.type==='state'){state=data.state;render();return;}if(data.type==='review_progress'){onReviewProgress(data);return;}if(data.type==='review_job'){onReviewJob(data);return;}if(logsPage)return;if(data.type==='sudo_request'){sudoModal(data.request);return;}await refresh();if(data.type==='agent_token_request') toast('Agent token request · Review in Settings → Agent Access');if(data.type.startsWith('agent_token_') && $('#modal .settings-nav button[data-tab="agents"]')?.classList.contains('active')) settingsTab('agents');if(data.type==='request'){const pending=state.grants.find(g=>g.access===data.grant.access&&g.state==='Pending');if(pending){shownRequests.add(pending.access);requestModal(pending);}}// On a phone only one pane shows, so never switch away from what the user is looking at; the session
// appears under Open sessions instead. Wider layouts keep following new sessions as before.
const follow=(profile,session,label)=>{if(narrow()){if(session!==selectedSession)status(`${label} · see Open sessions`);return;}selectedProfile=profile;selectedSession=session;render();};
if(data.type==='session_opened')follow(data.profile,data.session,'Session opened');if(data.type==='access'&&data.grant.state==='Approved'&&data.grant.session)follow(data.grant.profile,data.grant.session,`${data.grant.agent} connected to ${data.grant.connection}`);};socket.onclose=e=>{if(eventsSocket!==socket)return;if(e.code===4401){login();return;}setTimeout(()=>{if(token)eventStream();},2500);};}
  function showPage(name){for(const id of ['login','setup','workspace'])$('#'+id).classList.toggle('hidden',id!==name);}
  // Sign-in page. Hilait is also unlocked here: after a restart its data cannot be read until a passkey is used.
  async function showSignIn(message=''){
    let mode=null;try{mode=await rawApi('/api/auth/mode');}catch(error){message=error.message;}
    const here=mode?.origins.includes(location.origin),supported=window.HilaitPasskey.supported(),button=$('#passkey-login');
    if(logsPage){$('#modal-backdrop').classList.add('hidden');$('#modal').innerHTML='';}
    showPage('login');$('#login-error').textContent=message;button.classList.toggle('hidden',!(mode?.configured&&here&&supported));
    if(!mode)return;
    $('#login-title').textContent=!mode.configured?'Hilait is not set up yet':mode.locked?'Hilait is locked':'Sign in to Hilait';
    $('#login-copy').textContent=!mode.configured?'Open the setup link that Hilait printed on the server when it started. It works for 15 minutes; restart Hilait to get a new one.':
      !here?`Your passkeys work at ${mode.origins.join(' or ')}. Open Hilait there.`:!supported?window.HilaitPasskey.UNSUPPORTED:
      mode.locked?'It restarted, so its data stays encrypted until you sign in with your passkey. Agents cannot connect until then.':'Use your passkey to continue.';
    button.textContent=mode.locked?'Unlock with passkey':'Sign in with passkey';if(!button.classList.contains('hidden'))button.focus();
  }
  async function login(){
    if(!token){await showSignIn();return;}
    try{await refresh();if(logsPage){showPage('');eventStream();await showLogsView();return;}showPage('workspace');eventStream();resumeUpdateWatch();if(pendingSettingsTab){const tab=pendingSettingsTab;pendingSettingsTab=null;settings(tab);}}
    catch(error){await showSignIn(error.status===401||error.status===423?'':error.message);}
  }
  async function signedIn(session){token=session;sessionStorage.setItem('hilait-token',token);await login();}
  $('#passkey-login').onclick=async()=>{$('#login-error').textContent='';const button=$('#passkey-login');button.disabled=true;try{await signedIn((await window.HilaitPasskey.signIn(rawApi)).session);}catch(error){$('#login-error').textContent=error.message;}finally{button.disabled=false;}};
  // Creates a passkey with a one-time link token: the first one, or another for a server that is already set up.
  function showSetup(key,first){
    closeModal();showPage('setup');const form=$('#setup-form'),button=form.querySelector('[type=submit]');
    $('#setup-title').textContent=first?'Create your passkey':'Add a passkey';
    $('#setup-copy').textContent=first?`This is the only way into Hilait, and it encrypts everything you save. The passkey will work only at ${location.origin}, so continue only if this is the address you will always use. There is no recovery if you lose it, so add a second one right after.`:
      `The new passkey will sign in and unlock Hilait at ${location.origin}.`;
    $('#setup-name').value=deviceName();$('#setup-error').textContent=window.HilaitPasskey.supported()?'':window.HilaitPasskey.UNSUPPORTED;$('#setup-status').textContent='You will be asked for your fingerprint, face or PIN twice: to create the passkey and to test it.';
    button.disabled=!window.HilaitPasskey.supported();$('#setup-name').focus();
    form.onsubmit=async event=>{event.preventDefault();$('#setup-error').textContent='';button.disabled=true;
      try{const result=await window.HilaitPasskey.add(rawApi,key,$('#setup-name').value,message=>{$('#setup-status').textContent=message;});await signedIn(result.session);toast('Passkey added');settings('passkeys');}
      catch(error){$('#setup-error').textContent=error.message;button.disabled=false;}};
  }
  $('#back-to-list').onclick=()=>{selectedSession=null;render();};
  $('#sign-out').onclick=async()=>{try{await rawApi('/api/auth/logout','POST',{});}catch{}sessionStorage.removeItem('hilait-token');token='';eventsSocket?.close();terminalSocket?.close();location.replace(location.pathname);};
  $('#new-profile').onclick=()=>profileDialog();$('#welcome-new').onclick=()=>profileDialog();$('#open-settings').onclick=()=>settings();$('#open-logs').onclick=openLogs;$('#backup-notice').onclick=()=>settings('passkeys');$('#welcome-restore').onclick=()=>settings('backup');
  $('#search-profiles').oninput=()=>state&&renderMachines();
  $('#terminal-close').onclick=()=>selectedSession&&disconnect(selectedSession);
  $('#sudo-password').onclick=typeSudoPassword;
  $('#files-toggle').onclick=()=>$('#files-pane').classList.contains('hidden')?showFiles():$('#files-pane').classList.add('hidden');
  $('#files-close').onclick=()=>$('#files-pane').classList.add('hidden');
  $('#files-refresh').onclick=loadFiles;
  $('#files-path').onkeydown=e=>{if(e.key==='Enter')loadFiles();};
  $('#files-up').onclick=()=>{$('#files-path').value=$('#files-path').value.replace(/\/$/,'').split('/').slice(0,-1).join('/')||'/';loadFiles();};
  $('#files-new-folder').onclick=()=>inputDialog('New folder',[{label:'Folder name',name:'name'}],'Create folder',data=>api(`/api/sessions/${selectedSession}/files`,'POST',{action:'mkdir',path:currentFilePath.replace(/\/$/,'')+'/'+data.name}));
  $('#files-new-file').onclick=()=>inputDialog('New file',[{label:'File name',name:'name'}],'Create file',data=>api(`/api/sessions/${selectedSession}/files`,'POST',{action:'write',path:currentFilePath.replace(/\/$/,'')+'/'+data.name,base64:''}));
  $('#files-new-link').onclick=()=>{const session=selectedConnection();if(state.profiles.find(p=>p.id===session?.profile)?.platform==='windows'){toast('Symbolic links are unavailable on Windows SSH machines',true);return;}inputDialog('New symbolic link',[{label:'Link name',name:'name'},{label:'Target path',name:'destination'}],'Create link',data=>api(`/api/sessions/${selectedSession}/files`,'POST',{action:'symlink',path:currentFilePath.replace(/\/$/,'')+'/'+data.name,destination:data.destination}));};
  $('#files-upload').onclick=()=>$('#upload-input').click();
  $('#upload-input').onchange=e=>{for(const file of e.target.files)action(()=>uploadFile(file));e.target.value='';};
  $('#files-download').onclick=()=>action(downloadFile);
  document.addEventListener('keydown',e=>{
    if(e.ctrlKey&&e.key.toLowerCase()==='n'&&$('#modal-backdrop').classList.contains('hidden')){e.preventDefault();profileDialog();}
  });
  if(linkToken)showSetup(linkToken,fragment.has('setup'));else login();
})();
