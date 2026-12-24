// Passkeys, shared by the workspace and the phone approval page.
// signIn() and add() also ask the passkey for its PRF value, which the server uses to unlock Hilait's data.
// Each page routes its API calls through attach(), which asks the server whether the action needs a passkey
// and, if so, adds a WebAuthn assertion bound to that exact action and target.
(() => {
  const encode = buffer => btoa(String.fromCharCode(...new Uint8Array(buffer))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const decode = value => Uint8Array.from(atob(value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4)), c => c.charCodeAt(0));
  const id = value => decodeURIComponent(value);

  function stepFor(path, method, body) {
    let match;
    if (path === '/api/passkeys/policy') return {action: 'passkey_policy', target: String(body?.policy || '')};
    if (method !== 'POST') return null;
    if (path === '/api/backup') return {action: 'backup_create', target: ''};
    if (path === '/api/activity/export') return {action: 'activity_export', target: ''};
    if (path === '/api/passkeys/invite') return {action: 'passkey_add', target: ''};
    if ((match = path.match(/^\/api\/passkeys\/([^/]+)\/delete$/))) return {action: 'passkey_delete', target: id(match[1])};
    // Moving a machine to another address would send its saved passwords there.
    if (path === '/api/profiles') return body?.address_changed ? {action: 'connection_address', target: String(body.id)} : null;
    if ((match = path.match(/^\/api\/grants\/([^/]+)\/approve$/))) return {action: 'grant_approve', target: id(match[1])};
    if ((match = path.match(/^\/api\/sudo\/([^/]+)\/decide$/))) return body?.approved ? {action: 'sudo_approve', target: id(match[1])} : null;
    if (path === '/api/authorizations') return {action: 'authorization_create', target: `${body?.agent_id || ''}/${body?.profile_id || ''}/${body?.privilege || ''}`};
    if ((match = path.match(/^\/api\/authorizations\/([^/]+)\/extend$/))) return {action: 'authorization_extend', target: id(match[1])};
    if ((match = path.match(/^\/api\/authorizations\/([^/]+)\/file-access$/))) return {action: 'authorization_file_access', target: id(match[1]), file_access: body?.file_access};
    if ((match = path.match(/^\/api\/agent-enrollment\/([^/]+)\/approve$/))) return {action: 'agent_token_approve', target: id(match[1]), code: body?.code};
    if (path === '/api/update') return {action: 'hilait_update', target: String(body?.version || '')};
    if ((match = path.match(/^\/api\/sessions\/([^/]+)\/sudo-password$/))) return {action: 'sudo_password', target: id(match[1])};
    return null;
  }

  let lastPrf = '';
  function friendly(error) {
    if (error?.name === 'NotAllowedError') return new Error('The fingerprint check was cancelled or timed out.');
    if (error?.name === 'SecurityError') return new Error('This passkey belongs to another address. Open Hilait at the address where you created it.');
    if (error?.name === 'InvalidStateError') return new Error('This passkey is already registered.');
    return error instanceof Error ? error : new Error(String(error));
  }

  function supported() { return Boolean(window.PublicKeyCredential && window.isSecureContext && navigator.credentials); }

  const UNSUPPORTED = 'This page cannot use passkeys. Open Hilait at a domain name with a trusted certificate, or at http://localhost on the server.';
  // The PRF extension takes and returns raw bytes.
  const extensions = options => options.extensions?.prf ? {extensions: {prf: {eval: {first: decode(options.extensions.prf.eval.first)}}}} : {};

  async function assert(options) {
    if (!supported()) throw new Error(UNSUPPORTED);
    let credential;
    try {
      credential = await navigator.credentials.get({publicKey: {...options, ...extensions(options), challenge: decode(options.challenge),
        allowCredentials: options.allowCredentials.map(item => ({...item, id: decode(item.id)}))}});
    } catch (error) { throw friendly(error); }
    const response = credential.response, prf = credential.getClientExtensionResults?.().prf?.results?.first;
    lastPrf = prf ? encode(prf) : '';
    return {id: credential.id, rawId: encode(credential.rawId), type: credential.type,
      response: {clientDataJSON: encode(response.clientDataJSON), authenticatorData: encode(response.authenticatorData),
        signature: encode(response.signature), userHandle: response.userHandle ? encode(response.userHandle) : null}};
  }

  async function create(options) {
    if (!supported()) throw new Error(UNSUPPORTED);
    let credential;
    try {
      credential = await navigator.credentials.create({publicKey: {...options, ...extensions(options), challenge: decode(options.challenge),
        user: {...options.user, id: decode(options.user.id)},
        excludeCredentials: options.excludeCredentials.map(item => ({...item, id: decode(item.id)}))}});
    } catch (error) { throw friendly(error); }
    return {id: credential.id, rawId: encode(credential.rawId), type: credential.type,
      response: {clientDataJSON: encode(credential.response.clientDataJSON), attestationObject: encode(credential.response.attestationObject)}};
  }

  // call(path, method, body) must send a request without passing back through attach().
  async function attach(path, method, body, call) {
    const step = stepFor(path, method, body);
    if (!step) return body;
    const challenge = await call('/api/passkeys/challenge', 'POST', step);
    if (!challenge.required) return body;
    return {...(body || {}), passkey: await assert(challenge.options)};
  }

  // Sign in, and unlock Hilait if it restarted. Returns {session, unlocked}.
  async function signIn(call) {
    const options = await call('/api/auth/passkey/options', 'POST', {});
    const passkey = await assert(options), prf = lastPrf; lastPrf = '';
    return call('/api/auth/passkey/verify', 'POST', {passkey, prf});
  }

  // Add a passkey with a one-time link token: create it, then use it once to prove it can unlock Hilait.
  async function add(call, token, name, progress = () => {}) {
    const credential = await create(await call('/api/auth/register/options', 'POST', {token, name}));
    progress('Now confirm with the new passkey once more, to check that it can unlock Hilait.');
    const passkey = await assert(await call('/api/auth/register', 'POST', {token, credential})), prf = lastPrf; lastPrf = '';
    return call('/api/auth/register/finish', 'POST', {token, passkey, prf});
  }

  window.HilaitPasskey = {attach, supported, signIn, add, UNSUPPORTED};
})();
