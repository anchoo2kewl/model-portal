'use strict';
const $ = (id) => document.getElementById(id);
let history = [], controller = null, signedIn = false, epoch = 0, chatId = null, chatView = 0, chatLoad = 0, searchTimer = null, unsaved = [];
let restrictedAvailable = false, restrictedLabel = 'Restricted';
let loginTask = null, loginCancelling = false;
let passkeyController = null, resetToken = null;
const say = (message) => { $('status').textContent = message; setTimeout(() => { $('status').textContent = ''; }, 6000); };
async function api(path, method = 'GET', body) {
  const generation = epoch;
  const response = await fetch(path, { method, headers: body ? { 'Content-Type': 'application/json' } : {}, body: body ? JSON.stringify(body) : undefined });
  if (generation !== epoch) throw new DOMException('Session changed.', 'AbortError');
  if (!response.ok) {
    if (response.status === 401 && signedIn) { signOut(); }
    if (response.status === 403 && (path === '/portal/password' || path.startsWith('/portal/passkeys/'))) throw new Error('The current password is incorrect.');
    if (response.status === 401 && path === '/portal/passkeys/authenticate') throw new Error('Passkey verification failed or expired. Sign in again.');
    if (response.status === 409 && path === '/portal/passkeys/finish') throw new Error('This passkey is already registered. Use another passkey.');
    throw new Error(response.status === 429 ? 'The service is busy. Please wait and try again.' : response.status === 401 ? (path === '/portal/login' ? 'Check your email and password.' : 'Sign in again before changing account settings. Verify your passkey if enrolled.') : 'The request failed. Please check your input and try again.');
  }
  const text = response.status === 204 ? '' : await response.text();
  if (generation !== epoch) throw new DOMException('Session changed.', 'AbortError');
  if (text && !response.headers.get('content-type')?.toLowerCase().includes('application/json')) throw new Error('The server returned an unexpected response.');
  let result = null;
  try { result = text ? JSON.parse(text) : null; }
  catch { throw new Error('The server returned an unexpected response.'); }
  return result;
}
function signOut() {
  window.dispatchEvent(new Event("portal-logout"));
  epoch += 1; passkeyController?.abort(); signedIn = false; controller?.abort(); controller = null; history = []; chatId = null; chatView += 1; chatLoad += 1; unsaved = []; clearTimeout(searchTimer); $('messages').replaceChildren(); $('chat-list').replaceChildren();
  for (const id of ['chat-search', 'prompt', 'key-name', 'user-email', 'user-password', 'classify-state', 'email', 'password', 'current-password', 'new-password', 'passkey-password', 'passkey-name']) $(id).value = '';
  $('classify-result').textContent = ''; $('identity').textContent = ''; $('send').disabled = false; $('stop').hidden = true;
  $('key-value').value = ''; $('new-key').hidden = true; $('key-policy').value = 'general'; $('password').value = ''; $('user-password').value = '';
  $('workspace').hidden = true; $('logout').hidden = true; $('landing').hidden = false;
  $('key-list').replaceChildren(); $('user-list').replaceChildren(); $('passkey-list').replaceChildren();
  for (const panel of document.querySelectorAll('.panel')) panel.hidden = panel.id !== 'chat-panel';
  for (const tab of document.querySelectorAll('.tab')) tab.classList.toggle('active', tab.dataset.panel === 'chat-panel');
}
async function enter() {
  const me = await api('/portal/me'); signedIn = true;
  $('identity').textContent = me.email; $('admin-tab').hidden = !me.admin;
  window.dispatchEvent(new CustomEvent('portal-identity', {detail: {admin: me.admin}}));
  $('landing').hidden = true; $('workspace').hidden = false; $('logout').hidden = false;
  const models = await api('/v1/models'); $('model').replaceChildren();
  for (const model of models.data) { const option = document.createElement('option'); option.value = model.id; option.textContent = model.id; $('model').append(option); }
  const policy = await api('/portal/policy'); restrictedAvailable = !!policy.restricted_available; restrictedLabel = policy.restricted_label || 'Restricted';
  $('key-policy').hidden = !restrictedAvailable; $('restricted-option').disabled = !restrictedAvailable; if (!restrictedAvailable) $('key-policy').value = 'general'; $('restricted-option').hidden = !restrictedAvailable; $('restricted-option').textContent = restrictedLabel;
  $('base-url').textContent = `${location.origin}/v1`;
  await loadChats(); await loadKeys(); await loadSecurity(); if (me.admin) await loadUsers();
}
$('open-login').onclick = () => { $('login-dialog').showModal(); $('email').focus(); };
$('close-login').onclick = async () => { if (await cancelLogin()) $('login-dialog').close(); };
$('login-dialog').oncancel = event => { event.preventDefault(); void $('close-login').onclick(); };
async function submitLogin(event) {
  event.preventDefault(); const credentials = { email: $('email').value, password: $('password').value }; signOut(); $('login-submit').disabled = true; $('login-error').textContent = '';
  try { const login = await api('/portal/login', 'POST', credentials); if (login.mfa_required) await verifyPasskey(login);  $('password').value = ''; $('login-dialog').close(); await enter(); }
  catch (error) { $('login-error').textContent = error.message; }
  finally { $('login-submit').disabled = false; }
}
$('login-form').onsubmit = event => {
  event.preventDefault(); if (loginTask || loginCancelling) return;
  loginTask = submitLogin(event).finally(() => { loginTask = null; }); return loginTask;
};
async function cancelLogin() {
  if (loginCancelling) return false;
  loginCancelling = true; signOut(); $('login-submit').disabled = true;
  try {
    // Wait for Set-Cookie before logout so a late response cannot restore the session.
    await loginTask; await api('/portal/logout', 'POST'); return true;
  } catch { $('login-error').textContent = 'Could not finish signing out. Please try again.'; return false; }
  finally { loginCancelling = false; $('login-submit').disabled = false; }
}
$('logout').onclick = async () => { try { await api('/portal/logout', 'POST'); signOut(); } catch (error) { say(error.message); } };
for (const tab of document.querySelectorAll('.tab')) tab.onclick = () => {
  for (const panel of document.querySelectorAll('.panel')) panel.hidden = panel.id !== tab.dataset.panel;
  for (const button of document.querySelectorAll('.tab')) button.classList.toggle('active', button === tab);
  $('new-key').hidden = true; $('key-value').value = '';
};
function message(role, text, model) {
  const article = document.createElement('article'); article.className = `message ${role}`;
  const label = document.createElement('div'); label.className = 'message-label'; label.textContent = role === 'user' ? 'YOU' : model || $('model').value;
  const content = document.createElement('div'); content.className = 'message-text'; content.textContent = text;
  article.append(label, content); $('messages').append(article); $('messages').scrollTop = $('messages').scrollHeight;
  return content;
}
function resetChat() { controller?.abort(); controller = null; $('send').disabled = false; $('stop').hidden = true; chatView += 1; chatId = null; history = []; unsaved = []; $('messages').replaceChildren(); markActiveChat(); showChats(false); }
function showChats(open) { $('chat-layout').classList.toggle('open', open); $('toggle-chats').ariaExpanded = String(open); }
function markActiveChat() { for (const item of document.querySelectorAll('.chat-item')) item.classList.toggle('active', item.dataset.id === chatId); }
$('clear').onclick = () => { resetChat(); $('prompt').focus(); };
$('chat-search').oninput = () => { clearTimeout(searchTimer); searchTimer = setTimeout(() => loadChats().catch(error => { if (error.name !== 'AbortError') say(error.message); }), 250); };
$('toggle-chats').onclick = () => showChats($('toggle-chats').ariaExpanded !== 'true');
function chatGroup(updated, now = new Date()) {
  const today = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime() / 1000;
  return updated >= today ? 'Today' : updated >= today - 86400 ? 'Yesterday' : updated >= today - 7 * 86400 ? 'Previous 7 days' : 'Older';
}
function chatButton(className, text, onClick) { const button = document.createElement('button'); button.type = 'button'; button.className = className; button.textContent = text; button.onclick = onClick; return button; }
async function loadChats() {
  const query = $('chat-search').value.trim(), load = ++chatLoad;
  const chats = await api(query ? `/portal/chats?q=${encodeURIComponent(query)}` : '/portal/chats');
  if (load !== chatLoad) return;
  $('chat-list').replaceChildren(); let group = null;
  if (!chats.length) $('chat-list').textContent = query ? 'No chats match your search.' : 'No saved chats yet.';
  for (const chat of chats) {
    const name = chatGroup(chat.updated);
    if (name !== group) { group = name; const heading = document.createElement('h3'); heading.className = 'chat-group'; heading.textContent = name; $('chat-list').append(heading); }
    const item = document.createElement('div'); item.className = 'chat-item'; item.dataset.id = chat.id; item.classList.toggle('active', chat.id === chatId);
    const path = `/portal/chats/${encodeURIComponent(chat.id)}`;
    const open = chatButton('chat-open', chat.title, () => openChat(chat.id)); open.title = chat.title;
    if (chat.snippet) { const snippet = document.createElement('small'); snippet.className = 'chat-snippet'; snippet.textContent = chat.snippet; open.append(snippet); }
    const rename = chatButton('subtle', 'Rename', async () => {
      const title = globalThis.prompt('Rename this chat', chat.title); if (title === null) return;
      try { await api(path, 'PUT', { title }); await loadChats(); } catch (error) { say(error.message); }
    });
    const remove = chatButton('subtle', 'Delete', async () => {
      if (!confirm('Delete this chat? You cannot undo this.')) return;
      try { await api(path, 'DELETE'); if (chat.id === chatId) resetChat(); await loadChats(); say('Chat deleted.'); } catch (error) { say(error.message); }
    });
    item.append(open, rename, remove); $('chat-list').append(item);
  }
}
async function openChat(id) {
  resetChat(); const view = chatView;
  try {
    const chat = await api(`/portal/chats/${encodeURIComponent(id)}`);
    if (view !== chatView) return;
    chatId = chat.id; history = chat.messages.map(({ role, content }) => ({ role, content }));
    for (const saved of chat.messages) message(saved.role, saved.content, saved.model);
    const last = chat.messages.at(-1)?.model;
    if (Array.from($('model').options || []).some(option => option.value === last)) $('model').value = last;
    markActiveChat();
  } catch (error) { if (error.name !== 'AbortError') say(error.message); }
}
$('model').onchange = () => { $('clear').click(); };
$('stop').onclick = () => controller?.abort();
$('chat-form').onsubmit = async (event) => {
  event.preventDefault(); if (controller) return;
  const content = $('prompt').value.trim(); if (!content) return;
  if (history.length === 0) $('messages').replaceChildren();
  message('user', content); $('prompt').value = ''; const output = message('assistant', 'Thinking…');
  // A new view makes a slower openChat() response stale.
  const messages = [...history, { role: 'user', content }], generation = epoch, view = ++chatView, model = $('model').value;
  const requestController = new AbortController(); controller = requestController; $('send').disabled = true; $('stop').hidden = false;
  try {
    const response = await fetch('/v1/chat/completions', { method: 'POST', headers: { 'Content-Type': 'application/json' }, signal: requestController.signal,
      body: JSON.stringify({ model, messages, stream: true, max_tokens: 2048 }) });
    if (generation !== epoch) throw new DOMException('Session changed.', 'AbortError');
    if (!response.ok) throw new Error(response.status === 429 ? 'The model is busy. Please try again shortly.' : response.status === 401 ? 'Your session expired. Sign in again.' : 'The model is unavailable. Please try again.');
    const reader = response.body.getReader(), decoder = new TextDecoder(); let buffer = '', answer = '', finished = false;
    while (true) {
      const { done, value } = await reader.read();
      if (generation !== epoch) { await reader.cancel(); throw new DOMException('Session changed.', 'AbortError'); }
      buffer += decoder.decode(value, { stream: !done });
      const lines = buffer.split('\n'); buffer = done ? '' : lines.pop();
      for (const line of lines) {
        if (line.trim() === 'data: [DONE]') finished = true;
        if (!line.startsWith('data: ') || line.trim() === 'data: [DONE]') continue;
        const event = JSON.parse(line.slice(6));
        if (event.error) throw new Error('The model could not complete this response.');
        if (event.choices?.[0]?.finish_reason) finished = true;
        answer += event.choices?.[0]?.delta?.content || ''; output.textContent = answer || 'Thinking…';
      }
      $('messages').scrollTop = $('messages').scrollHeight;
      if (done) break;
    }
    if (!answer) throw new Error('The model returned no text.');
    if (view !== chatView) throw new DOMException('Chat changed.', 'AbortError');
    // An interrupted answer stays on screen but is neither context nor saved.
    if (!finished) { say('The response was interrupted and was not saved.'); return; }
    history = [...messages, { role: 'assistant', content: answer }];
    // Keep Send disabled so the next message waits for the chat id.
    unsaved.push({ model, prompt: content, answer });
    try { await saveUnsaved(view); if (view === chatView) await loadChats(); }
    catch (error) { if (error.name !== 'AbortError' && view === chatView) say(`This chat was not saved. ${error.message}`); }
  } catch (error) { output.textContent = error.name === 'AbortError' ? 'Response stopped.' : error.message; }
  finally { if (controller === requestController) { controller = null; $('send').disabled = false; $('stop').hidden = true; } }
};
// Failed saves stay in order and go out before the next exchange, so the server keeps the whole chat.
async function saveUnsaved(view) {
  while (unsaved.length && view === chatView) {
    const saved = await api(chatId ? `/portal/chats/${encodeURIComponent(chatId)}` : '/portal/chats', 'POST', unsaved[0]);
    if (view !== chatView) return;
    chatId = saved.id; unsaved.shift();
  }
}
function row(title, detail, action, onClick) {
  const item = document.createElement('div'); item.className = 'row';
  const text = document.createElement('div'); text.className = 'row-detail'; text.textContent = title;
  const small = document.createElement('small'); small.textContent = detail; text.append(small); item.append(text);
  if (action) { const button = document.createElement('button'); button.className = 'subtle'; button.textContent = action; button.onclick = onClick; item.append(button); }
  return item;
}
async function loadKeys() {
  const keys = await api('/portal/keys'); $('key-list').replaceChildren();
  if (!keys.length) $('key-list').textContent = 'No API keys yet.';
  for (const key of keys) { const item = row(key.name, `${key.restricted ? restrictedLabel : 'General'} · ${key.prefix}… · Expires ${new Date(key.expires * 1000).toLocaleDateString()}`, 'Revoke', async () => {
    if (!confirm('Revoke this key? Applications that use it will lose access.')) return;
    try { await api(`/portal/keys/${key.id}`, 'DELETE'); await loadKeys(); say('Key revoked.'); } catch (error) { say(error.message); }
  });
    if (restrictedAvailable || key.restricted) { const button = document.createElement('button'); button.className = 'subtle'; button.textContent = key.restricted ? 'Make general' : `Use ${restrictedLabel}`; button.onclick = async () => {
      if (!confirm('Change this key policy? The same key will use the new policy immediately.')) return;
      try { await api(`/portal/keys/${key.id}`, 'PUT', { restricted: !key.restricted }); await loadKeys(); say('Key policy changed.'); } catch (error) { say(error.message); }
    }; item.append(button); } $('key-list').append(item);
  }
}
$('key-form').onsubmit = async (event) => {
  event.preventDefault(); const button = event.submitter; button.disabled = true;
  try { const result = await api('/portal/keys', 'POST', { name: $('key-name').value, restricted: $('key-policy').value === 'restricted' }); $('key-value').value = result.key; $('new-key').hidden = false; $('key-name').value = ''; await loadKeys(); }
  catch (error) { say(error.message); } finally { button.disabled = false; }
};
$('copy-key').onclick = async () => { try { await navigator.clipboard.writeText($('key-value').value); say('Key copied.'); } catch { say('Select and copy the key manually.'); } };
$('dismiss-key').onclick = () => { $('key-value').value = ''; $('new-key').hidden = true; };
async function loadUsers() {
  const users = await api('/portal/users'); $('user-list').replaceChildren();
  for (const user of users) $('user-list').append(row(user.email, user.admin ? 'Administrator' : user.disabled ? 'Access disabled' : 'Member', user.admin || user.disabled ? null : 'Disable', async () => {
    if (!confirm('Disable this account and all its API keys?')) return;
    try { await api(`/portal/users/${user.id}`, 'DELETE'); await loadUsers(); say('Account disabled.'); } catch (error) { say(error.message); }
  }));
}
$('user-form').onsubmit = async (event) => {
  event.preventDefault(); event.submitter.disabled = true;
  try { await api('/portal/users', 'POST', { email: $('user-email').value, password: $('user-password').value }); $('user-password').value = ''; $('user-email').value = ''; await loadUsers(); say('Account created. Share access through your approved secure channel.'); }
  catch (error) { say(error.message); } finally { event.submitter.disabled = false; }
};
const initialEpoch = epoch;
enter().catch(() => { if (epoch === initialEpoch) signOut(); });

$('classify-form').onsubmit = async (event) => {
  event.preventDefault(); event.submitter.disabled = true; $('classify-result').textContent = '';
  try { const payload = JSON.parse($('classify-state').value); const result = await api('/v1/decide', 'POST', payload); $('classify-result').textContent = JSON.stringify(result, null, 2); }
  catch (error) { $('classify-result').textContent = error.message; }
  finally { event.submitter.disabled = false; }
};

function decode64(text) { return Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0)); }
function encode64(buffer) { return btoa(String.fromCharCode(...new Uint8Array(buffer))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
function publicKeyOptions(challenge, register) {
  const options = challenge.publicKey;
  options.challenge = decode64(options.challenge);
  if (register) { options.user.id = decode64(options.user.id); options.excludeCredentials = (options.excludeCredentials || []).map(c => ({...c, id:decode64(c.id)})); }
  else options.allowCredentials = (options.allowCredentials || []).map(c => ({...c, id:decode64(c.id)}));
  return options;
}
function credentialJSON(c) {
  const response = {clientDataJSON:encode64(c.response.clientDataJSON)};
  for (const field of ['attestationObject', 'authenticatorData', 'signature', 'userHandle']) if (c.response[field]) response[field] = encode64(c.response[field]);
  if (c.response.getTransports) response.transports = c.response.getTransports();
  return {id:c.id, rawId:encode64(c.rawId), type:c.type, response, extensions:c.getClientExtensionResults()};
}
async function browserPasskey(challenge, register) {
  if (!globalThis.PublicKeyCredential || !navigator.credentials) throw new Error('This browser does not support passkeys. Use a supported browser over HTTPS.');
  const generation = epoch; passkeyController?.abort(); const active = new AbortController(); passkeyController = active;
  try {
    const options = {publicKey:publicKeyOptions(challenge,register),signal:active.signal};
    const credential = await navigator.credentials[register ? 'create' : 'get'](options);
    if (generation !== epoch) throw new DOMException('Session changed.', 'AbortError');
    if (!credential) throw new Error('Passkey verification did not finish.');
    return credentialJSON(credential);
  } finally { if (passkeyController === active) passkeyController = null; }
}
async function verifyPasskey(login) {
  $('login-error').textContent = 'Verify your passkey to finish signing in.';
  const credential = await browserPasskey(login.challenge,false);
  await api('/portal/passkeys/authenticate','POST',{ceremony:login.ceremony,credential});
}
async function loadSecurity() {
  const account = await api('/portal/security'); $('passkey-list').replaceChildren();
  for (const key of account.passkeys || []) {
    const row = document.createElement('div'); row.className = 'key-row';
    const name = document.createElement('span'); name.textContent = key.name;
    const button = document.createElement('button'); button.className = 'subtle'; button.textContent = 'Remove'; button.disabled = account.passkeys.length === 1;
    button.onclick = async () => { button.disabled = true; const password = $('passkey-password').value; $('passkey-password').value = '';
      try { await api(`/portal/passkeys/${encodeURIComponent(key.id)}/remove`,'POST',{current_password:password}); await loadSecurity(); say('Passkey removed.'); }
      catch (error) { say(error.message); button.disabled = false; }
    };
    row.append(name,button); $('passkey-list').append(row);
  }
}
$('passkey-form').onsubmit = async event => {
  event.preventDefault(); event.submitter.disabled = true;
  const payload = {name:$('passkey-name').value,current_password:$('passkey-password').value}; $('passkey-password').value = '';
  try { const start = await api('/portal/passkeys/start','POST',payload); const credential = await browserPasskey(start.challenge,true);
    await api('/portal/passkeys/finish','POST',{ceremony:start.ceremony,credential}); $('passkey-name').value = ''; await loadSecurity(); say('Passkey added. Future sign-ins require your password and passkey.');
  } catch (error) { say(error.message); } finally { event.submitter.disabled = false; }
};
$('password-form').onsubmit = async event => {
  event.preventDefault(); event.submitter.disabled = true;
  const payload = {current_password:$('current-password').value,new_password:$('new-password').value}; $('current-password').value = ''; $('new-password').value = '';
  try { await api('/portal/password','POST',payload); signOut(); say('Password changed. Sign in again.'); }
  catch (error) { say(error.message); } finally { event.submitter.disabled = false; }
};
$('forgot-password').onclick = async () => { if (await cancelLogin()) { $('login-dialog').close(); $('forgot-dialog').showModal(); $('reset-email').focus(); } };
$('close-forgot').onclick = () => { $('forgot-dialog').close(); $('reset-email').value = ''; };
$('forgot-form').onsubmit = async event => {
  event.preventDefault(); event.submitter.disabled = true;
  try { const result = await api('/portal/password/forgot','POST',{email:$('reset-email').value}); $('forgot-message').textContent = result.message; }
  catch { $('forgot-message').textContent = 'If the account can receive email, a reset link will arrive shortly.'; }
  finally { $('reset-email').value = ''; event.submitter.disabled = false; }
};
$('reset-form').onsubmit = async event => {
  event.preventDefault(); event.submitter.disabled = true;
  const password = $('reset-password').value; $('reset-password').value = '';
  try { await api('/portal/password/reset','POST',{token:resetToken,password}); resetToken = null; $('reset-dialog').close(); signOut(); say('Password changed. Sign in with your password and any enrolled passkey.'); }
  catch { $('reset-message').textContent = 'The link is invalid or expired, or the password is too short. Request a new link if needed.'; }
  finally { event.submitter.disabled = false; }
};
$('cancel-reset').onclick = () => { resetToken = null; $('reset-password').value = ''; $('reset-dialog').close(); };
$('reset-dialog').oncancel = () => { resetToken = null; $('reset-password').value = ''; };
$('forgot-dialog').oncancel = () => { $('reset-email').value = ''; };
if (location.hash?.startsWith('#reset=')) {
  resetToken = location.hash.slice(7); globalThis.history.replaceState(null,'',location.pathname);
  if (/^[a-f0-9]{64}$/.test(resetToken)) $('reset-dialog').showModal(); else resetToken = null;
}
fetch('/portal/config', {credentials:'omit'}).then(response => {
  if (!response.ok) throw new Error('Workspace configuration unavailable.');
  return response.json();
}).then(config => {
  if (config.brand?.name) { $('brand-name').textContent = config.brand.name; document.title = config.brand.name; }
  if (config.brand?.tagline) $('brand-tagline').textContent = config.brand.tagline;
  $('forgot-password').hidden = !config.password_reset;
}).catch(() => {});
