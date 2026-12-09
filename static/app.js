'use strict';
const $ = (id) => document.getElementById(id);
let history = [], controller = null, signedIn = false, epoch = 0;
let restrictedAvailable = false, restrictedLabel = 'Restricted';
const say = (message) => { $('status').textContent = message; setTimeout(() => { $('status').textContent = ''; }, 6000); };
async function api(path, method = 'GET', body) {
  const generation = epoch;
  const response = await fetch(path, { method, headers: body ? { 'Content-Type': 'application/json' } : {}, body: body ? JSON.stringify(body) : undefined });
  if (generation !== epoch) throw new DOMException('Session changed.', 'AbortError');
  if (!response.ok) {
    if (response.status === 401 && signedIn) { signOut(); }
    throw new Error(response.status === 429 ? 'The service is busy. Please wait and try again.' : response.status === 401 ? 'Check your email and password.' : 'The request failed. Please check your input and try again.');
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
  epoch += 1; signedIn = false; controller?.abort(); controller = null; history = []; $('messages').replaceChildren();
  for (const id of ['prompt', 'key-name', 'user-email', 'user-password', 'classify-state', 'email', 'password']) $(id).value = '';
  $('classify-result').textContent = ''; $('identity').textContent = ''; $('send').disabled = false; $('stop').hidden = true;
  $('key-value').value = ''; $('new-key').hidden = true; $('key-policy').value = 'general'; $('password').value = ''; $('user-password').value = '';
  $('workspace').hidden = true; $('logout').hidden = true; $('landing').hidden = false;
  $('key-list').replaceChildren(); $('user-list').replaceChildren();
  for (const panel of document.querySelectorAll('.panel')) panel.hidden = panel.id !== 'chat-panel';
  for (const tab of document.querySelectorAll('.tab')) tab.classList.toggle('active', tab.dataset.panel === 'chat-panel');
}
async function enter() {
  const me = await api('/portal/me'); signedIn = true;
  $('identity').textContent = me.email; $('admin-tab').hidden = !me.admin;
  $('landing').hidden = true; $('workspace').hidden = false; $('logout').hidden = false;
  const models = await api('/v1/models'); $('model').replaceChildren();
  for (const model of models.data) { const option = document.createElement('option'); option.value = model.id; option.textContent = model.id; $('model').append(option); }
  const policy = await api('/portal/policy'); restrictedAvailable = !!policy.restricted_available; restrictedLabel = policy.restricted_label || 'Restricted';
  $('key-policy').hidden = !restrictedAvailable; $('restricted-option').disabled = !restrictedAvailable; if (!restrictedAvailable) $('key-policy').value = 'general'; $('restricted-option').hidden = !restrictedAvailable; $('restricted-option').textContent = restrictedLabel;
  $('base-url').textContent = `${location.origin}/v1`;
  await loadKeys(); if (me.admin) await loadUsers();
}
$('open-login').onclick = () => { $('login-dialog').showModal(); $('email').focus(); };
$('close-login').onclick = () => $('login-dialog').close();
$('login-form').onsubmit = async (event) => {
  event.preventDefault(); const credentials = { email: $('email').value, password: $('password').value }; signOut(); $('login-submit').disabled = true; $('login-error').textContent = '';
  try { await api('/portal/login', 'POST', credentials); $('password').value = ''; $('login-dialog').close(); await enter(); }
  catch (error) { $('login-error').textContent = error.message; }
  finally { $('login-submit').disabled = false; }
};
$('logout').onclick = async () => { try { await api('/portal/logout', 'POST'); signOut(); } catch (error) { say(error.message); } };
for (const tab of document.querySelectorAll('.tab')) tab.onclick = () => {
  for (const panel of document.querySelectorAll('.panel')) panel.hidden = panel.id !== tab.dataset.panel;
  for (const button of document.querySelectorAll('.tab')) button.classList.toggle('active', button === tab);
  $('new-key').hidden = true; $('key-value').value = '';
};
function message(role, text) {
  const article = document.createElement('article'); article.className = `message ${role}`;
  const label = document.createElement('div'); label.className = 'message-label'; label.textContent = role === 'user' ? 'YOU' : $('model').value;
  const content = document.createElement('div'); content.className = 'message-text'; content.textContent = text;
  article.append(label, content); $('messages').append(article); $('messages').scrollTop = $('messages').scrollHeight;
  return content;
}
$('clear').onclick = () => { controller?.abort(); history = []; $('messages').replaceChildren(); $('prompt').focus(); };
$('model').onchange = () => { $('clear').click(); };
$('stop').onclick = () => controller?.abort();
$('chat-form').onsubmit = async (event) => {
  event.preventDefault(); if (controller) return;
  const content = $('prompt').value.trim(); if (!content) return;
  if (history.length === 0) $('messages').replaceChildren();
  message('user', content); $('prompt').value = ''; const output = message('assistant', 'Thinking…');
  const messages = [...history, { role: 'user', content }], generation = epoch;
  const requestController = new AbortController(); controller = requestController; $('send').disabled = true; $('stop').hidden = false;
  try {
    const response = await fetch('/v1/chat/completions', { method: 'POST', headers: { 'Content-Type': 'application/json' }, signal: requestController.signal,
      body: JSON.stringify({ model: $('model').value, messages, stream: true, max_tokens: 2048 }) });
    if (generation !== epoch) throw new DOMException('Session changed.', 'AbortError');
    if (!response.ok) throw new Error(response.status === 429 ? 'The model is busy. Please try again shortly.' : response.status === 401 ? 'Your session expired. Sign in again.' : 'The model is unavailable. Please try again.');
    const reader = response.body.getReader(), decoder = new TextDecoder(); let buffer = '', answer = '';
    while (true) {
      const { done, value } = await reader.read();
      if (generation !== epoch) { await reader.cancel(); throw new DOMException('Session changed.', 'AbortError'); }
      buffer += decoder.decode(value, { stream: !done });
      const lines = buffer.split('\n'); buffer = done ? '' : lines.pop();
      for (const line of lines) {
        if (!line.startsWith('data: ') || line.trim() === 'data: [DONE]') continue;
        const event = JSON.parse(line.slice(6));
        if (event.error) throw new Error('The model could not complete this response.');
        answer += event.choices?.[0]?.delta?.content || ''; output.textContent = answer || 'Thinking…';
      }
      $('messages').scrollTop = $('messages').scrollHeight;
      if (done) break;
    }
    if (!answer) throw new Error('The model returned no text.');
    history = [...messages, { role: 'assistant', content: answer }];
  } catch (error) { output.textContent = error.name === 'AbortError' ? 'Response stopped.' : error.message; }
  finally { if (controller === requestController) { controller = null; $('send').disabled = false; $('stop').hidden = true; } }
};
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
