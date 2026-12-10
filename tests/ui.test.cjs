const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const browserEvents = {window:{dispatchEvent(){}}, Event, CustomEvent};
function element() { return { value:'', textContent:'', hidden:false, disabled:false, dataset:{}, append(){}, replaceChildren(){}, focus(){}, classList:{toggle(){}}, showModal(){this.open=true;}, close(){this.open=false;} }; }
async function fixture(options = {}) {
  const elements = new Map(); let resolveKey;
  const context = vm.createContext({...browserEvents,
    document: {getElementById(id) {if(!elements.has(id)) elements.set(id,element()); return elements.get(id);},querySelectorAll(){return [];},createElement:element},
    location:{origin:'https://portal.example'},setTimeout(){},clearTimeout(){},DOMException,AbortController,TextDecoder,
    fetch: async (path) => {
      if(path==='/portal/config' && options.config) return options.config;
      if(path==='/portal/keys' && resolveKey===null) return new Promise(resolve => {resolveKey=resolve;});
      const body = path==='/portal/me' ? {email:'first@example.com',admin:false} : path==='/v1/models' ? {data:[{id:'test-model'}]} : [];
      return {ok:true,status:200,headers:{get:()=> 'application/json'},json:async()=>body,text:async()=>JSON.stringify(body)};
    }
  });
  vm.runInContext(fs.readFileSync('static/app.js','utf8'),context);
  await new Promise(resolve=>setImmediate(resolve));
  return {context,elements, deferKey(){resolveKey=null;},resolveKey(value){resolveKey({ok:true,status:200,headers:{get:()=> 'application/json'},text:async()=>JSON.stringify({key:value})});}};
}
test('a delayed key response cannot cross sign-out and account changes',async()=>{
  const f=await fixture();f.deferKey();f.context.document.getElementById('key-name').value='first account';
  const pending=f.elements.get('key-form').onsubmit({preventDefault(){},submitter:{disabled:false}});
  await new Promise(resolve=>setImmediate(resolve));
  vm.runInContext('signOut()',f.context);
  vm.runInContext('epoch += 1; signedIn = true;',f.context);
  f.resolveKey('ai_synthetic_secret_from_previous_account');await pending;
  assert.equal(f.elements.get('key-value').value,'');assert.equal(f.elements.get('new-key').hidden,true);
});
test('sign-out removes prompts, classifier state and result, and identity',async()=>{
  const f=await fixture();
  for(const id of ['prompt','classify-state','key-name','user-email','user-password']) {f.context.document.getElementById(id).value='previous-account-private-content';}
  f.context.document.getElementById('classify-result').textContent='previous-account-answer';
  vm.runInContext('signOut()',f.context);
  for(const id of ['prompt','classify-state','key-name','user-email','user-password']) assert.equal(f.elements.get(id).value,'');
  assert.equal(f.elements.get('classify-result').textContent,'');assert.equal(f.elements.get('identity').textContent,'');
});
test('a final SSE data line without a newline is retained',async()=>{
  const f=await fixture();
  const bytes=Buffer.from('data: {"choices":[{"delta":{"content":"tail"},"finish_reason":"stop"}]}');let calls=0;
  f.context.fetch=async()=>({ok:true,status:200,body:{getReader(){return {async read(){return calls++===0?{done:false,value:bytes}:{done:true,value:undefined};}};}}});
  f.context.document.getElementById('prompt').value='synthetic';
  await f.elements.get('chat-form').onsubmit({preventDefault(){}});
  assert.equal(vm.runInContext('history[1].content',f.context),'tail');
});

test('user creation accepts an empty 201 response and clears the initial password',async()=>{
  const f=await fixture();const previous=f.context.fetch;
  f.context.fetch=async(path,options)=>path==='/portal/users'&&options?.method==='POST'?{ok:true,status:201,headers:{get:()=>null},text:async()=>''}:previous(path,options);
  f.context.document.getElementById('user-email').value='new@example.com';
  f.context.document.getElementById('user-password').value='synthetic-initial-password';
  await f.elements.get('user-form').onsubmit({preventDefault(){},submitter:{disabled:false}});
  assert.equal(f.elements.get('user-password').value,'');assert.equal(f.elements.get('user-email').value,'');
});

test('JSON media types are case-insensitive',async()=>{
  const f=await fixture();const previous=f.context.fetch;
  f.context.fetch=async(path,options)=>path==='/portal/keys'&&options?.method==='POST'?{ok:true,status:200,headers:{get:()=> 'Application/JSON'},text:async()=>JSON.stringify({key:'ai_synthetic_case_test'})}:previous(path,options);
  f.context.document.getElementById('key-name').value='test';
  await f.elements.get('key-form').onsubmit({preventDefault(){},submitter:{disabled:false}});
  assert.equal(f.elements.get('key-value').value,'ai_synthetic_case_test');
});
test('HTML success pages do not report account creation success',async()=>{
  const f=await fixture();const previous=f.context.fetch;
  f.context.fetch=async(path,options)=>path==='/portal/users'&&options?.method==='POST'?{ok:true,status:200,headers:{get:()=> 'text/html'},text:async()=>'<html>proxy login</html>'}:previous(path,options);
  f.context.document.getElementById('user-email').value='new@example.com';f.context.document.getElementById('user-password').value='synthetic-initial-password';
  await f.elements.get('user-form').onsubmit({preventDefault(){},submitter:{disabled:false}});
  assert.equal(f.elements.get('user-email').value,'new@example.com');assert.match(f.elements.get('status').textContent,/unexpected response/);
});

test('a delayed invalid response body cannot disclose prior account data',async()=>{
  const f=await fixture();const previous=f.context.fetch;let resolveBody;
  f.context.fetch=async(path,options)=>path==='/portal/keys'&&options?.method==='POST'?{ok:true,status:200,headers:{get:()=> 'application/json'},text:()=>new Promise(resolve=>{resolveBody=resolve;})}:previous(path,options);
  f.context.document.getElementById('key-name').value='test';
  const pending=f.elements.get('key-form').onsubmit({preventDefault(){},submitter:{disabled:false}});
  await new Promise(resolve=>setImmediate(resolve));vm.runInContext('signOut(); epoch += 1; signedIn = true;',f.context);
  resolveBody('privatevalue');await pending;
  assert.doesNotMatch(f.elements.get('status').textContent,/privatevalue/);assert.equal(f.elements.get('key-value').value,'');
});

test('invalid JSON errors do not display response content',async()=>{
  const f=await fixture();const previous=f.context.fetch;
  f.context.fetch=async(path,options)=>path==='/portal/keys'&&options?.method==='POST'?{ok:true,status:200,headers:{get:()=> 'application/json'},text:async()=> 'privatevalue'}:previous(path,options);
  f.context.document.getElementById('key-name').value='test';
  await f.elements.get('key-form').onsubmit({preventDefault(){},submitter:{disabled:false}});
  assert.match(f.elements.get('status').textContent,/unexpected response/);assert.doesNotMatch(f.elements.get('status').textContent,/privatevalue/);
});


test('key creation sends the issuer-selected stored policy',async()=>{
  const f=await fixture();const previous=f.context.fetch;let sent;
  f.context.fetch=async(path,options)=>{
    if(path==='/portal/keys'&&options?.method==='POST') {
      sent=JSON.parse(options.body);
      return {ok:true,status:200,headers:{get:()=> 'application/json'},text:async()=>JSON.stringify({key:'ai_synthetic_policy_test'})};
    }
    return previous(path,options);
  };
  f.context.document.getElementById('key-name').value='product';
  f.context.document.getElementById('key-policy').value='restricted';
  await f.elements.get('key-form').onsubmit({preventDefault(){},submitter:{disabled:false}});
  assert.equal(sent.restricted,true);
  assert.equal(sent.name,'product');
});


test('an unavailable restricted policy disables and resets the selector',async()=>{
  const f=await fixture();const previous=f.context.fetch;
  f.context.fetch=async(path,options)=>path==='/portal/policy'?{ok:true,status:200,headers:{get:()=> 'application/json'},text:async()=>JSON.stringify({restricted_available:false})}:previous(path,options);
  f.context.document.getElementById('key-policy').value='restricted';
  await vm.runInContext('enter()',f.context);
  assert.equal(f.elements.get('key-policy').hidden,true);
  assert.equal(f.elements.get('restricted-option').disabled,true);
  assert.equal(f.elements.get('key-policy').value,'general');
});

test('passkey binary fields use URL-safe base64 without padding', async () => {
  const f=await fixture();f.context.atob=atob;f.context.btoa=btoa;f.context.Uint8Array=Uint8Array;
  assert.equal(vm.runInContext("encode64(new Uint8Array([255,254,253]).buffer)",f.context),'__79');
  assert.deepEqual(Array.from(vm.runInContext("decode64('__79')",f.context)),[255,254,253]);
});
test('sign-out clears account security passwords and aborts device verification',async()=>{
  const f=await fixture();for(const id of ['current-password','new-password','passkey-password','passkey-name']) f.context.document.getElementById(id).value='synthetic-private';
  vm.runInContext('passkeyController = new AbortController();',f.context);
  vm.runInContext('signOut()',f.context);
  assert.equal(vm.runInContext('passkeyController.signal.aborted',f.context),true);
  for(const id of ['current-password','new-password','passkey-password','passkey-name']) assert.equal(f.elements.get(id).value,'');
});
test('closing login aborts a pending passkey and changes the session generation',async()=>{
  const f=await fixture();const before=vm.runInContext('epoch',f.context);
  vm.runInContext('passkeyController = new AbortController();',f.context);
  f.elements.get('close-login').onclick();
  assert.equal(vm.runInContext('passkeyController.signal.aborted',f.context),true);
  assert.equal(vm.runInContext('epoch',f.context),before+1);
});
test('password change clears passwords even when the server rejects the change',async()=>{
  const f=await fixture();f.context.fetch=async()=>({ok:false,status:400});
  f.context.document.getElementById('current-password').value='synthetic-old';f.context.document.getElementById('new-password').value='synthetic-new';
  await f.elements.get('password-form').onsubmit({preventDefault(){},submitter:{disabled:false}});
  assert.equal(f.elements.get('current-password').value,'');assert.equal(f.elements.get('new-password').value,'');
});
test('password recovery cancels the prior login and aborts passkey verification',async()=>{
  const f=await fixture();const before=vm.runInContext('epoch',f.context);
  vm.runInContext('passkeyController = new AbortController();',f.context);
  f.elements.get('forgot-password').onclick();
  assert.equal(vm.runInContext('passkeyController.signal.aborted',f.context),true);
  assert.equal(vm.runInContext('epoch',f.context),before+1);
  assert.equal(vm.runInContext('signedIn',f.context),false);
});

for (const mfa of [false,true]) test(`recovery logs out a late ${mfa ? 'MFA' : 'password'} Set-Cookie before opening`,async()=>{
  const f=await fixture();let resolveAuth, browserCookie='', logoutCalls=0;
  const response=body=>({ok:true,status:200,headers:{get:()=> 'application/json'},text:async()=>JSON.stringify(body)});
  f.context.atob=atob;f.context.btoa=btoa;f.context.Uint8Array=Uint8Array;f.context.PublicKeyCredential=function(){};
  f.context.navigator={credentials:{async get(){return {id:'test',rawId:new Uint8Array([1]).buffer,type:'public-key',response:{clientDataJSON:new Uint8Array([1]).buffer},getClientExtensionResults(){return {};}};}}};
  f.context.fetch=async path=>{
    if(path==='/portal/login' && mfa) return response({mfa_required:true,ceremony:'test',challenge:{publicKey:{challenge:'AQ',allowCredentials:[]}}});
    if(path==='/portal/login' || path==='/portal/passkeys/authenticate') return new Promise(resolve=>{resolveAuth=()=>{browserCookie='live-session';resolve(response({ok:true}));};});
    if(path==='/portal/logout'){logoutCalls++;browserCookie='';return response({ok:true});}
    return response({});
  };
  const login=f.elements.get('login-form').onsubmit({preventDefault(){}});await new Promise(setImmediate);
  assert.equal(typeof resolveAuth,'function');
  const recovery=f.elements.get('forgot-password').onclick();await new Promise(setImmediate);
  assert.equal(f.elements.get('forgot-dialog').open,undefined);assert.equal(logoutCalls,0);
  resolveAuth();await login;await recovery;
  assert.equal(logoutCalls,1);assert.equal(browserCookie,'');assert.equal(f.elements.get('forgot-dialog').open,true);
  assert.equal(vm.runInContext('signedIn',f.context),false);
});

test('wrong current password preserves the session and chat history',async()=>{
  const f=await fixture();vm.runInContext("signedIn=true; history=[{role:'user',content:'synthetic-chat'}]",f.context);
  f.context.fetch=async()=>({ok:false,status:403});
  f.context.document.getElementById('current-password').value='wrong';f.context.document.getElementById('new-password').value='synthetic-new-password';
  await f.elements.get('password-form').onsubmit({preventDefault(){},submitter:{disabled:false}});
  assert.equal(vm.runInContext('signedIn',f.context),true);assert.equal(vm.runInContext('history[0].content',f.context),'synthetic-chat');
  assert.equal(f.elements.get('status').textContent,'The current password is incorrect.');
});
test('failed sign-in assertion has a passkey-specific error',async()=>{
  const f=await fixture();f.context.fetch=async()=>({ok:false,status:401});
  await assert.rejects(vm.runInContext("api('/portal/passkeys/authenticate','POST',{})",f.context),/Passkey verification failed or expired/);
});
test('an immediate initial sign-out runs after passkey state is initialized',async()=>{
  const source=fs.readFileSync('static/app.js','utf8');const end=source.indexOf('async function enter()');
  const elements=new Map();const context=vm.createContext({...browserEvents,document:{getElementById(id){if(!elements.has(id))elements.set(id,element());return elements.get(id);},querySelectorAll(){return [];}},setTimeout(){},clearTimeout(){}});
  vm.runInContext(source.slice(0,end)+'\nsignOut();',context);
  assert.equal(vm.runInContext('signedIn',context),false);
});

test('public workspace configuration survives a session change',async()=>{
  let finish;
  const config=new Promise(resolve=>{finish=resolve;});
  const f=await fixture({config});
  vm.runInContext('signOut()',f.context);
  finish({ok:true,json:async()=>({brand:{name:'Private workspace',tagline:'One place for models.'},password_reset:true})});
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(f.elements.get('brand-name').textContent,'Private workspace');
  assert.equal(f.elements.get('brand-tagline').textContent,'One place for models.');
  assert.equal(f.elements.get('forgot-password').hidden,false);
});

function stream(text, finish = true) {
  let sent = false;
  return {ok:true,status:200,body:{getReader(){return {async read(){ if (sent) return {done:true,value:undefined}; sent = true; return {done:false,value:Buffer.from(`data: ${JSON.stringify({choices:[{delta:{content:text}}]})}\n${finish ? 'data: [DONE]\n' : ''}`)}; }, async cancel(){}};}}};
}
function json(body) { return {ok:true,status:200,headers:{get:()=> 'application/json'},text:async()=>JSON.stringify(body)}; }
function chatFetch(f, calls, saves = {}) {
  const previous = f.context.fetch;
  f.context.fetch = async (path, options = {}) => {
    calls.push({path, method: options.method || 'GET', body: options.body && JSON.parse(options.body)});
    if (path === '/v1/chat/completions') return saves.stream ? saves.stream() : stream('synthetic answer');
    if (path.startsWith('/portal/chats') && options.method === 'POST') return saves.save ? saves.save(path) : json({id:'chat-1',title:'first'});
    return previous(path, options);
  };
}
async function send(f, text) { f.context.document.getElementById('prompt').value = text; await f.elements.get('chat-form').onsubmit({preventDefault(){}}); }

test('a complete exchange creates a chat and the next one continues it',async()=>{
  const f=await fixture();const calls=[];chatFetch(f,calls);f.context.document.getElementById('model').value='test-model';
  await send(f,'first question');
  const create=calls.find(c=>c.path==='/portal/chats'&&c.method==='POST');
  assert.deepEqual(create.body,{model:'test-model',prompt:'first question',answer:'synthetic answer'});
  assert.equal(vm.runInContext('chatId',f.context),'chat-1');
  await send(f,'second question');
  const append=calls.find(c=>c.path==='/portal/chats/chat-1');
  assert.equal(append.method,'POST');assert.equal(append.body.prompt,'second question');
  assert.equal(vm.runInContext('history.length',f.context),4);
});
test('stopped and failed answers are not saved',async()=>{
  const f=await fixture();const calls=[];
  chatFetch(f,calls,{stream:()=>{throw new DOMException('stopped','AbortError');}});
  await send(f,'stopped');
  chatFetch(f,calls,{stream:()=>({ok:false,status:502})});
  await send(f,'failed');
  assert.equal(calls.filter(c=>c.path.startsWith('/portal/chats')&&c.method==='POST').length,0);
  assert.equal(vm.runInContext('chatId',f.context),null);
});
test('opening a saved chat restores its messages and continues it',async()=>{
  const f=await fixture();const calls=[];chatFetch(f,calls);const previous=f.context.fetch;
  f.context.fetch=async(path,options)=>path==='/portal/chats/old-chat'&&options?.method==='GET'?json({id:'old-chat',title:'old',messages:[{role:'user',content:'old question',model:'test-model'},{role:'assistant',content:'old answer',model:'test-model'}]}):previous(path,options);
  await vm.runInContext('openChat',f.context)('old-chat');
  assert.equal(vm.runInContext('chatId',f.context),'old-chat');
  await send(f,'follow-up');
  const request=calls.find(c=>c.path==='/v1/chat/completions');
  assert.deepEqual(request.body.messages.map(m=>m.content),['old question','old answer','follow-up']);
  assert.ok(calls.some(c=>c.path==='/portal/chats/old-chat'&&c.method==='POST'));
});
test('a late save after New chat does not attach the new chat to the old id',async()=>{
  const f=await fixture();const calls=[];let release;
  chatFetch(f,calls,{save:()=>new Promise(resolve=>{release=()=>resolve(json({id:'late-chat',title:'late'}));})});
  const pending=send(f,'question');
  while(!release) await new Promise(resolve=>setImmediate(resolve));
  vm.runInContext('resetChat()',f.context);release();await pending;
  assert.equal(vm.runInContext('chatId',f.context),null);assert.equal(vm.runInContext('history.length',f.context),0);
});
test('sign-out forgets the open chat',async()=>{
  const f=await fixture();
  vm.runInContext("chatId = 'private-chat'; history = [{role:'user',content:'x'}];",f.context);
  vm.runInContext('signOut()',f.context);
  assert.equal(vm.runInContext('chatId',f.context),null);assert.equal(vm.runInContext('history.length',f.context),0);
});
test('chats are grouped by their last update',async()=>{
  const f=await fixture();const group=vm.runInContext('chatGroup',f.context);
  const now=new Date(2026,11,9,15,0,0);const at=(d,h)=>new Date(2026,11,d,h).getTime()/1000;
  assert.equal(group(at(9,1),now),'Today');assert.equal(group(at(8,23),now),'Yesterday');
  assert.equal(group(at(3,12),now),'Previous 7 days');assert.equal(group(at(1,12),now),'Older');
});
test('search sends the query and shows the snippet as text',async()=>{
  const f=await fixture();const paths=[];const previous=f.context.fetch;const appended=[];
  f.context.fetch=async(path,options)=>{paths.push(path);return path.startsWith('/portal/chats?q=')?json([{id:'c1',title:'Found',updated:0,snippet:'…<b>needle</b>…'}]):previous(path,options);};
  const realCreate=f.context.document.createElement;
  f.context.document.createElement=()=>{const e=realCreate();e.append=(...items)=>appended.push(...items);return e;};
  f.context.document.getElementById('chat-search').value='  a%b&c ';
  await vm.runInContext('loadChats',f.context)();
  assert.ok(paths.includes('/portal/chats?q=a%25b%26c'));
  const snippet=appended.find(e=>e.className==='chat-snippet');
  assert.equal(snippet.textContent,'…<b>needle</b>…');
  vm.runInContext('signOut()',f.context);assert.equal(f.elements.get('chat-search').value,'');
});
test('a failed save is sent again, in order, before the next exchange',async()=>{
  const f=await fixture();const calls=[];let fail=true;
  chatFetch(f,calls,{save:path=>{ if(fail){fail=false;return {ok:false,status:500};} return json({id:'chat-9',title:'t'}); }});
  await send(f,'first');
  assert.match(f.elements.get('status').textContent,/not saved/);
  await send(f,'second');
  const saves=calls.filter(c=>c.method==='POST'&&c.path.startsWith('/portal/chats')).map(c=>[c.path,c.body.prompt]);
  assert.deepEqual(saves,[['/portal/chats','first'],['/portal/chats','first'],['/portal/chats/chat-9','second']]);
});
test('an interrupted stream is neither saved nor used as context',async()=>{
  const f=await fixture();const calls=[];let turn=0;chatFetch(f,calls,{stream:()=>stream(++turn===1?'cut off':'complete',turn!==1)});
  await send(f,'first');
  assert.equal(calls.filter(c=>c.method==='POST'&&c.path.startsWith('/portal/chats')).length,0);
  assert.match(f.elements.get('status').textContent,/interrupted/);
  await send(f,'second');
  const last=calls.filter(c=>c.path==='/v1/chat/completions').at(-1);
  assert.deepEqual(last.body.messages.map(m=>m.content),['second']);
  assert.deepEqual(calls.filter(c=>c.method==='POST'&&c.path.startsWith('/portal/chats')).map(c=>c.body.prompt),['second']);
});
test('New chat during a slow save frees the composer at once',async()=>{
  const f=await fixture();const calls=[];let release;
  chatFetch(f,calls,{save:()=>new Promise(resolve=>{release=()=>resolve(json({id:'slow',title:'t'}));})});
  const pending=send(f,'question');
  while(!release) await new Promise(resolve=>setImmediate(resolve));
  vm.runInContext('resetChat()',f.context);
  assert.equal(f.elements.get('send').disabled,false);assert.equal(vm.runInContext('controller',f.context),null);
  release();await pending;assert.equal(vm.runInContext('chatId',f.context),null);
});
test('a slow chat load cannot replace a message sent after it',async()=>{
  const f=await fixture();const calls=[];chatFetch(f,calls);const previous=f.context.fetch;let release;
  f.context.fetch=async(path,options)=>path==='/portal/chats/old'&&options?.method==='GET'?new Promise(resolve=>{release=()=>resolve(json({id:'old',title:'old',messages:[{role:'user',content:'old question',model:'test-model'}]}));}):previous(path,options);
  const opening=vm.runInContext('openChat',f.context)('old');
  await send(f,'new question');release();await opening;
  assert.equal(vm.runInContext('chatId',f.context),'chat-1');
  assert.equal(vm.runInContext('history[0].content',f.context),'new question');
});
