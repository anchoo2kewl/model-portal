const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
function element() { return { value:'', textContent:'', hidden:false, disabled:false, append(){}, replaceChildren(){}, focus(){}, classList:{toggle(){}}, showModal(){}, close(){} }; }
async function fixture() {
  const elements = new Map(); let resolveKey;
  const context = vm.createContext({
    document: {getElementById(id) {if(!elements.has(id)) elements.set(id,element()); return elements.get(id);},querySelectorAll(){return [];},createElement:element},
    location:{origin:'https://portal.example'},setTimeout(){},DOMException,AbortController,TextDecoder,
    fetch: async (path) => {
      if(path==='/portal/keys' && resolveKey===null) return new Promise(resolve => {resolveKey=resolve;});
      const body = path==='/portal/me' ? {email:'first@example.com',admin:false} : path==='/v1/models' ? {data:[{id:'test-model'}]} : [];
      return {ok:true,status:200,headers:{get:()=> 'application/json'},text:async()=>JSON.stringify(body)};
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
  const bytes=Buffer.from('data: {"choices":[{"delta":{"content":"tail"}}]}');let calls=0;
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
