const {test}=require('node:test');
const assert=require('node:assert/strict');
const {aggregate,rate,percentileBound}=require('../static/metrics.js');
test('weighted generation rate excludes request overhead and absent timings',()=>{
 assert.equal(rate(200,2000),100);
 assert.equal(rate(0,0),null);
 const points=aggregate([{day:3600,operation:'chat',metrics:{count:1,decode_tokens:200,decode_ms:2000,decode_count:1}},{day:3600,operation:'chat',metrics:{count:1,decode_tokens:100,decode_ms:2000,decode_count:1}},{day:0,operation:'classifier',metrics:{count:1}},{day:3600,operation:'application_chat',metrics:{count:100}}]);
 assert.deepEqual(points.map(p=>p.count),[1,2]);
 assert.equal(rate(points[1].decode_tokens,points[1].decode_ms),75);
 assert.equal(points[1].decode_count,2);
});
test('4xx rejections remain separate from service failures and application traces',()=>{
 const [p]=aggregate([{day:3600,operation:'chat',metrics:{count:580,classified:580,rejected:95,service_errors:0,errors:95}},{day:3600,operation:'application_chat',metrics:{count:3,errors:3}}]);
 assert.equal(p.count,580); assert.equal(p.service_errors,0); assert.equal(p.rejected,95); assert.equal(p.errors,95);
});

test('P95 overflow remains visible and absent measurements stay unknown',()=>{
 const bounds=[250,500,1000,2500,5000,10000,15000,30000,60000,null];
 assert.equal(percentileBound([9,0,0,0,0,0,0,0,0,1],bounds),60000);
 assert.equal(percentileBound(Array(10).fill(0),bounds),null);
});
