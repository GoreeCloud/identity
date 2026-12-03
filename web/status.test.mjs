import test from 'node:test';
import assert from 'node:assert/strict';
import {validateReport,readStatus} from './status.mjs';
const fixture={product:'GoreeCloud Identity',version:'0.1.0-dev',production_ready:false,capabilities:{oidc:'planned',unknown:'hidden',accounts:'<script>'}};
test('strict preview validation',()=>{const r=validateReport(fixture);assert.equal(r.capabilities.oidc,'planned');assert.equal(r.capabilities.accounts,'unknown');assert.equal(r.capabilities.unknown,undefined);for(const bad of [{...fixture,production_ready:true},{...fixture,product:'Other'},{...fixture,capabilities:[]},{...fixture,version:'latest'}])assert.throws(()=>validateReport(bad))});
test('fetch excludes credentials and redirects',async()=>{const r=await readStatus(async(url,opts)=>{assert.equal(url,'/api/v1/status');assert.equal(opts.credentials,'omit');assert.equal(opts.redirect,'error');return Response.json(fixture)});assert.equal(r.version,'0.1.0-dev')});
test('oversize and wrong content type denied',async()=>{await assert.rejects(readStatus(async()=>new Response('x'.repeat(16385),{headers:{'content-type':'application/json'}})));await assert.rejects(readStatus(async()=>new Response(JSON.stringify(fixture))))});
