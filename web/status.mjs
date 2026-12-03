const known = new Set(['offline_only','planned','unqualified','implemented','tested']);
export const labels=Object.freeze({policy_evaluator:'Policy evaluation',oidc:'OpenID Connect',saml:'SAML',ldap:'LDAP',passkeys:'Passkeys',accounts:'Accounts',sessions:'Sessions',mips:'MIPS integration'});
export function validateReport(data){
 if(!data||typeof data!=='object'||Array.isArray(data)||data.product!=='GoreeCloud Identity'||data.production_ready!==false||typeof data.version!=='string'||!/^\d+\.\d+\.\d+-dev$/.test(data.version)||!data.capabilities||typeof data.capabilities!=='object'||Array.isArray(data.capabilities))throw Error('Invalid preview status');
 const capabilities=Object.fromEntries(Object.keys(labels).map(k=>[k,known.has(data.capabilities[k])?data.capabilities[k]:'unknown']));
 return {version:data.version,capabilities};
}
export async function readStatus(fetcher=fetch){
 const res=await fetcher('/api/v1/status',{cache:'no-store',redirect:'error',credentials:'omit',signal:AbortSignal.timeout(5000)});
 if(!res.ok||!res.headers.get('content-type')?.startsWith('application/json')||!res.body)throw Error('Invalid response');
 const reader=res.body.getReader();let size=0;const chunks=[];
 try{for(;;){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>16384)throw Error('Response too large');chunks.push(value)}}finally{await reader.cancel().catch(()=>{});reader.releaseLock()}
 const bytes=new Uint8Array(size);let offset=0;for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.length}
 return validateReport(JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes)));
}
