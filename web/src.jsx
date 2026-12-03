import React,{useState} from 'react';
import {createRoot} from 'react-dom/client';
import '../third_party/gc-ui/src/tokens.css';
import '../third_party/gc-ui/src/components.css';
import './style.css';
const labels={policy_evaluator:'Policy evaluation',oidc:'OpenID Connect',saml:'SAML',ldap:'LDAP',passkeys:'Passkeys',accounts:'Accounts',sessions:'Sessions',mips:'MIPS integration'};
function App(){
 const [report,setReport]=useState(null),[message,setMessage]=useState('Not checked'),[busy,setBusy]=useState(false);
 async function check(){setBusy(true);setReport(null);try{const res=await fetch('/api/v1/status',{cache:'no-store',redirect:'error',signal:AbortSignal.timeout(5000)});if(!res.ok)throw Error();const data=await res.json();if(data.product!=='GoreeCloud Identity'||data.production_ready!==false||typeof data.capabilities!=='object'||!data.capabilities)throw Error();setReport(data);setMessage('Development service reachable');}catch{setMessage('Service unavailable or response not recognized');}finally{setBusy(false)}}
 return <main><header><p>GoreeCloud / Identity</p><h1>Identity overview</h1><p>Development console · Not an authentication service</p></header><section className="gc-card"><h2>Connection</h2><p role="status">{message}</p><button className="gc-button" disabled={busy} onClick={check}>{busy?'Checking…':'Check local service'}</button></section><section><h2>Capabilities</h2><dl>{Object.entries(labels).map(([k,v])=><div key={k}><dt>{v}</dt><dd>{report?String(report.capabilities[k]??'unknown').replaceAll('_',' '):'Not verified'}</dd></div>)}</dl></section></main>
}
createRoot(document.getElementById('root')).render(<App/>);
