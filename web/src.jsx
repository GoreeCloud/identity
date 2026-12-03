import React,{useState} from 'react';
import {createRoot} from 'react-dom/client';
import '../third_party/gc-ui/src/tokens.css';
import '../third_party/gc-ui/src/components.css';
import './style.css';
import {labels,readStatus} from './status.mjs';
const sections={Overview:['accounts','sessions','passkeys'],Applications:['oidc','saml','ldap'],Security:['policy_evaluator','mips']};
function App(){
 const [report,setReport]=useState(null),[message,setMessage]=useState('Not checked'),[busy,setBusy]=useState(false),[section,setSection]=useState('Overview');
 async function check(){setBusy(true);setReport(null);try{setReport(await readStatus());setMessage('Development service reachable')}catch{setMessage('Service unavailable or response not recognized')}finally{setBusy(false)}}
 return <main><header><p className="eyebrow">GoreeCloud / Identity</p><h1>Identity workspace</h1><p>Development preview · Sign-in is not available</p></header>
 <nav aria-label="Workspace">{Object.keys(sections).map(v=><button className="gc-button" key={v} aria-pressed={section===v} onClick={()=>setSection(v)}>{v}</button>)}</nav>
 <section className="gc-card connection"><div><h2>Connection</h2><p role="status">{message}{report?' · '+report.version:''}</p></div><button className="gc-button" disabled={busy} onClick={check}>{busy?'Checking…':'Check service'}</button></section>
 <section aria-labelledby="section-heading"><h2 id="section-heading">{section}</h2><div className="capabilities">{sections[section].map(k=><article className="gc-card" key={k}><h3>{labels[k]}</h3><p>{report?report.capabilities[k].replaceAll('_',' '):'Not verified'}</p></article>)}</div></section>
 <footer><p>This console does not collect credentials or modify accounts.</p></footer></main>
}
createRoot(document.getElementById('root')).render(<App/>);
