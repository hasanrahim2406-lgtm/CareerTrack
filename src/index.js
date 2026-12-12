const FIELDS = ['id','company','role','type','status','location','applied','deadline','interview','salary','followup','url','notes'];
const TYPES = ['Apprenticeship','Placement','Internship','Graduate job'];
const STAGES = ['Saved','Preparing','Applied','Assessment','Phone interview','Video interview','Assessment centre','Final interview','Offer received','Offer accepted','Rejected','Withdrawn'];
const encoder = new TextEncoder();
const tokenURL = 'https://oauth2.googleapis.com/token';
const scope = 'https://www.googleapis.com/auth/spreadsheets';
let googleCache, jwksCache;
class HttpError extends Error { constructor(status, message) { super(message); this.status = status; } }
const fail = (status, message) => { throw new HttpError(status, message); };
const json = (data, status=200) => Response.json(data,{status,headers:{'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}});
const b64url = data => btoa(String.fromCharCode(...new Uint8Array(data))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const encodeJSON = obj => b64url(encoder.encode(JSON.stringify(obj)));
const decode64 = s => Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/').padEnd(Math.ceil(s.length/4)*4,'=')), c=>c.charCodeAt(0));
const decodeJSON = s => JSON.parse(new TextDecoder().decode(decode64(s)));
async function authorize(request, env) {
  const issuer = (env.CF_ACCESS_TEAM_DOMAIN || '').trim().replace(/\/$/,'');
  const aud = (env.CF_ACCESS_AUD || '').trim();
  if (!/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/i.test(issuer) || !aud) fail(503,'Access verification is not configured. Set CF_ACCESS_TEAM_DOMAIN and CF_ACCESS_AUD.');
  const token = request.headers.get('Cf-Access-Jwt-Assertion');
  if (!token || token.length>16000) fail(403,'Cloudflare Access login required.');
  try {
    const parts = token.split('.'); if(parts.length!==3) throw Error();
    const header=decodeJSON(parts[0]), claims=decodeJSON(parts[1]);
    const now=Math.floor(Date.now()/1000);
    if(header.alg!=='RS256'||!header.kid||claims.iss!==issuer||!Array.isArray(claims.aud)||!claims.aud.includes(aud)||!Number.isFinite(claims.exp)||claims.exp<=now||(claims.nbf!==undefined&&(!Number.isFinite(claims.nbf)||claims.nbf>now))||!claims.email) throw Error();
    if(env.CF_ACCESS_EMAIL && claims.email.toLowerCase()!==env.CF_ACCESS_EMAIL.trim().toLowerCase()) throw Error();
    if(!jwksCache||jwksCache.issuer!==issuer||jwksCache.expires<Date.now()||!jwksCache.keys.some(k=>k.kid===header.kid)) {
      const r=await fetch(issuer+'/cdn-cgi/access/certs'); if(!r.ok) throw Error();
      const data=await r.json(); jwksCache={issuer,keys:data.keys,expires:Date.now()+300000};
    }
    const jwk=jwksCache.keys.find(k=>k.kid===header.kid); if(!jwk) throw Error();
    const key=await crypto.subtle.importKey('jwk',jwk,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);
    if(!await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,decode64(parts[2]),encoder.encode(parts.slice(0,2).join('.')))) throw Error();
  } catch { fail(403,'Access verification failed. Check your Access policy, team domain and AUD.'); }
}
async function googleToken(env) {
  if(!env.GOOGLE_CLIENT_EMAIL||!env.GOOGLE_PRIVATE_KEY||!env.GOOGLE_SHEET_ID) fail(503,'Missing Google runtime credentials.');
  if(googleCache?.email===env.GOOGLE_CLIENT_EMAIL&&googleCache?.pem===env.GOOGLE_PRIVATE_KEY&&googleCache.expires>Date.now()) return googleCache.token;
  const pem=env.GOOGLE_PRIVATE_KEY.replace(/\\n/g,'\n').trim();
  let key;
  try {
    if(!pem.startsWith('-----BEGIN PRIVATE KEY-----')||!pem.endsWith('-----END PRIVATE KEY-----')) throw Error();
    const der=Uint8Array.from(atob(pem.replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\s/g,'')),c=>c.charCodeAt(0));
    key=await crypto.subtle.importKey('pkcs8',der,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['sign']);
  } catch { fail(503,'Invalid GOOGLE_PRIVATE_KEY. Use the complete private_key, not private_key_id.'); }
  const now=Math.floor(Date.now()/1000);
  const unsigned=encodeJSON({alg:'RS256',typ:'JWT'})+'.'+encodeJSON({iss:env.GOOGLE_CLIENT_EMAIL,scope,aud:tokenURL,iat:now,exp:now+3600});
  const signature=await crypto.subtle.sign('RSASSA-PKCS1-v1_5',key,encoder.encode(unsigned));
  const r=await fetch(tokenURL,{method:'POST',body:new URLSearchParams({grant_type:'urn:ietf:params:oauth:grant-type:jwt-bearer',assertion:unsigned+'.'+b64url(signature)})});
  if(!r.ok) fail(502,'Google rejected service account authentication. Check the email and private key.');
  const data=await r.json(); if(!data.access_token) fail(502,'Google did not return an access token.');
  googleCache={email:env.GOOGLE_CLIENT_EMAIL,pem:env.GOOGLE_PRIVATE_KEY,token:data.access_token,expires:Date.now()+Math.max(0,(Number(data.expires_in)||3600)-120)*1000};
  return data.access_token;
}
async function sheets(env,path,method='GET',body) {
  const token=await googleToken(env);
  const url='https://sheets.googleapis.com/v4/spreadsheets/'+encodeURIComponent(env.GOOGLE_SHEET_ID)+path;
  const r=await fetch(url,{method,headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},...(body===undefined?{}:{body:JSON.stringify(body)})});
  if(!r.ok){if(r.status===401) googleCache=undefined; if(r.status===403||r.status===404) fail(502,'Google Sheets access denied or spreadsheet not found. Enable Sheets API, check the ID and share the sheet with the service account as Editor.'); if(r.status===400) fail(502,'Google Sheets rejected the request. Check the Applications tab and column layout.'); if(r.status===429) fail(503,'Google Sheets usage limit reached. Try again shortly.'); fail(502,'Google Sheets is temporarily unavailable.');}
  return r.json();
}
const range = r => '/values/'+encodeURIComponent('Applications!'+r);
async function readRows(env) {
  const data=await sheets(env,range('A:M')+'?valueRenderOption=FORMATTED_VALUE');
  const values=data.values||[];
  if(FIELDS.some((f,i)=>values[0]?.[i]!==f)) fail(409,'Incorrect sheet headers. Set Applications!A1:M1 to the 13 documented field names in order.');
  const records=[]; const ids=new Set();
  for(let i=1;i<values.length;i++){
    const row=values[i]; if(!row.some(v=>String(v).trim()))continue;
    const record=Object.fromEntries(FIELDS.map((f,j)=>[f,String(row[j]??'')]));
    if(!record.id||ids.has(record.id)) fail(409,'Every nonempty sheet row needs a unique id.');
    ids.add(record.id); records.push({row:i+1,record});
  }
  return records;
}
function validate(input){
  if(!input||typeof input!=='object'||Array.isArray(input)) fail(400,'Expected an application object.');
  const a={}; for(const f of FIELDS.slice(1)){ const v=input[f]??''; if(typeof v!=='string'||v.length>(f==='notes'?12000:2000))fail(400,'Invalid field: '+f);a[f]=v.trim(); }
  if(!a.company||!a.role||!TYPES.includes(a.type)||!STAGES.includes(a.status))fail(400,'Company, role, valid type and status are required.');
  for(const f of ['applied','deadline','interview','followup']){const v=a[f];if(v&&(!/^\d{4}-\d{2}-\d{2}$/.test(v)||!Number.isFinite(Date.parse(v+'T00:00:00Z'))||new Date(v+'T00:00:00Z').toISOString().slice(0,10)!==v))fail(400,'Invalid date: '+f);}
  if(a.url&&!/^https?:\/\//i.test(a.url))fail(400,'Job URL must start with http:// or https://.');
  return a;
}
async function body(request){if(!request.headers.get('Content-Type')?.toLowerCase().startsWith('application/json'))fail(415,'JSON required.');const raw=await request.text();if(raw.length>50000)fail(413,'Request too large.');try{return JSON.parse(raw)}catch{fail(400,'Invalid JSON.')}}
const rowValues = a => [FIELDS.map(f=>a[f]??'')];
export default {async fetch(request,env){
  const url=new URL(request.url), method=request.method;
  if(!url.pathname.startsWith('/api/')&&url.pathname!=='/api')return env.ASSETS.fetch(request);
  try {
    await authorize(request,env);
    if(!['GET','HEAD'].includes(method)&&request.headers.get('Origin')!==url.origin)fail(403,'Cross-origin write blocked.');
    if(url.pathname==='/api/health'&&method==='GET')return json({status:'ok',message:'CareerTrack backend is running'});
    if(url.pathname==='/api/database-health'&&method==='GET'){const rows=await readRows(env);return json({status:'connected',database:'Google Sheets',applications:rows.length});}
    const match=url.pathname.match(/^\/api\/applications(?:\/([^/]+))?$/); if(!match)fail(404,'Not found.');
    const id=match[1]?decodeURIComponent(match[1]):null;
    if(!id&&method==='GET')return json((await readRows(env)).map(x=>x.record).reverse());
    if(!id&&method==='POST'){
      const a={...validate(await body(request)),id:crypto.randomUUID()};
      await readRows(env);
      await sheets(env,range('A:M')+':append?valueInputOption=RAW&insertDataOption=INSERT_ROWS','POST',{values:rowValues(a)});return json(a,201);
    }
    if(id&&['PUT','DELETE'].includes(method)){
      const a=method==='PUT'?{...validate(await body(request)),id}:null;
      const found=(await readRows(env)).find(x=>x.record.id===id); if(!found)fail(404,'Application no longer exists. Refresh and try again.');
      const target=range('A'+found.row+':M'+found.row);
      if(method==='PUT'){await sheets(env,target+'?valueInputOption=RAW','PUT',{values:rowValues(a)});return json(a);}
      await sheets(env,target+':clear','POST',{});return json({deleted:true});
    }
    fail(405,'Method not allowed.');
  } catch(e){return json({error:e instanceof HttpError?e.message:'Unexpected server error. Try again.'},e instanceof HttpError?e.status:500);}
}};
