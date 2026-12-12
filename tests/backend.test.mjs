import assert from 'node:assert/strict';
import {generateKeyPairSync,createSign,createVerify} from 'node:crypto';
import worker from '../src/index.js';
const {privateKey,publicKey}=generateKeyPairSync('rsa',{modulusLength:2048});
const {privateKey:googleKey,publicKey:googlePublic}=generateKeyPairSync('rsa',{modulusLength:2048});
const issuer='https://test.cloudflareaccess.com', origin='https://careertrack.example.com';
const env={CF_ACCESS_TEAM_DOMAIN:issuer,CF_ACCESS_AUD:'test-aud',GOOGLE_SHEET_ID:'test-sheet',GOOGLE_CLIENT_EMAIL:'test@example.com',GOOGLE_PRIVATE_KEY:googleKey.export({type:'pkcs8',format:'pem'}).replace(/\n/g,'\\n')};
const enc=o=>Buffer.from(JSON.stringify(o)).toString('base64url');
function signed(claims){const value=enc({alg:'RS256',kid:'test-key'})+'.'+enc(claims);return value+'.'+createSign('RSA-SHA256').update(value).sign(privateKey).toString('base64url');}
const claims={iss:issuer,aud:['test-aud'],email:'owner@example.com',exp:Math.floor(Date.now()/1000)+3600};const jwt=signed(claims);
const fields=['id','company','role','type','status','location','applied','deadline','interview','salary','followup','url','notes'];let rows=[fields];
globalThis.fetch=async (url,init={})=>{url=new URL(url);if(url.hostname==='test.cloudflareaccess.com')return Response.json({keys:[{...publicKey.export({format:'jwk'}),kid:'test-key'}]});if(url.hostname==='oauth2.googleapis.com'){const [a,b,c]=init.body.get('assertion').split('.');assert(createVerify('RSA-SHA256').update(a+'.'+b).verify(googlePublic,Buffer.from(c,'base64url')));assert.equal(JSON.parse(Buffer.from(b,'base64url')).iss,env.GOOGLE_CLIENT_EMAIL);return Response.json({access_token:'mock',expires_in:3600});}assert.equal(init.headers.Authorization,'Bearer mock');const path=decodeURIComponent(url.pathname);if(path.endsWith(':append')){assert.equal(url.searchParams.get('valueInputOption'),'RAW');rows.push(JSON.parse(init.body).values[0]);}else if(path.endsWith(':clear')){const n=Number(path.match(/A(\d+):M/)[1]);rows[n-1]=[];}else if(init.method==='PUT'){const n=Number(path.match(/A(\d+):M/)[1]);rows[n-1]=JSON.parse(init.body).values[0];}else return Response.json({values:rows});return Response.json({});};
async function req(path,method='GET',data,token=jwt,from=origin,e=env){const h={'Origin':from,'Content-Type':'application/json'};if(token)h['Cf-Access-Jwt-Assertion']=token;const r=await worker.fetch(new Request(origin+'/api/'+path,{method,headers:h,...(data?{body:JSON.stringify(data)}:{})}),e);return [r.status,await r.json()];}
assert.equal((await req('database-health','GET',null,''))[0],403);
assert.equal((await req('database-health','GET',null,signed({...claims,aud:['wrong']})))[0],403);
assert.equal((await req('database-health','GET',null,signed({...claims,exp:1})))[0],403);
assert.equal((await req('database-health','GET',null,jwt.slice(0,-8)+'aaaaaaaa'))[0],403);
assert.equal((await req('database-health','GET',null,jwt,origin,{...env,CF_ACCESS_AUD:''}))[0],503);
assert.deepEqual(await req('database-health'),[200,{status:'connected',database:'Google Sheets',applications:0}]);
const app={company:'Test',role:'Placement',type:'Placement',status:'Applied',notes:'=1+1',applied:'2026-12-12'};
assert.equal((await req('applications','POST',app,jwt,'https://other.example'))[0],403);
assert.equal((await req('applications','POST',{...app,applied:'2026-02-30'}))[0],400);
const [code,created]=await req('applications','POST',app);assert.equal(code,201);assert.equal(rows[1][12],'=1+1');
assert.equal((await req('applications'))[1][0].id,created.id);
assert.equal((await req('applications/'+created.id,'PUT',{...app,status:'Assessment'}))[1].status,'Assessment');
assert.equal((await req('applications/'+created.id,'DELETE'))[0],200);
assert.deepEqual(await req('applications'),[200,[]]);
rows=[['bad header']];assert.equal((await req('database-health'))[0],409);
console.log('PASS: signed Access JWT, denied unauthenticated/invalid tokens, Google JWT signature, health, CRUD, raw values, validation, cross-origin denial, schema checks.');
