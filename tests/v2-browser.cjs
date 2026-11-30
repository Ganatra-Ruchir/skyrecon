const http=require('node:http'), fs=require('node:fs'), path=require('node:path');
const {chromium}=require('playwright');const assert=require('node:assert/strict');
const root=path.resolve(__dirname,'..');
const server=http.createServer((req,res)=>{let file;try{file=path.resolve(root,'.'+decodeURIComponent(new URL(req.url,'http://localhost').pathname));}catch{res.writeHead(400);return res.end();}if(!file.startsWith(root+path.sep)&&file!==root){res.writeHead(403);return res.end();}if(fs.existsSync(file)&&fs.statSync(file).isDirectory())file=path.join(file,'index.html');if(!fs.existsSync(file)){res.writeHead(404);return res.end();}res.setHeader('Content-Type',({'.html':'text/html; charset=utf-8','.js':'application/javascript; charset=utf-8','.css':'text/css; charset=utf-8'})[path.extname(file)]||'application/octet-stream');fs.createReadStream(file).pipe(res);});
(async()=>{let browser;try{await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));browser=await chromium.launch();const context=await browser.newContext({viewport:{width:1440,height:1080},reducedMotion:'reduce'});const p=await context.newPage();p.setDefaultTimeout(15000);const errors=[];p.on('pageerror',e=>errors.push(e.message));

await p.goto('http://127.0.0.1:'+server.address().port+'/console/index.html',{waitUntil:'domcontentloaded'});

   await p.locator('#pasteBox').waitFor();assert.deepEqual(errors,[],'Startup failed');await p.locator('[data-v="cases"]').click();await p.locator('#newCase').click();await p.locator('#caseTitle').fill('Incident review');await p.locator('#caseOwner').fill('Demo analyst');await p.locator('#casePriority').selectOption('high');await p.locator('#caseNotes').fill('Investigate the supplied sample.');await p.locator('#newTask').fill('Verify source');await p.locator('#addTask').click();await p.locator('[data-task]').check();
   const dl=p.waitForEvent('download');await p.locator('#caseReport').click();assert.equal((await dl).suggestedFilename(),'skyrecon-case-handover.md');
   await p.reload();await p.locator('[data-v="cases"]').click();await p.locator('[data-case]').first().click();assert.equal(await p.locator('#caseOwner').inputValue(),'Demo analyst');assert.equal(await p.locator('[data-task]').isChecked(),true);
   await p.locator('#caseSearch').fill('absent');assert.equal(await p.locator('[data-case]').count(),0);await p.locator('#caseSearch').fill('');

const original=await p.evaluate(()=>localStorage.getItem('skyrecon.cases.v1'));
await p.locator('#importCases').setInputFiles({name:'invalid.json',mimeType:'application/json',buffer:Buffer.from('{"version":1,"cases":[{"title":"bad","notes":"'+ 'x'.repeat(20001)+'"}]}')});
await p.locator('#caseStatus').filter({hasText:'Import failed'}).waitFor();assert.match(await p.locator('#caseStatus').innerText(),/Import failed/);assert.equal(await p.evaluate(()=>localStorage.getItem('skyrecon.cases.v1')),original);
const other=await context.newPage();await other.goto(p.url());await other.locator('[data-v="cases"]').click();await other.locator('[data-case]').first().click();await other.locator('#caseOwner').fill('Other tab');
await p.locator('#caseOwner').fill('Stale write');assert.match(await p.locator('#caseStatus').innerText(),/another tab/);assert.equal(await p.evaluate(()=>JSON.parse(localStorage.getItem('skyrecon.cases.v1')).cases[0].owner),'Other tab');await other.close();
await p.reload();await p.locator('[data-v="cases"]').click();assert.equal(await p.locator('[data-case]').count(),1);

assert.doesNotMatch(await p.locator('body').innerText(),/[\u00c2\u00c3]|\u00e2[\u0080-\u00bf\u20ac\u2020\u20ac]/,'UTF-8 labels must render without mojibake');
assert.equal(await p.locator('aside.side').count(),0);
await p.locator('[data-v="ingest"]').click();await p.locator('#loadSample').click();await p.locator('#runIngest').click();await p.locator('#ingestResult .strip').waitFor();await p.locator('[data-v="overview"]').click();await p.locator('.strip .mt').first().waitFor();
await p.locator('.nav-summary').filter({hasText:'Tools'}).click();await p.locator('[data-v="export"]').click();const exportButton=p.locator('[data-dl="ioc"]');assert.equal(await exportButton.count(),1,'CSV export button missing');{const exported=p.waitForEvent('download');await exportButton.click();assert.match((await exported).suggestedFilename(),/\.csv$/);}
await p.locator('[data-v="mail"]').click();await p.locator('#mailDemo').click();assert.equal(await p.locator('#mailRows input').count(),2);await p.locator('#mailSelect').click();p.once('dialog',d=>d.dismiss());await p.locator('#mailTrash').click();assert.equal(await p.locator('#mailRows input').count(),2);p.once('dialog',d=>d.accept());await p.locator('#mailTrash').click();assert.equal(await p.locator('#mailRows input').count(),0);assert.match(await p.locator('#mailStatus').innerText(),/Simulated: 2 moved/);await p.locator('#mailDisconnect').click();assert.match(await p.locator('#mailStatus').innerText(),/Disconnected/);

let trashed=[],calls=[];
await p.route('https://accounts.google.com/gsi/client',r=>r.fulfill({contentType:'application/javascript',body:"window.google={accounts:{oauth2:{hasGrantedAllScopes:()=>true,initTokenClient:c=>({requestAccessToken:()=>c.callback({access_token:'test-token',expires_in:3600})}),revoke:(t,cb)=>cb()}}};"}));
await p.route('https://gmail.googleapis.com/gmail/v1/users/me/**',async r=>{const u=new URL(r.request().url());const path=u.pathname.split('/users/me/')[1];calls.push(path);assert.equal(r.request().headers().authorization,'Bearer test-token');let data;if(path==='profile')data={emailAddress:'test@example.com'};else if(path==='messages'){assert.equal(u.searchParams.get('labelIds'),'SPAM');assert.equal(u.searchParams.get('includeSpamTrash'),'true');data={messages:[{id:'spam-1'},{id:'spam-2'}]};}else if(path.endsWith('/trash')){assert.equal(r.request().method(),'POST');trashed.push(path);data={id:'spam-1',labelIds:['TRASH']};}else {const id=path.split('/')[1];data={id,labelIds:u.searchParams.get('format')==='minimal'&&id==='spam-2'?['INBOX']:['SPAM'],payload:{headers:[{name:'Subject',value:'<img src=x onerror=alert(1)>'},{name:'From',value:'test@example.com'},{name:'Date',value:'Test date'}]}};}await r.fulfill({contentType:'application/json',body:JSON.stringify(data)});});
await p.locator('#mailClient').fill('test-client.apps.googleusercontent.com');await p.locator('#mailConnect').click();await p.waitForFunction(()=>document.querySelectorAll('#mailRows input').length===2);assert.match(await p.locator('#mailAccount').innerText(),/test@example.com/);assert.equal(await p.locator('#mailRows img').count(),0);await p.locator('#mailSelect').click();p.once('dialog',d=>d.accept());await p.locator('#mailTrash').click();await p.locator('#mailStatus').filter({hasText:'1 moved to Trash'}).waitFor();assert.deepEqual(trashed,['messages/spam-1/trash']);assert.equal(await p.locator('#mailRows input').count(),1);await p.locator('#mailDisconnect').click();assert.equal(await p.locator('#mailRows input').count(),0);assert.equal(await p.evaluate(()=>JSON.stringify(localStorage).includes('test-token')),false);

await p.locator('.nav-summary').filter({hasText:'Tools'}).click();await p.locator('[data-v="quick"]').click();await p.locator('#quickExample').click();assert.match(await p.locator('#quickResult').innerText(),/Reply-To domains differ/);assert.match(await p.locator('#quickResult').innerText(),/IP-literal host/);let quickdl=p.waitForEvent('download');await p.locator('#quickReport').click();assert.equal((await quickdl).suggestedFilename(),'skyrecon-content-review.txt');await p.locator('#hashFile').setInputFiles({name:'abc.txt',mimeType:'text/plain',buffer:Buffer.from('abc')});await p.locator('#hashExpected').fill('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');await p.locator('#hashRun').click();await p.locator('#hashResult').filter({hasText:'MATCH — identical hash'}).waitFor();await p.locator('#quickClear').click();assert.equal(await p.locator('#quickResult').innerText(),'');
for(const width of [1440,768,390,320]){await p.setViewportSize({width,height:844});for(const v of ['ingest','overview','indicators','alerts','cases','mail']){await p.locator('[data-v="'+v+'"]').click();const over=await p.evaluate(()=>({width:innerWidth,scroll:document.documentElement.scrollWidth,items:[...document.querySelectorAll('body *')].filter(e=>{const r=e.getBoundingClientRect();return r.width>0&&r.right>innerWidth+2&&!e.closest('.fly,.tw,.toasts,.nav-pop');}).slice(0,8).map(e=>[e.tagName,String(e.className),Math.round(e.getBoundingClientRect().right)])}));assert.ok(over.scroll<=width+2,'Overflow '+v+' at '+width+': '+JSON.stringify(over));}}
assert.deepEqual(errors,[],'Unexpected page errors');await p.setViewportSize({width:390,height:844});await p.waitForTimeout(200);assert.equal(await p.evaluate(()=>document.documentElement.scrollWidth>innerWidth+2),false,'Mobile horizontal overflow');console.log('V2 workflow, exports, reload behavior and mobile checks passed.');

 // Separate authenticated API UI, with synthetic credentials and intercepted network.
 const apiContext=await browser.newContext({viewport:{width:1440,height:900}});
 const apiPage=await apiContext.newPage();
 const backendErrors=[];apiPage.on('pageerror',e=>backendErrors.push(e.message));
 await apiPage.route(/\/static\/app\.(js|css)$/,async route=>{
   const file=new URL(route.request().url()).pathname;
   if(file==='/static/app.js'||file==='/static/app.css'){
     await route.fulfill({path:path.join(root,'app',file.slice(1)),contentType:file.endsWith('.js')?'application/javascript':'text/css'});
   }else await route.continue();
 });
 let releaseSlow,markSlow;
 const slowGate=new Promise(resolve=>{releaseSlow=resolve;});
 const slowStarted=new Promise(resolve=>{markSlow=resolve;});
 await apiPage.route('**/api/**',async route=>{
   const u=new URL(route.request().url());let result;
   if(u.pathname==='/api/auth/login')result={access_token:'synthetic-access',refresh_token:'synthetic-refresh',role:'analyst'};
   else if(u.pathname==='/api/auth/me')result={email:'test@example.invalid',role:'analyst'};
   else if(u.pathname==='/api/stats')result={indicators:0,alerts_open:0,events_24h:0,rules_enabled:0,alerts_total:0,by_severity:{},mitre_coverage:{},top_indicators:[]};
   else if(u.pathname==='/api/search'){
     const q=u.searchParams.get('q');
     if(q==='slow.example.invalid'){markSlow();await slowGate;}
     result={detected_type:'domain',supported:true,stored:{id:'synthetic-id',defanged:q,risk_score:10,severity:'low',effective_confidence:20}};
   }else {await route.fulfill({status:404,contentType:'application/json',body:'{"detail":"Unexpected mock request"}'});return;}
   await route.fulfill({contentType:'application/json',body:JSON.stringify(result)});
 });
 try {
   await apiPage.goto('http://127.0.0.1:'+server.address().port+'/app/static/index.html');
   await apiPage.locator('#email').fill('test@example.invalid');
   await apiPage.locator('#password').fill('synthetic-password');
   await apiPage.locator('#login-btn').click();
   await apiPage.locator('#app').waitFor({state:'visible'});
   const search=apiPage.locator('#global-search'),results=apiPage.locator('#search-results');
   await search.fill('slow.example.invalid');await search.press('Enter');await Promise.race([slowStarted,new Promise((_,reject)=>{const timer=setTimeout(()=>reject(new Error('Slow mock search never started')),10000);timer.unref();})]);
   await search.fill('fast.example.invalid');await search.press('Enter');
   await results.getByText('fast.example.invalid',{exact:true}).waitFor();
   const slowResponse=apiPage.waitForResponse(r=>r.url().includes('slow.example.invalid'));
   releaseSlow();await (await slowResponse).finished();
   // Let the response JSON and UI handlers settle on the next two frames.
   await apiPage.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
   assert.match(await results.innerText(),/fast\.example\.invalid/,'An older search must not replace the latest result');
   await search.fill('edited.example.invalid');
   assert.equal(await results.isVisible(),false,'Editing a query invalidates its previous actions');
   assert.deepEqual(backendErrors,[],'Authenticated UI page errors');
 }finally{releaseSlow();await apiContext.close();}
 console.log('Authenticated dashboard search consistency checks passed.');
}finally{if(browser)await browser.close();await new Promise(resolve=>server.close(resolve));}})().catch(e=>{console.error(e);process.exitCode=1;});
