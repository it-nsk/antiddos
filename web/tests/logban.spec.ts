import {readFileSync,writeFileSync} from 'node:fs';
import {test,expect} from '@playwright/test';
async function login(page:any,user='admin') {
 await page.goto('/');
 await page.getByLabel('Пользователь',{exact:true}).fill(user);
 await page.getByLabel('Пароль',{exact:true}).fill('test-only-long-password');
 await page.getByRole('button',{name:'Войти',exact:true}).click();
 await expect(page.locator('body')).toBeVisible();
 await expect(page.locator('#dashboard-title')).toBeVisible();
}
test('original LogBan layout, real data, navigation, theme and mobile',async({page})=>{
 const errors:string[]=[];page.on('pageerror',e=>errors.push(e.message));
 await login(page);
 await expect(page.getByText('Системные показатели сервера')).toHaveCount(0);
 await expect(page.locator('#hit-chart canvas').first()).toBeVisible();
 for(const section of ['incidents','logs','blocks','sources','rules','actions','allowlist']) {
   await page.goto('/#'+section);
   await expect(page.locator('#'+section)).toBeVisible();
 }
 await page.goto('/#logs');
 await page.locator('#log-source').selectOption('main');
 await expect(page.locator('#log-list')).toContainText('192.0.2.10');
 await page.locator('.log-disclosure').first().click();
 await expect(page.locator('.log-raw').first()).toBeVisible();
 await page.goto('/#incidents');
 await page.locator('#hit-range-toggle').click();
 await page.getByText('За 24 часа',{exact:true}).click();
 const savedRange=await page.evaluate(()=>sessionStorage.getItem('logban-time-range-v1:hit'));
 await page.goto('/#logs');
 await expect(page.locator('#log-chart canvas').first()).toBeVisible();
 await page.goto('/#incidents');
 await page.reload();
 expect(await page.evaluate(()=>sessionStorage.getItem('logban-time-range-v1:hit'))).toBe(savedRange);
 await expect(page.locator('#hit-range-label')).toContainText('–');
 await page.goto('/#rules');
 await expect(page.locator('#rule-status')).toContainText('Пересчёт по архиву недоступен');
 await page.goto('/#dashboard');
 await page.locator('#hit-range-toggle').click();
 await page.locator('#hit-timezone').selectOption('Asia/Novosibirsk');
 await page.locator('#hit-range-form button.btn-primary').click();
 await expect(page.locator('#hit-range-label')).toContainText('UTC+7 · Новосибирск');
 await expect(page.getByText(/Показаны первые .* срабатываний/)).toHaveCount(0);
 await page.screenshot({path:'../runtime/web-e2e/logban-dashboard.png',fullPage:true});
 await page.emulateMedia({colorScheme:'dark'});
 await expect(page.locator('html')).toHaveAttribute('data-bs-theme','dark');
 await page.screenshot({path:'../runtime/web-e2e/logban-dark.png',fullPage:true});
 await page.setViewportSize({width:390,height:844});
 await page.screenshot({path:'../runtime/web-e2e/logban-mobile.png',fullPage:true});
 expect(errors).toEqual([]);
});
test('observation history is not labelled as a removed block',async({page})=>{
 await login(page);await page.goto('/#blocks');
 const observation=page.locator('#block-list tr').filter({hasText:'192.0.2.10'}).first();
 await expect(observation).toContainText('Наблюдение');
 await expect(observation).not.toContainText('Снята');
});
test('blocks can be filtered by rule together with the IP search',async({page})=>{
 await page.route('**/api/dashboard**',async route=>{
  const response=await route.fetch();const body=await response.json();
  if(body.blocks?.length) body.blocks.push({...body.blocks[0],ip:'203.0.113.77',rule:'synthetic-rule'});
  await route.fulfill({response,json:body});
 });
 await login(page);await page.goto('/#blocks');
 await expect(page.locator('#block-rule-filter option[value="synthetic-rule"]')).toHaveCount(1);
 await page.locator('#block-rule-filter').selectOption('synthetic-rule');
 await expect(page.locator('#block-list')).toContainText('203.0.113.77');
 await expect(page.locator('#block-list')).not.toContainText('192.0.2.10');
 await page.locator('#block-search').fill('203.0.113.');
 await expect(page.locator('#block-list')).toContainText('203.0.113.77');
});
test('incident chart stays visible with many rule legend entries', async ({page}) => {
 await page.route('**/api/config', async route => {
  const response = await route.fetch();
  const body = await response.json();
  const template = body.config.rules[0];
  body.config.rules = [...body.config.rules, ...Array.from({length: 40}, (_, index) => ({
   ...template,
   id: `synthetic-chart-rule-${index + 1}`,
  }))];
  await route.fulfill({response, json: body});
 });
 await login(page);
 await page.goto('/#incidents');
 const legend = page.locator('#hit-legend');
 await expect(legend).toBeVisible();
 await expect.poll(async () => legend.evaluate(element => element.scrollHeight > element.clientHeight)).toBe(true);
 const canvas = page.locator('#hit-chart canvas').first();
 await expect(canvas).toBeVisible();
 await expect.poll(async () => canvas.boundingBox()).not.toBeNull();
 expect((await canvas.boundingBox())!.width).toBeGreaterThan(0);
 expect((await canvas.boundingBox())!.height).toBeGreaterThan(0);
 await page.goto('/#dashboard');
 await expect(page.locator('#hit-chart canvas').first()).toBeVisible();
 await page.goto('/#incidents');
 await expect(page.locator('#hit-chart canvas').first()).toBeVisible();
 await page.goto('/#dashboard');
 await expect(page.locator('#hit-chart canvas').first()).toBeVisible();
});
test('log charts stay visible with many synthetic sources', async ({page}) => {
 const errors:string[] = [];
 page.on('pageerror', error => errors.push(error.message));
 await page.route('**/api/config', async route => {
  const response = await route.fetch();
  const body = await response.json();
  body.config.sources = [...body.config.sources, ...Array.from({length: 40}, (_, index) => ({
   id: `synthetic-log-${index + 1}`,
   path: `/tmp/synthetic-log-${index + 1}.log`,
   format: 'nginx_combined',
  }))];
  await route.fulfill({response, json: body});
 });
 await page.route('**/api/dashboard**', async route => {
  const response = await route.fetch();
  const body = await response.json();
  const time = Math.floor(Date.now() / 1000);
  body.source_points = body.config?.sources?.map((source:any) => ({source_id: source.id, points: [{time, requests: 4, bytes: 1024}]})) ??
   Array.from({length: 40}, (_, index) => ({source_id: `synthetic-log-${index + 1}`, points: [{time, requests: 4, bytes: 1024}]}));
  await route.fulfill({response, json: body});
 });
 await login(page);
 await page.goto('/#logs');
 const legends = [page.locator('#log-legend'), page.locator('#log-traffic-legend')];
 for (const legend of legends) {
  await expect(legend).toBeVisible();
  await expect.poll(async () => legend.locator('button').count()).toBeGreaterThan(35);
  await expect.poll(async () => legend.evaluate(element => element.scrollHeight > element.clientHeight)).toBe(true);
 }
 for (const selector of ['#log-chart canvas', '#log-traffic-chart canvas']) {
  const canvas = page.locator(selector).first();
  await expect(canvas).toBeVisible();
  const bounds = await canvas.boundingBox();
  expect(bounds?.width).toBeGreaterThan(0);
  expect(bounds?.height).toBeGreaterThan(0);
 }
 expect(errors).toEqual([]);
});
test('rule edits persist on backend and after reload; server validation stays visible',async({page})=>{
 await login(page);await page.goto('/#rules');
 await page.getByRole('button',{name:'Редактировать homepage',exact:true}).click();
 await page.locator('#rule-path').fill('^/persisted$');
 await page.locator('#rule-save').click();
 await expect(page.locator('#rule-modal')).not.toBeVisible();
 await expect(page.locator('#backend-status')).toContainText('sudo systemctl restart logban');
 let config=await (await page.request.get('/api/config')).json();
 expect(config.config.rules.find((r:any)=>r.id==='homepage').path_regex).toBe('^/persisted$');
 await page.reload();
 await page.getByRole('button',{name:'Редактировать homepage',exact:true}).click();
 await expect(page.locator('#rule-path')).toHaveValue('^/persisted$');
 await page.locator('#rule-path').fill('[');
 await page.locator('#rule-save').click();
 await expect(page.locator('#rule-error')).toBeVisible();
 config=await (await page.request.get('/api/config')).json();
 expect(config.config.rules.find((r:any)=>r.id==='homepage').path_regex).toBe('^/persisted$');
});
test('custom CAPTCHA TTL is shown when editing a soft-block rule',async({page})=>{
 await page.route('**/api/config',async route=>{
  const response=await route.fetch();const body=await response.json();
  body.config.block_mode='hybrid';
  body.config.soft_block={cookie_ttl:'1m',sites:{main:{hosts:['example.test'],log_sources:['main']}}};
  body.config.rules=body.config.rules.map((rule:any,index:number)=>index===0?{...rule,action:'soft_block'}:rule);
  body.daemon.block_mode='hybrid';
  await route.fulfill({response,json:body});
 });
 await login(page);await page.goto('/#rules');
 await page.getByRole('button',{name:'Редактировать homepage',exact:true}).click();
 await expect(page.getByLabel('TTL прохождения CAPTCHA',{exact:true})).toHaveValue('1m');
});
test('duration aliases display as presets while no-op save preserves raw values',async({page})=>{
 let putBody:any;
 await page.route('**/api/config',async route=>{
  const response=await route.fetch();const body=await response.json();
  body.config.block_mode='hybrid';
  body.config.soft_block={cookie_ttl:'86400s',sites:{main:{hosts:['example.test'],log_sources:['main']}}};
  body.config.rules=body.config.rules.map((rule:any,index:number)=>index===0?{...rule,action:'soft_block',block_duration:'86400s',repeat_block_multiplier:2,repeat_block_max_duration:'1440m'}:rule);
  body.daemon.block_mode='hybrid';
  await route.fulfill({response,json:body});
 });
 await page.route('**/api/config/rules',async route=>{ putBody=route.request().postDataJSON(); await route.continue(); });
 await login(page);await page.goto('/#rules');
 await page.getByRole('button',{name:'Редактировать homepage',exact:true}).click();
 await expect(page.locator('#rule-block-duration')).toHaveValue('24h');
 await expect(page.locator('#rule-repeat-max-duration')).toHaveValue('24h');
 await expect(page.locator('#rule-captcha-ttl')).toHaveValue('24h');
 await page.locator('#rule-save').click();
 await expect.poll(()=>putBody?.rules?.homepage?.block_duration).toBe('86400s');
 await expect(putBody.rules.homepage.repeat_block_max_duration).toBe('1440m');
 expect(putBody.cookie_ttl).toBeUndefined();
});
test('custom block duration edit and preset switch are sent explicitly',async({page})=>{
 let putBody:any;
 let configPayload:any;
 await page.route('**/api/config',async route=>{
  const response=await route.fetch();const body=await response.json();
  configPayload=body;
  body.config.block_mode='hybrid';
  body.config.rules=body.config.rules.map((rule:any,index:number)=>index===0?{...rule,action:'nftables'}:rule);
  body.daemon.block_mode='hybrid';
  await route.fulfill({response,json:body});
 });
 await page.route('**/api/config/rules',async route=>{ putBody=route.request().postDataJSON(); await route.fulfill({status:200,contentType:'application/json',body:JSON.stringify(configPayload)}); });
 await login(page);await page.goto('/#rules');
 await page.getByRole('button',{name:'Редактировать homepage',exact:true}).click();
 await page.locator('#rule-block-duration').selectOption('custom');
 await page.locator('#rule-block-duration-custom').fill('3h');
 await page.locator('#rule-save').click();
 await expect.poll(()=>putBody?.rules?.homepage?.block_duration).toBe('3h');
});
test('new progressive rule sends the visible default repeat maximum',async({page})=>{
 let putBody:any;
 await page.route('**/api/config/rules',async route=>{
  putBody=route.request().postDataJSON();
  await route.fulfill({status:200,contentType:'application/json',body:JSON.stringify({config:{revision:'test'},daemon:{}})});
 });
 await login(page);await page.goto('/#rules');
 await page.locator('#rule-add').click();
 await page.locator('#rule-id').fill('progressive-default');
 await page.locator('#rule-action').selectOption('nftables');
 await page.locator('#rule-repeat-enabled').check();
 page.once('dialog',dialog=>dialog.accept());
 await page.locator('#rule-save').click();
 await expect.poll(()=>putBody?.add_rules?.[0]?.repeat_block_max_duration).toBe('24h');
});
test('traffic legend excludes SSH and netfilter sources but journal keeps them',async({page})=>{
 await page.route('**/api/config',async route=>{
  const response=await route.fetch();const body=await response.json();
  body.config.sources.push({id:'sshd',path:'/tmp/sshd.log',format:'syslog_sshd'},{id:'firewall',path:'/tmp/firewall.log',format:'netfilter_log'});
  await route.fulfill({response,json:body});
 });
 await page.route('**/api/dashboard**',async route=>{
  const response=await route.fetch();const body=await response.json();
  body.source_points=[{source_id:'main',points:[{time:Math.floor(Date.now()/1000),requests:1,bytes:100}]}];
  await route.fulfill({response,json:body});
 });
 await login(page);await page.goto('/#logs');
 await expect(page.locator('#log-source option[value="sshd"]')).toHaveCount(1);
 await expect(page.locator('#log-source option[value="firewall"]')).toHaveCount(1);
 await expect(page.locator('#log-traffic-legend')).not.toContainText('sshd');
 await expect(page.locator('#log-traffic-legend')).not.toContainText('firewall');
 await expect(page.locator('#log-traffic-legend')).toContainText('main');
});
test('allowlist persists and a stale revision is rejected',async({page})=>{
 await login(page);await page.goto('/#allowlist');
 await expect(page.locator('#allow-addresses')).toBeVisible();
 await page.locator('#allow-addresses').fill('192.0.2.100\n203.0.113.7');
 await page.locator('#allow-save').click();
 await expect(page.locator('#allow-status')).toContainText('сохранены на сервере');
 await page.reload();
 await expect(page.locator('#allow-addresses')).toHaveValue('192.0.2.100/32\n203.0.113.7/32');
 const session=await (await page.request.get('/api/session')).json();
 const config=await (await page.request.get('/api/config')).json();
 const result=await page.request.put('/api/config/rules',{headers:{'X-CSRF-Token':session.csrf,Origin:new URL(page.url()).origin},data:{revision:config.config.revision,ignore_ips:['192.0.2.100']}});
 expect(result.ok()).toBeTruthy();
 await page.locator('#allow-addresses').fill('203.0.113.9');
 await page.locator('#allow-save').click();
 await expect(page.locator('#allow-status')).toContainText('другим пользователем');
});
test('viewer cannot mutate and logout invalidates session',async({page})=>{
 await login(page,'viewer');await page.goto('/#rules');
 await expect(page.locator('#rule-add')).toBeHidden();
 await expect(page.locator('#rule-list input').first()).toBeDisabled();
 await page.goto('/#allowlist');
 await expect(page.locator('#allow-addresses')).toHaveAttribute('readonly','');
 await page.locator('#logout').click();
 await expect(page.locator('#login-form')).toBeVisible();
 expect((await page.request.get('/api/session')).status()).toBe(401);
});
test('create, toggle and delete rule use the daemon configuration',async({page})=>{
 await login(page);await page.goto('/#rules');
 await page.locator('#rule-add').click();
 await page.locator('#rule-id').fill('ui-created');
 await page.locator('#rule-source').selectOption('main');
 await page.locator('#rule-save').click();
 await expect(page.locator('#rule-modal')).not.toBeVisible();
 const toggle=page.getByRole('switch',{name:'Включено — ui-created',exact:true});
 await toggle.uncheck();
 await expect.poll(async()=>{
   const cfg=await (await page.request.get('/api/config')).json();
   return cfg.config.rules.find((r:any)=>r.id==='ui-created')?.enabled;
 }).toBe(false);
 page.once('dialog',dialog=>dialog.accept());
 await page.getByRole('button',{name:'Удалить ui-created',exact:true}).click();
 await expect(toggle).toHaveCount(0);
 const cfg=await (await page.request.get('/api/config')).json();
 expect(cfg.config.rules.some((r:any)=>r.id==='ui-created')).toBe(false);
});

test('new source is persisted with a disabled monitor rule',async({page})=>{
 const artifact=process.env.LOGBAN_E2E_ARTIFACT || '../runtime/web-e2e';
 const fixture=JSON.parse(readFileSync(artifact+'/fixture.json','utf8'));
 const path=fixture.dir+'/added.log';writeFileSync(path,'');
 await login(page);await page.goto('/#sources');
 await page.locator('#source-add').click();
 await page.locator('#source-name').fill('ui-source');
 await page.locator('#source-path').fill(path);
 await page.locator('#source-format').selectOption('nginx_custom');
 await page.locator('#source-pattern').fill('log_format logban \'$remote_addr [$time_local] "$request" $status $body_bytes_sent $logban_response_origin\';');
 await page.locator('#source-save').click();
 await expect(page.locator('#source-modal')).not.toBeVisible();
 const config=await (await page.request.get('/api/config')).json();
 expect(config.config.sources.find((s:any)=>s.id==='ui-source')?.path).toBe(path);
 expect(config.config.rules.find((r:any)=>r.id==='ui-source-monitor')?.enabled).toBe(false);
});

test('CAPTCHA TTL updates the two setup steps for the selected source', async ({page}) => {
 await page.route('**/api/config',async route=>{
  const response=await route.fetch();const body=await response.json();
  body.config.sources=body.config.sources.map((source:any)=>source.id==='main'?{...source,format:'nginx_custom',log_format:'log_format logban \'$remote_addr [$time_local] "$request" $status $body_bytes_sent $logban_response_origin\';'}:source);
  await route.fulfill({response,json:body});
 });
 await login(page);
 await page.goto('/#rules');
 await page.locator('#rule-add').click();
 await page.locator('#rule-id').fill('captcha-setup-preview');
 await page.locator('#rule-source').selectOption('main');
 await page.locator('#rule-action').selectOption('soft_block');
 const ttl = page.locator('#rule-captcha-ttl');
 await expect(ttl).toBeEnabled();
 await ttl.selectOption('1m');
 await expect(page.locator('#rule-captcha-setup > li')).toHaveCount(2);
 await expect(page.locator('#rule-captcha-source-hint')).toContainText('main');
 await expect(page.locator('#rule-captcha-host')).toBeVisible();
 await expect(page.locator('#rule-captcha-prepare')).toBeVisible();
 await expect(page.locator('#rule-captcha-command')).toContainText('--site main');
 await expect(page.locator('#rule-captcha-command')).toContainText('sudo nano /etc/nginx/nginx.conf');
 await expect(page.locator('#rule-captcha-command')).toContainText('sudo grep -R -n');
 await expect(page.locator('#rule-captcha-command')).toContainText('listen 443 ssl;');
 await expect(page.locator('#rule-captcha-command')).toContainText('server-context.conf');
 await expect(page.locator('#rule-captcha-command')).toContainText('fastcgi-location.conf');
 await expect(page.locator('#rule-captcha-command')).toContainText('access_log');
 await page.locator('#rule-save').click();
 await expect(page.locator('#rule-error')).toContainText('по двум шагам');
});

test('CAPTCHA preparation saves site and source without editing JSON', async ({page}) => {
 await page.route('**/api/config',async route=>{
  const response=await route.fetch();const body=await response.json();
  body.config.sources=body.config.sources.map((source:any)=>source.id==='main'?{...source,format:'nginx_custom',log_format:'log_format logban \'$remote_addr [$time_local] "$request" $status $body_bytes_sent $logban_response_origin\';'}:source);
  await route.fulfill({response,json:body});
 });
 await page.route('**/api/captcha/domains', route => route.fulfill({json:['example.test']}));
 await login(page);
 await page.goto('/#rules');
 await page.locator('#rule-add').click();
 await page.locator('#rule-source').selectOption('main');
 await page.locator('#rule-action').selectOption('soft_block');
 await expect(page.locator('#rule-captcha-domains option[value="example.test"]')).toHaveCount(1);
 await page.locator('#rule-captcha-domains').selectOption('example.test');
 await page.locator('#rule-captcha-subdomains').check();
 await page.locator('#rule-captcha-prepare').click();
 await expect(page.locator('#rule-captcha-prepare-status')).toContainText('Конфигурация сохранена');
 await expect(page.locator('#rule-source')).toHaveValue('main');
 await expect(page.locator('#rule-captcha-command')).toContainText('logban nginx-snippet --config /etc/logban/config.json --site main');
 await expect(page.locator('#rule-captcha-command')).toContainText('/etc/nginx/snippets/logban-main-subdomains');
 await expect(page.locator('#rule-captcha-host')).toHaveValue('example.test');
 await expect(page.locator('#rule-captcha-domain-fields')).toBeHidden();
 const state = await (await page.request.get('/api/config')).json();
 expect(state.config.soft_block.sites.main.hosts).toEqual(['example.test','*.example.test']);
 expect(state.config.sources.some((source:any) => source.id === 'main')).toBeTruthy();
 // Prepare another site without wildcard, then extend it in the same session.
 await page.reload();
 await page.goto('/#rules');
 await page.locator('#rule-add').click();
 await page.locator('#rule-source').selectOption('ui-source');
 await page.locator('#rule-action').selectOption('soft_block');
 await page.locator('#rule-captcha-host').fill('store.test');
 await page.locator('#rule-captcha-prepare').click();
 await expect(page.locator('#rule-captcha-prepare-status')).toContainText('Конфигурация сохранена');
 await expect(page.locator('#rule-captcha-extend-button')).toBeVisible();
 await page.locator('#rule-captcha-extend-button').click();
 await expect(page.locator('#rule-captcha-prepare-status')).toContainText('Поддомены добавлены');
 await expect(page.locator('#rule-captcha-command')).toContainText('logban-ui-source-subdomains');
 const updated = await (await page.request.get('/api/config')).json();
 expect(updated.config.soft_block.sites['ui-source'].hosts).toEqual(['store.test','*.store.test']);
 expect(updated.config.soft_block.sites['ui-source'].log_sources).toEqual(['ui-source']);
});

test('legacy CAPTCHA response marker remains eligible for setup', async ({page}) => {
 await page.route('**/api/config', async route => {
   const response = await route.fetch();
   const payload = await response.json();
   payload.config.sources = payload.config.sources.map((source:any) => source.id === 'main'
     ? {...source, format:'nginx_custom', log_format:'log_format antiddos \'$remote_addr [$time_local] "$request" $status $antiddos_response_origin\';'}
     : source);
   await route.fulfill({response, json:payload});
 });
 await login(page); await page.goto('/#rules');
 await page.locator('#rule-add').click();
 await page.locator('#rule-source').selectOption('main');
 await page.locator('#rule-action').selectOption('soft_block');
 await expect(page.locator('#rule-captcha-setup')).toBeVisible();
 await expect(page.locator('#rule-captcha-source-hint')).toContainText('main');
});

test('existing CAPTCHA site can be reused from the original source', async ({page}) => {
 await page.route('**/api/config', async route => {
   const response = await route.fetch();
   const payload = await response.json();
   payload.config.soft_block = {cookie_ttl:'30m', sites:{main:{hosts:['example.test'],log_sources:['main']}}};
   payload.config.sources = payload.config.sources.map((source:any)=>source.id==='main'?{...source,format:'nginx_custom',log_format:'log_format logban \'$remote_addr [$time_local] "$request" $status $body_bytes_sent $logban_response_origin\';'}:source);
   await route.fulfill({response, json:payload});
 });
 await login(page);
 await page.goto('/#rules');
 await page.locator('#rule-add').click();
 await page.locator('#rule-source').selectOption('main');
 await page.locator('#rule-action').selectOption('soft_block');
 await expect(page.locator('#rule-captcha-source-hint')).toContainText('example.test');
 await expect(page.locator('#rule-captcha-domain-fields')).toBeHidden();
 await expect(page.locator('#rule-captcha-prepare')).toHaveText('Использовать существующий CAPTCHA-сайт');
 let reusePut = 0;
 await page.route('**/api/config/rules', async route => { reusePut++; await route.continue(); });
 await page.locator('#rule-captcha-prepare').click();
 await expect(page.locator('#rule-source')).toHaveValue('main');
 await expect(page.locator('#rule-captcha-prepare-status')).toContainText('Выбран существующий сайт');
 expect(reusePut).toBe(0);
});

test('CAPTCHA TTL is sent when saving a rule for a configured source', async ({page}) => {
 await page.route('**/api/config', async route => {
   const response = await route.fetch();
   const payload = await response.json();
   payload.config.soft_block = {
     cookie_ttl: '1m30s',
     sites: {test: {hosts: ['example.test'], log_sources: ['main']}},
   };
   await route.fulfill({response, json: payload});
 });
 await login(page);
 await page.goto('/#rules');
 await page.locator('#rule-add').click();
 await page.locator('#rule-id').fill('captcha-ttl-edit');
 await page.locator('#rule-source').selectOption('main');
 await page.locator('#rule-action').selectOption('soft_block');
 const ttl = page.locator('#rule-captcha-ttl');
 await expect(ttl).toHaveValue('1m30s');
 await expect(page.locator('#rule-captcha-setup')).toBeVisible();
 await expect(page.locator('#rule-captcha-source-hint')).toContainText('example.test');
 await ttl.selectOption('15m');
 await page.route('**/api/config/rules', route =>
   route.fulfill({status: 400, json: {error: 'Конец проверки отправки формы'}}));
 const save = page.waitForRequest(request =>
   request.method() === 'PUT' && request.url().endsWith('/api/config/rules'));
 await page.locator('#rule-save').click();
 const body = (await save).postDataJSON();
 expect(body.cookie_ttl).toBe('15m');
 expect(body.add_rules[0]).toMatchObject({id: 'captcha-ttl-edit', log_source: 'main', action: 'soft_block'});
 await expect(page.locator('#rule-error')).toContainText('Конец проверки отправки формы');
});
