import { chromium } from '../../../web/node_modules/playwright/index.mjs';

const port = process.argv[2];
const browser = await chromium.launch({executablePath:'/usr/bin/google-chrome', headless:true, args:['--no-sandbox','--no-proxy-server','--host-resolver-rules=MAP *.example.test 127.0.0.1, MAP example.test 127.0.0.1','--ignore-certificate-errors']});
try {
  const context = await browser.newContext({ignoreHTTPSErrors:true});
  await context.route('**/favicon.ico', route => route.fulfill({status:204}));
  const page = await context.newPage();
  page.on('console', message => console.log('browser:', message.type(), message.text()));
  page.on('pageerror', error => console.log('browser error:', error.message));
  page.on('response', response => { if (response.status() >= 400) console.log('browser response:', response.status(), response.url()); });
  const base = `https://city.example.test:${port}`;
  const url = base + '/protected?a=1%2B2';
  const challenge = await page.goto(url, {waitUntil:'domcontentloaded'});
  if (challenge.status() !== 429) throw Error(`challenge ${challenge.status()}`);
  await page.locator('altcha-widget').waitFor();
  await page.getByText('Verified', {exact:true}).waitFor({timeout:30000});
  const verify = page.waitForResponse(r => r.url().includes('/__antiddos/verify'));
  await page.locator('button[type=submit]').click();
  if ((await verify).status() !== 303) throw Error('verification failed');
  await page.waitForURL(url);
  await page.getByText('application /protected?a=1%2B2', {exact:true}).waitFor();
  if ((await page.reload()).status() !== 200) throw Error('same-host pass failed');
  const other = await page.goto(`https://other.example.test:${port}/protected`);
  if (other.status() !== 429) throw Error(`cross-host isolation ${other.status()}`);
  console.log('PASS real browser: challenge, return query, same-host pass, cross-host isolation');
  await new Promise(resolve => setTimeout(resolve, 62000));
  const expiredPass = await page.goto(url, {waitUntil:'domcontentloaded'});
  if (expiredPass.status() !== 429) throw Error(`expired CAPTCHA pass ${expiredPass.status()}`);
  console.log('PASS pass expired while soft block remains active: CAPTCHA required');
  await new Promise(resolve => setTimeout(resolve, 65000));
  const expiredBlock = await page.goto(url, {waitUntil:'domcontentloaded'});
  if (expiredBlock.status() !== 200 || !(await page.textContent('body')).includes('application /protected?a=1%2B2')) {
    throw Error('soft block expiry failed to restore application');
  }
  console.log('PASS soft block expired: original application URL restored');
  await context.close();
} finally { await browser.close(); }
