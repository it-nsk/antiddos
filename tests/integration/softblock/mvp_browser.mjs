import { chromium } from '../../../web/node_modules/playwright/index.mjs';
import { writeFile } from 'node:fs/promises';

const [base, output] = process.argv.slice(2);
const url = base + '/page?view=mvp&value=a%2Bb';
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH || '/usr/bin/google-chrome',
  args: ['--no-proxy-server', '--host-resolver-rules=MAP example.test 127.0.0.1'],
});
try {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  await context.route('**/*', route => {
    const target = new URL(route.request().url());
    return target.origin === base ? route.continue() : route.abort();
  });
  const page = await context.newPage();
  const first = await page.goto(url);
  if (first.status() !== 429) throw Error(`expected CAPTCHA, got ${first.status()}`);
  await page.getByText('Verified', { exact: true }).waitFor();
  const verification = page.waitForResponse(r => r.url() === base + '/__antiddos/verify');
  const landing = page.waitForResponse(r => r.request().isNavigationRequest());
  await page.locator('button[type=submit]').click();
  const verified = await verification;
  const returned = await landing;
  const destination = new URL(verified.headers().location, base).href;
  if (verified.status() !== 303 || destination !== url || returned.url() !== url ||
      returned.status() !== 200 || !(await returned.text()).includes('/page?view=mvp&value=a%2Bb')) {
    throw Error(`unexpected verification/return: ${verified.status()} ${destination}, ${returned.status()} ${returned.url()}`);
  }
  await page.waitForURL(url);

  const cookie = (await context.cookies()).find(c => c.name === '__Host-antiddos_pass');
  if (!cookie?.secure || !cookie.httpOnly) throw Error('missing secure pass cookie');
  const repeat = await page.reload();
  if (repeat.status() !== 200) throw Error(`repeat returned ${repeat.status()}`);
  const result = { challenge: first.status(), verify: verified.status(), final_url: page.url(),
    returned: returned.status(), repeat: repeat.status(), pass_expires_unix: cookie.expires };
  await writeFile(output, JSON.stringify(result, null, 2) + '\n');

  // Retain the same browser session until the actual cookie expiration.
  await new Promise(resolve => setTimeout(resolve, Math.max(0, cookie.expires * 1000 - Date.now() + 1100)));
  const expired = await page.reload();
  result.after_pass_expiry = expired.status();
  result.after_pass_expiry_unix_ms = Date.now();
  await writeFile(output, JSON.stringify(result, null, 2) + '\n');
  if (expired.status() !== 429 || !(await expired.text()).includes('<altcha-widget')) {
    throw Error(`expired pass returned ${expired.status()}`);
  }
} finally {
  await browser.close();
}
