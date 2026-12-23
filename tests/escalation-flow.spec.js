import { test, expect } from '@playwright/test';

test('Manager approves escalation to IR', async ({ browser }) => {
  const manager = await browser.newContext();
  const page = await manager.newPage();

  await page.goto('http://localhost:5173');

  await page.fill('input[type="email"]', 'manager@test.com');
  await page.fill('input[type="password"]', 'Test@1234');
  await page.click('button:has-text("Login")');

  await page.waitForSelector('text=Escalation Approval Queue');

  await page.click('text=Approve Escalation');

  await expect(page.locator('text=IR Team')).toBeVisible();
});