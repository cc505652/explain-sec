import { test, expect } from '@playwright/test';

test('IR performs containment and sends for review', async ({ page }) => {
  await page.goto('http://localhost:5173');

  await page.fill('input[type="email"]', 'ir_team@test.com');
  await page.fill('input[type="password"]', 'Test@1234');
  await page.click('button:has-text("Login")');

  await page.waitForSelector('text=IR Dashboard');

  await page.click('text=Isolate Host');

  await expect(page.locator('text=Awaiting Manager Review')).toBeVisible();
});