import { test, expect } from '@playwright/test';

test('Manager overrides urgency', async ({ page }) => {
  await page.goto('http://localhost:5173');

  await page.fill('input[type="email"]', 'manager@test.com');
  await page.fill('input[type="password"]', 'Test@1234');
  await page.click('button:has-text("Login")');

  await page.waitForSelector('text=SOC Manager');

  await page.click('text=Override');

  await page.fill('textarea', 'Critical business impact');

  await page.click('text=Confirm Override');

  await expect(page.locator('text=critical')).toBeVisible();
});