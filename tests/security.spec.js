import { test, expect } from '@playwright/test';

test('Unauthorized user cannot access governance actions', async ({ page }) => {
  await page.goto('http://localhost:5173');

  await page.fill('input[type="email"]', 'analyst1@test.com');
  await page.fill('input[type="password"]', 'Test@1234');
  await page.click('button:has-text("Login")');

  // L1 should NOT see override
  await expect(page.locator('text=Override')).toHaveCount(0);
});