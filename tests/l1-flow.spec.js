import { test, expect } from '@playwright/test';

test('L1 confirms threat and escalates to L2', async ({ page }) => {
  await page.goto('http://localhost:5173');

  // Login as L1
  await page.fill('input[type="email"]', 'l1@test.com');
  await page.fill('input[type="password"]', '123456');
  await page.click('button:has-text("Login")');

  // Wait dashboard
  await page.waitForSelector('text=SOC L1');

  // Start triage
  await page.click('text=Start Triage');

  // Confirm threat
  await page.click('text=Confirm Threat');

  // Escalate
  await page.click('text=Escalate to L2');

  // Verify
  await expect(page.locator('text=escalation_pending')).toBeVisible();
});