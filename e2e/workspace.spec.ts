import { test, expect } from '@playwright/test';

test('overview page loads', async ({ page }) => {
  await page.goto('/');
  await expect(page.getByRole('heading', { name: /overview/i })).toBeVisible();
});

test('can navigate to breach intelligence', async ({ page }) => {
  await page.goto('/');
  await page.getByRole('link', { name: /breach/i }).click();
  await expect(page).toHaveURL(/breach/);
});
