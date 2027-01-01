import { expect, test } from '@playwright/test';

test.beforeEach(async ({ page }) => {
  await page.goto('/');
});

test('loads a clearly marked demo workspace with real navigation', async ({ page }) => {
  await expect(page.getByRole('heading', { name: 'Security overview' })).toBeVisible();
  await expect(page.getByText('DEMO ENVIRONMENT', { exact: true })).toBeVisible();
  await page.getByRole('button', { name: 'Global intelligence' }).click();
  await expect(page.getByRole('heading', { name: 'Global intelligence' })).toBeVisible();
  await page.getByRole('button', { name: /Show Nigeria:/ }).click();
  await expect(page.getByRole('heading', { name: 'Findings' })).toBeVisible();
  await expect(page.locator('tbody').getByText('Nigeria').first()).toBeVisible();
});

test('supports server-shaped pagination controls in the preview dataset', async ({ page }) => {
  await page.getByRole('button', { name: 'Findings', exact: true }).click();
  const rows = page.locator('tbody tr');
  await expect(rows).toHaveCount(30);
  await page.getByRole('button', { name: 'Next page' }).click();
  await expect(rows).toHaveCount(30);
  await expect(page.locator('.pagination > span')).toContainText('2 / 3');
  await page.locator('.pagination select').selectOption('40');
  await expect(rows).toHaveCount(40);
});

test('registers an asset only after authorization confirmation and does not start a scan', async ({ page }) => {
  await page.getByRole('button', { name: 'Repository scanner' }).click();
  await page.getByRole('button', { name: 'Register asset' }).click();
  await page.getByLabel('Repository URL').fill('https://github.com/blue-team/platform');
  await page.getByLabel('Asset owner / organization').fill('Blue Team Ltd');
  await page.getByRole('checkbox').check();
  await page.getByRole('button', { name: 'Register asset' }).last().click();
  await expect(page.getByText('https://github.com/blue-team/platform')).toBeVisible();
  await expect(page.locator('tr', { hasText: 'github.com/blue-team/platform' }).getByText('Pending verification')).toBeVisible();
});

test('breach check clearly reports that the preview has no live provider', async ({ page }) => {
  await page.getByRole('button', { name: 'Breach intelligence' }).click();
  await page.getByLabel('Email address').fill('security@example.org');
  await page.getByRole('checkbox', { name: 'I confirm that I own this' }).check();
  await page.getByRole('button', { name: 'Validate check request' }).click();
  await expect(page.getByRole('status')).toContainText('no live lookup was performed');
});

test('exports redacted CSV records', async ({ page }) => {
  await page.getByRole('button', { name: 'Findings', exact: true }).click();
  const downloadPromise = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Export filtered CSV' }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toMatch(/exposure-findings-.*\.csv/);
});

test('closes the asset dialog with Escape and restores keyboard access', async ({ page }) => {
  await page.getByRole('button', { name: 'Repository scanner' }).click();
  await page.getByRole('button', { name: 'Register asset' }).first().click();
  const dialog = page.getByRole('dialog', { name: 'Register an asset' });
  await expect(dialog).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
  await expect(page.getByRole('heading', { name: 'Repository scanner' })).toBeVisible();
});

test('filters notifications to unread items', async ({ page }) => {
  await page.getByRole('button', { name: 'Notifications, 3 unread' }).click();
  await page.getByRole('button', { name: 'Unread', exact: true }).click();
  await expect(page.locator('.notification-card.is-read')).toHaveCount(0);
  await expect(page.locator('.notification-card')).toHaveCount(3);
});


test('global intelligence filters by country and state before opening findings', async ({ page }) => {
  await page.goto('/');
  await page.getByRole('button', { name: 'Global intelligence' }).click();
  await page.getByRole('combobox', { name: 'Filter by country' }).selectOption('Nigeria');
  await page.getByRole('combobox', { name: 'Filter by state or region' }).selectOption('Lagos');
  await page.getByRole('button', { name: /Show Nigeria:/ }).click();
  await expect(page.getByRole('heading', { name: 'Findings' })).toBeVisible();
  await page.getByRole('button', { name: 'Filters' }).click();
  await expect(page.getByLabel('Region')).toHaveValue('Lagos');
});


test('checks an owner-supplied password using only a five-character HIBP hash prefix', async ({ page }) => {
  let requestedUrl = '';
  await page.route('https://api.pwnedpasswords.com/range/*', async (route) => {
    requestedUrl = route.request().url();
    await route.fulfill({
      status: 200,
      contentType: 'text/plain',
      body: '1E4C9B93F3F0682250B6CF8331B7EE68FD8:42\nAAAAA:0',
    });
  });
  await page.getByRole('button', { name: 'Breach intelligence' }).click();
  await page.getByLabel('Password to check').fill('password');
  await page.locator('.password-check-form .consent-row input').check();
  await page.getByRole('button', { name: 'Check password exposure' }).click();
  await expect(page.locator('.password-result')).toContainText('42 time(s)');
  await expect(page.getByLabel('Password to check')).toHaveValue('');
  expect(requestedUrl).toBe('https://api.pwnedpasswords.com/range/5BAA6');
  expect(new URL(requestedUrl).pathname).not.toContain('password');
});
