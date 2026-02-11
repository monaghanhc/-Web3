import { expect, test, type Page, type Route } from '@playwright/test';

interface MockFeedItem {
  id: string;
  payload: {
    type: string;
    body: string;
    created_at: string;
    issuer: string;
    subject: string;
    key_id: string;
    nonce: string;
  };
  signer: {
    issuer: string;
    subject: string;
    display_name: string;
  };
  verification_status: 'VERIFIED';
}

async function setupMockApi(
  page: Page,
  input: {
    authenticated: boolean;
    seedFeed: MockFeedItem[];
  }
): Promise<void> {
  const feedStore: MockFeedItem[] = [...input.seedFeed];

  await page.route('http://localhost:8787/**', async (route: Route) => {
    const request = route.request();
    const url = new URL(request.url());
    const { pathname } = url;
    const method = request.method();

    if (pathname === '/api/auth/providers' && method === 'GET') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          ok: true,
          providers: [{ id: 'google', issuer: 'https://accounts.google.com' }]
        })
      });
      return;
    }

    if (pathname === '/api/me' && method === 'GET') {
      if (!input.authenticated) {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            authenticated: false,
            verified: false,
            is_admin: false
          })
        });
        return;
      }

      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          authenticated: true,
          verified: true,
          is_admin: false,
          provider: 'google',
          identity: {
            issuer: 'https://accounts.google.com',
            subject: 'mock-user-123'
          }
        })
      });
      return;
    }

    if (pathname === '/feed' && method === 'GET') {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          ok: true,
          feed: feedStore
        })
      });
      return;
    }

    if (pathname === '/events' && method === 'POST') {
      const body = request.postDataJSON() as {
        payload?: {
          type: string;
          body: string;
          created_at: string;
          issuer: string;
          subject: string;
          key_id: string;
          nonce: string;
        };
      };
      const payload = body.payload;
      if (!payload) {
        await route.fulfill({
          status: 400,
          contentType: 'application/json',
          body: JSON.stringify({ ok: false, error: 'invalid_payload' })
        });
        return;
      }

      const id = `event-${feedStore.length + 1}`;
      feedStore.unshift({
        id,
        payload,
        signer: {
          issuer: payload.issuer,
          subject: payload.subject,
          display_name: 'mock-user-123'
        },
        verification_status: 'VERIFIED'
      });

      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          ok: true,
          id,
          verification_status: 'VERIFIED'
        })
      });
      return;
    }

    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ ok: true })
    });
  });
}

test('loads app and shows feed items', async ({ page }) => {
  await setupMockApi(page, {
    authenticated: false,
    seedFeed: [
      {
        id: 'event-seed-1',
        payload: {
          type: 'post',
          body: 'seed feed event',
          created_at: '2026-02-11T12:00:00.000Z',
          issuer: 'https://accounts.google.com',
          subject: 'seed-user',
          key_id: 'seed-key',
          nonce: 'seednonce123456'
        },
        signer: {
          issuer: 'https://accounts.google.com',
          subject: 'seed-user',
          display_name: 'seed-user'
        },
        verification_status: 'VERIFIED'
      }
    ]
  });

  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Tier3Net Signed Feed' })).toBeVisible();
  await expect(page.getByText('seed feed event')).toBeVisible();
});

test('mock login creates a post and shows it in feed', async ({ page }) => {
  await page.addInitScript(() => {
    window.__TIER3NET_E2E_MOCK__ = true;
  });

  await setupMockApi(page, {
    authenticated: true,
    seedFeed: []
  });

  await page.goto('/');
  await page.getByPlaceholder('Write your signed event body...').fill('playwright-created-post');
  await page.getByRole('button', { name: 'Create Signed Event' }).click();

  await expect(page.getByText('playwright-created-post')).toBeVisible();
  await expect(page.getByText('Signed & Verified')).toBeVisible();
});
