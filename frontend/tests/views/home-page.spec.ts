// Home lists the applications the admin chose (GET /apps/signed-out): "Your apps" under the profile when signed in.
// The list is fetched on its own, so a failed list never hides the profile; there is no "You were here" tag here.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError, authApi, type UserProfile } from '@/api';
import { messages } from '@/i18n/messages';
import { mountApp, settle, type MountedApp } from '../helpers/app';

const PROFILE: UserProfile = {
  id: 'u1',
  email: 'ana@example.com',
  emailVerified: true,
  displayName: 'Ana',
  mfaEnabled: true,
  roles: [],
  permissions: [],
};

let app: MountedApp | null = null;

beforeEach(() => {
  vi.spyOn(authApi, 'getProfile').mockResolvedValue(PROFILE);
});

afterEach(() => {
  app?.unmount();
  app = null;
  vi.restoreAllMocks();
});

const nav = () => app!.root.querySelector('nav[aria-labelledby]');

describe('home page app list', () => {
  it('shows "Your apps" under the profile, safe links only, no tag', async () => {
    vi.spyOn(authApi, 'signedOutApps').mockResolvedValue([
      { name: 'Suki Rewards', homeUrl: 'https://192.168.0.109:8443/' },
      { name: 'Bad', homeUrl: 'http://evil.example/' },
    ]);
    app = await mountApp('/');
    await settle();
    expect(app.root.textContent).toContain('Ana');
    const heading = app.root.querySelector(`#${nav()!.getAttribute('aria-labelledby')}`);
    expect(heading?.textContent).toBe(messages.signedOutApps.yourApps);
    const links = [...nav()!.querySelectorAll('li > a')];
    expect(links.map((a) => a.getAttribute('href'))).toEqual(['https://192.168.0.109:8443/']);
    expect(links[0]!.textContent).toContain('192.168.0.109:8443');
    expect(links[0]!.getAttribute('rel')).toBe('noopener noreferrer');
    expect(app.root.textContent).not.toContain(messages.signedOutApps.here);
    // The profile card comes first.
    expect(app.root.querySelector('.card')!.compareDocumentPosition(nav()!) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it.each([
    ['fails', () => vi.spyOn(authApi, 'signedOutApps').mockRejectedValue(new ApiError({ status: 429 }))],
    ['is empty', () => vi.spyOn(authApi, 'signedOutApps').mockResolvedValue([])],
  ])('when the list %s, the profile shows and nothing else is added', async (_name, arrange) => {
    arrange();
    app = await mountApp('/');
    await settle();
    expect(app.root.textContent).toContain('Ana');
    expect(app.root.textContent).toContain(messages.home.signOut);
    expect(nav()).toBeNull();
  });
});
