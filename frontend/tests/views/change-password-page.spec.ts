// Change password page (/account/password): signed in only; checks the three fields before sending; posts the current
// and the new password; on success clears the local session and asks to sign in again; offers a link back to an
// application only for a client and post-logout URI that GET /oauth/logout accepted (as /logout does).
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError, authApi, type UserProfile } from '@/api';
import { format, messages } from '@/i18n/messages';
import { input, mountApp, settle, submit, type, type MountedApp } from '../helpers/app';

const PROFILE: UserProfile = {
  id: 'u1',
  email: 'ana@example.com',
  emailVerified: true,
  displayName: 'Ana',
  mfaEnabled: false,
  roles: [],
  permissions: [],
};
const BACK = 'https://192.168.0.109/signed-out';
const LINK = `/account/password?client_id=suki-rewards&post_logout_redirect_uri=${encodeURIComponent(BACK)}`;
const NEW_PASSWORD = 'a brand new password';

let app: MountedApp | null = null;

beforeEach(() => {
  vi.spyOn(authApi, 'getProfile').mockResolvedValue(PROFILE);
  vi.spyOn(authApi, 'describeLogout').mockResolvedValue({ clientId: 'suki-rewards', redirectTo: BACK });
});

afterEach(() => {
  app?.unmount();
  app = null;
  vi.restoreAllMocks();
});

const text = () => app!.root.textContent ?? '';

async function fill(current: string, next: string, again: string): Promise<void> {
  await type(input(app!.root, messages.fields.currentPassword), current);
  await type(input(app!.root, messages.fields.newPassword), next);
  await type(input(app!.root, messages.fields.confirmPassword), again);
}

describe('change-password page', () => {
  it('needs a signed-in user: an anonymous visitor goes to sign-in and comes back here', async () => {
    vi.spyOn(authApi, 'getProfile').mockRejectedValue(new ApiError({ status: 401 }));
    app = await mountApp(LINK);
    expect(app.router.currentRoute.value.name).toBe('login');
    expect(app.router.currentRoute.value.query.returnTo).toBe(LINK);
  });

  it('has labelled password fields with the right autocomplete and says it signs out everywhere', async () => {
    app = await mountApp('/account/password');
    expect(input(app.root, messages.fields.currentPassword).getAttribute('autocomplete')).toBe('current-password');
    expect(input(app.root, messages.fields.newPassword).getAttribute('autocomplete')).toBe('new-password');
    expect(input(app.root, messages.fields.confirmPassword).getAttribute('autocomplete')).toBe('new-password');
    expect(app.root.querySelector('form')?.hasAttribute('novalidate')).toBe(true);
    expect(text()).toContain(messages.changePassword.intro);
  });

  it('checks the fields before sending anything', async () => {
    const change = vi.spyOn(authApi, 'changePassword').mockResolvedValue(undefined);
    app = await mountApp('/account/password');
    await submit(app.root);
    expect(change).not.toHaveBeenCalled();
    expect(text()).toContain(messages.validation.passwordRequired);
    expect(text()).toContain(messages.validation.newPasswordRequired);
    expect(text()).toContain(messages.validation.confirmPasswordRequired);
  });

  it('refuses two different new passwords without a request', async () => {
    const change = vi.spyOn(authApi, 'changePassword').mockResolvedValue(undefined);
    app = await mountApp('/account/password');
    await fill('the old password', NEW_PASSWORD, 'another new password');
    await submit(app.root);
    expect(change).not.toHaveBeenCalled();
    expect(text()).toContain(messages.validation.passwordsDiffer);
  });

  it('changes the password, clears the session and links back to the registered application', async () => {
    const change = vi.spyOn(authApi, 'changePassword').mockResolvedValue(undefined);
    app = await mountApp(LINK);
    expect(authApi.describeLogout).toHaveBeenCalledWith({ clientId: 'suki-rewards', postLogoutRedirectUri: BACK });
    await fill('the old password', NEW_PASSWORD, NEW_PASSWORD);
    await submit(app.root);
    expect(change).toHaveBeenCalledWith('the old password', NEW_PASSWORD);
    expect(app.session.isAuthenticated).toBe(false);
    expect(text()).toContain(messages.changePassword.doneTitle);
    const back = [...app.root.querySelectorAll('a')].find((a) => a.textContent?.includes(format(messages.changePassword.backToApp, { app: 'suki-rewards' })));
    expect(back?.getAttribute('href')).toBe(BACK);
    const active = document.activeElement as HTMLElement | null;
    expect(active?.getAttribute('tabindex')).toBe('-1');
    expect(active?.textContent).toContain(messages.changePassword.doneTitle);
  });

  it('offers no link back when the application or its URI is not accepted', async () => {
    vi.spyOn(authApi, 'describeLogout').mockRejectedValue(new ApiError({ status: 400 }));
    vi.spyOn(authApi, 'changePassword').mockResolvedValue(undefined);
    app = await mountApp('/account/password?client_id=evil&post_logout_redirect_uri=https%3A%2F%2Fevil.example%2F');
    await fill('the old password', NEW_PASSWORD, NEW_PASSWORD);
    await submit(app.root);
    expect(text()).toContain(messages.changePassword.doneTitle);
    expect([...app.root.querySelectorAll('a')].some((a) => a.getAttribute('href')?.includes('evil.example'))).toBe(false);
    expect(text()).toContain(messages.changePassword.signIn);
  });

  it('without a client asks the server nothing and offers sign-in', async () => {
    vi.spyOn(authApi, 'changePassword').mockResolvedValue(undefined);
    app = await mountApp('/account/password');
    expect(authApi.describeLogout).not.toHaveBeenCalled();
    await fill('the old password', NEW_PASSWORD, NEW_PASSWORD);
    await submit(app.root);
    expect(text()).toContain(messages.changePassword.signIn);
  });

  it('shows a wrong current password under that field and keeps the user signed in', async () => {
    vi.spyOn(authApi, 'changePassword').mockRejectedValue(new ApiError({ status: 400, title: 'The current password is incorrect.' }));
    app = await mountApp('/account/password');
    await fill('not my password', NEW_PASSWORD, NEW_PASSWORD);
    await submit(app.root);
    await settle();
    expect(text()).toContain(messages.changePassword.currentWrong);
    expect(text()).not.toContain(messages.changePassword.doneTitle);
    expect(app.session.isAuthenticated).toBe(true);
    expect(document.activeElement?.getAttribute('name')).toBe('currentPassword');
  });

  it('shows the API policy errors for the new password', async () => {
    vi.spyOn(authApi, 'changePassword').mockRejectedValue(
      new ApiError({ status: 400, title: 'The new password is not allowed.', fieldErrors: { newPassword: ['This password is too common.'] } }),
    );
    app = await mountApp('/account/password');
    await fill('the old password', NEW_PASSWORD, NEW_PASSWORD);
    await submit(app.root);
    expect(text()).toContain('This password is too common.');
  });

  it('is linked from the account page', async () => {
    app = await mountApp('/');
    const link = [...app.root.querySelectorAll('a')].find((a) => a.textContent?.trim() === messages.account.changePassword);
    expect(link?.getAttribute('href')).toBe('/account/password');
  });
});
