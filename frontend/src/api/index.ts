import { createAuthApi } from './auth';
import { resolveApiBaseUrl } from './config';
import { API_PREFIX, createHttpClient } from './http';

/** The API origin ('' = same origin as the SPA). */
export const apiBaseUrl = resolveApiBaseUrl(import.meta.env.VITE_API_BASE_URL, import.meta.env.PROD);

/** Where the API sends the browser back to resume an OAuth authorization after sign-in (its returnTo). */
export const OAUTH_AUTHORIZE_PATH = `${API_PREFIX}/oauth/authorize`;

/** The app-wide client. Same origin by default (the Vite dev server proxies /api). */
export const http = createHttpClient({ baseUrl: apiBaseUrl });

export const authApi = createAuthApi(http);

/** Lets the app react (clear the profile, go to sign-in) when a silent refresh finds the session over. */
export function onSessionExpired(handler: (() => void) | null): void {
  http.setSessionExpiredHandler(handler);
}

export { ApiError, isApiError } from './errors';
export type { AuthApi } from './auth';
export type { ActiveSession, LoginResult, LogoutParams, LogoutTarget, MfaEnrollment, RegisterInput, SignedOutApp, UserProfile } from './types';
