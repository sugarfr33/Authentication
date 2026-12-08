// The applications offered after sign-out ("Where to next?"), from GET /apps/signed-out only, never from the query
// string, so the list adds no open redirect. Each homeUrl must pass the post-logout rule too (https, http only for
// loopback, no credentials), or it is left out. The app being left (same origin as hereUrl) comes first with a tag.
// A failed call (429 included) or an empty list leaves `items` empty: the page then shows its single sign-in link.
import { ref } from 'vue';
import { authApi } from '@/api';
import type { LinkListItem } from '@/components/ui';
import { messages } from '@/i18n/messages';
import { safePostLogoutTarget } from '@/router/returnTo';

function originOf(url: string | null | undefined): string | null {
  if (!url) return null;
  try {
    return new URL(url).origin;
  } catch {
    return null;
  }
}

export function useSignedOutApps() {
  const items = ref<LinkListItem[]>([]);
  let started = false;

  /** Loads once per page; `hereUrl` is any URL of the app being left (its registered post-logout URI). */
  async function load(hereUrl: string | null = null): Promise<void> {
    if (started) return;
    started = true;
    try {
      const apps = await authApi.signedOutApps();
      const here = originOf(hereUrl);
      const list: LinkListItem[] = [];
      for (const [index, app] of apps.entries()) {
        const href = safePostLogoutTarget(app.homeUrl);
        if (href === null) continue;
        const url = new URL(href);
        const isHere = here !== null && url.origin === here;
        const item: LinkListItem = { key: `${index}`, label: app.name, detail: url.host, href, ...(isHere ? { tag: messages.signedOutApps.here } : {}) };
        if (isHere) list.unshift(item);
        else list.push(item);
      }
      items.value = list;
    } catch {
      items.value = [];
    }
  }

  return { items, load };
}
