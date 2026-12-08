<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import { RouterLink, useRouter } from 'vue-router';
import { BaseAlert, BaseButton, BaseCard, BaseLinkList, BaseSpinner } from '@/components/ui';
import { useSignedOutApps } from '@/composables/useSignedOutApps';
import { useToast } from '@/composables/useToast';
import { describeError } from '@/i18n/errors';
import { format, messages } from '@/i18n/messages';
import { useSessionStore } from '@/stores/session';

const session = useSessionStore();
const router = useRouter();
const toast = useToast();
const loadError = ref<string | null>(null);
const signingOut = ref(false);

async function load(): Promise<void> {
  loadError.value = null;
  try {
    await session.load();
  } catch (error) {
    loadError.value = describeError(error);
  }
}

async function signOut(): Promise<void> {
  signingOut.value = true;
  try {
    await session.signOut();
    toast.show(messages.home.signedOutToast, { tone: 'success' });
    await router.replace({ name: 'login' });
  } catch (error) {
    toast.show(describeError(error), { tone: 'danger' });
  } finally {
    signingOut.value = false;
  }
}

// The route guard already loaded the session (requiresAuth); load() here is only the retry button.

// The applications the admin listed (same list as the sign-out page, no "You were here": no app context here).
// Fetched on its own once the session is known, so a failed list never hides the profile: it just shows nothing.
const nextApps = useSignedOutApps();
const sessionKnown = computed(() => session.status === 'authenticated' || session.status === 'anonymous');
watch(
  sessionKnown,
  (known) => {
    if (known) void nextApps.load();
  },
  { immediate: true },
);
</script>

<template>
  <div class="page page--narrow stack stack--lg">
    <h1>{{ messages.home.title }}</h1>

    <BaseSpinner v-if="session.status === 'loading'" :label="messages.home.checking" size="lg" />

    <BaseAlert v-else-if="loadError" tone="danger" live="assertive" :title="messages.home.loadFailed">
      <div class="stack">
        <p>{{ loadError }}</p>
        <div class="cluster">
          <BaseButton variant="secondary" size="sm" @click="load">{{ messages.home.retry }}</BaseButton>
        </div>
      </div>
    </BaseAlert>

    <BaseCard v-else-if="session.isAuthenticated && session.profile" :title="format(messages.home.signedInAs, { name: session.profile.displayName })">
      <dl class="details">
        <dt>{{ messages.home.email }}</dt>
        <dd>{{ session.profile.email }}</dd>
        <dt>{{ messages.home.roles }}</dt>
        <dd>{{ session.profile.roles.length > 0 ? session.profile.roles.join(', ') : messages.home.noRoles }}</dd>
        <dt>{{ messages.home.mfa }}</dt>
        <dd>{{ session.profile.mfaEnabled ? messages.account.mfaOn : messages.account.mfaOff }}</dd>
      </dl>
      <p v-if="!session.profile.mfaEnabled"><RouterLink :to="{ name: 'mfa-enroll' }">{{ messages.account.setUpMfa }}</RouterLink></p>
      <p><RouterLink :to="{ name: 'change-password' }">{{ messages.account.changePassword }}</RouterLink></p>
      <template #footer>
        <BaseButton variant="secondary" :loading="signingOut" @click="signOut">{{ messages.home.signOut }}</BaseButton>
      </template>
    </BaseCard>

    <template v-else-if="session.status === 'anonymous'">
      <BaseAlert tone="info">
        <div class="stack">
          <p>{{ messages.home.signedOut }}</p>
          <p v-if="nextApps.items.value.length === 0"><RouterLink :to="{ name: 'login' }">{{ messages.login.submit }}</RouterLink></p>
        </div>
      </BaseAlert>
      <template v-if="nextApps.items.value.length > 0">
        <BaseLinkList :title="messages.signedOutApps.title" :items="nextApps.items.value" />
        <p><RouterLink :to="{ name: 'login' }">{{ messages.signedOutApps.signIn }}</RouterLink></p>
      </template>
    </template>

    <!-- Outside the v-if chain above; loading and error states stay as they were. -->
    <BaseLinkList
      v-if="!loadError && session.isAuthenticated && session.profile && nextApps.items.value.length > 0"
      :title="messages.signedOutApps.yourApps"
      :items="nextApps.items.value"
    />
  </div>
</template>
