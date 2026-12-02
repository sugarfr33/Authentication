<script setup lang="ts">
// Change password (docs/password-reset-and-change.md): POST /auth/change-password with the current and the new
// password. Success revokes every session (this browser and every application) and expires the cookies, so the
// page clears the local profile and asks the user to sign in again.
// An application may link here with ?client_id=...&post_logout_redirect_uri=..., as for /logout: the pair is
// checked by GET /oauth/logout (registered post-logout URI only, nothing changed), and the page then offers a
// link back to that application. Without a valid pair there is no link back, only "Sign in".
import { computed, onMounted, ref } from 'vue';
import { RouterLink, useRoute } from 'vue-router';
import { authApi, type LogoutTarget } from '@/api';
import { BaseAlert, BaseButton, BaseCard, FormErrorSummary, FormField, PasswordInput } from '@/components/ui';
import { useAuthForm, useFocusTarget } from '@/composables/useAuthForm';
import { collectErrors, validateCurrentPassword, validateNewPassword } from '@/forms/validation';
import { format, messages } from '@/i18n/messages';
import { safePostLogoutTarget } from '@/router/returnTo';
import { useSessionStore } from '@/stores/session';

const route = useRoute();
const session = useSessionStore();

const currentPassword = ref('');
const newPassword = ref('');
const confirmPassword = ref('');
const done = ref(false);
const target = ref<LogoutTarget | null>(null);
const { errors, formError, submitting, errorCount, run } = useAuthForm(['currentPassword', 'newPassword', 'confirmPassword'] as const);
const successMessage = useFocusTarget('successEl');

/** One value per parameter, as on /logout: a repeated parameter means no link back. */
function single(raw: unknown): string | null {
  return typeof raw === 'string' && raw.length > 0 ? raw : null;
}

const backLink = computed(() => safePostLogoutTarget(target.value?.redirectTo ?? null));
const appName = computed(() => target.value?.clientId ?? '');

onMounted(async () => {
  const clientId = single(route.query.client_id);
  const postLogoutRedirectUri = single(route.query.post_logout_redirect_uri);
  if (clientId === null || postLogoutRedirectUri === null) return;
  try {
    target.value = await authApi.describeLogout({ clientId, postLogoutRedirectUri });
  } catch {
    // An unknown client or an unregistered URI: the page still works, without a link back.
    target.value = null;
  }
});

function validateConfirmation(): string | null {
  if (confirmPassword.value.length === 0) return messages.validation.confirmPasswordRequired;
  return confirmPassword.value === newPassword.value ? null : messages.validation.passwordsDiffer;
}

async function submit(): Promise<void> {
  await run(
    () =>
      collectErrors({
        currentPassword: validateCurrentPassword(currentPassword.value),
        newPassword: validateNewPassword(newPassword.value, session.profile?.email),
        confirmPassword: validateConfirmation(),
      }),
    async () => {
      await authApi.changePassword(currentPassword.value, newPassword.value);
      currentPassword.value = '';
      newPassword.value = '';
      confirmPassword.value = '';
      session.clear();
      done.value = true;
      await successMessage.focus();
    },
    (error) => {
      // A 400 without field errors is the one "current password is incorrect" answer.
      if (error.status === 400 && Object.keys(error.fieldErrors).length === 0) {
        return { fields: { currentPassword: messages.changePassword.currentWrong }, focus: 'currentPassword' };
      }
      return null;
    },
  );
}
</script>

<template>
  <div class="page page--narrow stack stack--lg">
    <BaseCard :title="messages.changePassword.title" :heading-level="1">
      <div v-if="done" ref="successEl" tabindex="-1">
        <BaseAlert tone="success" live="polite" :title="messages.changePassword.doneTitle">
          <div class="stack">
            <p>{{ messages.changePassword.doneBody }}</p>
            <p v-if="backLink">
              <a :href="backLink">{{ format(messages.changePassword.backToApp, { app: appName }) }}</a>
            </p>
            <p v-else><RouterLink to="/login">{{ messages.changePassword.signIn }}</RouterLink></p>
          </div>
        </BaseAlert>
      </div>
      <form v-else ref="formEl" class="stack" novalidate @submit.prevent="submit">
        <div v-if="formError" ref="alertEl" tabindex="-1">
          <BaseAlert tone="danger" live="assertive">{{ formError }}</BaseAlert>
        </div>
        <FormErrorSummary
          v-if="errorCount >= 2"
          ref="summaryEl"
          :errors="errors"
          :labels="{
            currentPassword: messages.fields.currentPassword,
            newPassword: messages.fields.newPassword,
            confirmPassword: messages.fields.confirmPassword,
          }"
        />
        <p>{{ messages.changePassword.intro }}</p>
        <FormField v-slot="field" :label="messages.fields.currentPassword" :error="errors.currentPassword" required>
          <PasswordInput
            :id="field.id"
            v-model="currentPassword"
            name="currentPassword"
            autocomplete="current-password"
            :described-by="field.describedBy"
            :invalid="field.invalid"
            :required="field.required"
          />
        </FormField>
        <FormField
          v-slot="field"
          :label="messages.fields.newPassword"
          :hint="messages.password.hint"
          :error="errors.newPassword"
          required
        >
          <PasswordInput
            :id="field.id"
            v-model="newPassword"
            name="newPassword"
            autocomplete="new-password"
            show-strength
            :described-by="field.describedBy"
            :invalid="field.invalid"
            :required="field.required"
          />
        </FormField>
        <FormField v-slot="field" :label="messages.fields.confirmPassword" :error="errors.confirmPassword" required>
          <PasswordInput
            :id="field.id"
            v-model="confirmPassword"
            name="confirmPassword"
            autocomplete="new-password"
            :described-by="field.describedBy"
            :invalid="field.invalid"
            :required="field.required"
          />
        </FormField>
        <BaseButton type="submit" block :loading="submitting">{{ messages.changePassword.submit }}</BaseButton>
        <RouterLink to="/">{{ messages.changePassword.cancel }}</RouterLink>
      </form>
    </BaseCard>
  </div>
</template>
