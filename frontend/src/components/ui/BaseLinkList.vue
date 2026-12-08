<script setup lang="ts">
// A short list of destinations (other sites): a heading, then <nav> + <ul>, each row one full-width <a> with the
// label, an optional muted detail line and tag, and a decorative chevron. Rows are links, not buttons, because they
// go somewhere; nothing clickable is nested inside a row. Labels are text only (never HTML), and rel="noopener
// noreferrer" keeps this page's URL (sign-out parameters) out of the other site's Referer.
import { useId } from 'vue';
import BaseIcon from './BaseIcon.vue';
import type { LinkListItem } from './types';

withDefaults(defineProps<{ title: string; items: readonly LinkListItem[]; headingLevel?: 2 | 3 }>(), { headingLevel: 2 });

const headingId = `links-${useId()}`;
</script>

<template>
  <nav class="link-list" :aria-labelledby="headingId">
    <component :is="`h${headingLevel}`" :id="headingId" class="link-list__title">{{ title }}</component>
    <ul class="link-list__items">
      <li v-for="item in items" :key="item.key">
        <a class="link-list__link" :href="item.href" rel="noopener noreferrer">
          <span class="link-list__text">
            <span class="link-list__label">{{ item.label }}</span>
            <span v-if="item.detail" class="link-list__detail">{{ item.detail }}</span>
          </span>
          <span v-if="item.tag" class="link-list__tag">{{ item.tag }}</span>
          <BaseIcon class="link-list__chevron" name="chevron-right" />
        </a>
      </li>
    </ul>
  </nav>
</template>

<style scoped>
.link-list {
  display: grid;
  gap: var(--space-3);
}

.link-list__title {
  font-size: var(--font-size-lg);
}

.link-list__items {
  display: grid;
  gap: var(--space-2);
  margin: 0;
  padding: 0;
  list-style: none;
}

.link-list__link {
  display: flex;
  align-items: center;
  gap: var(--space-3);
  min-height: var(--space-12);
  padding: var(--space-3) var(--space-4);
  border: var(--card-border);
  border-radius: var(--radius-md);
  background: var(--color-surface);
  color: var(--color-text);
  text-decoration: none;
}

.link-list__link:hover {
  border-color: var(--color-border-strong);
  background: var(--color-surface-sunken);
}

.link-list__text {
  display: grid;
  flex: 1;
  min-width: 0;
}

.link-list__label {
  font-weight: var(--font-weight-semibold);
  overflow-wrap: anywhere;
}

.link-list__detail {
  color: var(--color-text-muted);
  font-size: var(--font-size-sm);
  overflow-wrap: anywhere;
}

.link-list__tag {
  flex: none;
  padding: 0 var(--space-2);
  border: var(--border-width) solid var(--color-info-border);
  border-radius: var(--radius-md);
  background: var(--color-info-bg);
  color: var(--color-info-on-bg);
  font-size: var(--font-size-xs);
  font-weight: var(--font-weight-semibold);
}

.link-list__chevron {
  color: var(--color-text-muted);
}
</style>
