/** link (T31): an action styled as an inline link, for secondary actions next to links (still a <button>). */
export type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger' | 'link';
export type ButtonSize = 'sm' | 'md' | 'lg';
export type Tone = 'info' | 'success' | 'warning' | 'danger';

export interface TableColumn {
  readonly key: string;
  readonly label: string;
  readonly align?: 'start' | 'end';
}

/** Autocomplete tokens the kit accepts on text inputs (WCAG 1.3.5, password managers). */
export type TextAutocomplete =
  | 'off'
  | 'name'
  | 'nickname'
  | 'email'
  | 'username'
  | 'one-time-code'
  | 'tel'
  | 'url';

export type PasswordAutocomplete = 'current-password' | 'new-password';

/** One destination in BaseLinkList: the whole row is a single link. */
export interface LinkListItem {
  readonly key: string;
  readonly label: string;
  /** A second, muted line inside the link (e.g. the host), so it is part of the link's name. */
  readonly detail?: string;
  readonly href: string;
  /** A short text tag shown on the row (e.g. "You were here"). */
  readonly tag?: string;
}
