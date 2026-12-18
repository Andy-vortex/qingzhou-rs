/**
 * Applies the resolved theme to <html data-theme>. Follows the system unless the user (or a URL
 * parameter) picked light or dark.
 */
import { app } from '../state/app.svelte';

export function useTheme(): void {
  $effect(() => {
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    app.systemDark = mq.matches;
    const onChange = (e: MediaQueryListEvent) => (app.systemDark = e.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  });

  $effect(() => {
    document.documentElement.dataset['theme'] = app.resolvedTheme;
  });
}
