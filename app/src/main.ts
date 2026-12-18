import { mount } from 'svelte';
import './styles/tokens.css';
import './styles/base.css';
import { parseUrl } from './lib/url';
import App from './App.svelte';
import ToastView from './views/ToastView.svelte';

const options = parseUrl(window.location.search);
const root = document.documentElement;
if (options.reduceMotion) root.dataset['motion'] = 'reduce';
/* Screenshots: a frozen clock and no motion, so every capture shows the settled state. */
if (options.freeze) root.dataset['motion'] = 'still';
if (options.reduceTransparency) root.dataset['transparency'] = 'reduce';
if (options.frame) root.dataset['frame'] = options.frame;
/* Set the theme before the first paint; App keeps it in sync afterwards. */
const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
root.dataset['theme'] = options.theme === 'dark' || (options.theme !== 'light' && prefersDark) ? 'dark' : 'light';

const target = document.getElementById('app')!;
const component = options.view === 'toast' ? ToastView : App;

mount(component, { target, props: { options } });
