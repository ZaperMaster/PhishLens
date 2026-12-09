type Theme = 'light' | 'dark';

const STORAGE_KEY = 'phishlens-theme';

function systemTheme(): Theme {
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

function storedTheme(): Theme | null {
  try {
    const value = localStorage.getItem(STORAGE_KEY);
    return value === 'light' || value === 'dark' ? value : null;
  } catch {
    return null; // localStorage bloqueado (modo privado estricto)
  }
}

function apply(theme: Theme, button: HTMLButtonElement): void {
  document.documentElement.dataset.theme = theme;
  const next = theme === 'dark' ? 'claro' : 'oscuro';
  button.setAttribute('aria-label', `Cambiar a modo ${next}`);
  button.title = `Cambiar a modo ${next}`;
  const icon = button.querySelector('span');
  if (icon) icon.textContent = theme === 'dark' ? '☀️' : '🌙';
}

/** Botón de tema: respeta la preferencia del sistema hasta que el usuario elige. */
export function initTheme(button: HTMLButtonElement): void {
  apply(storedTheme() ?? systemTheme(), button);
  button.addEventListener('click', () => {
    const theme: Theme = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    apply(theme, button);
    try {
      localStorage.setItem(STORAGE_KEY, theme);
    } catch {
      /* sin persistencia, no pasa nada */
    }
  });
}
