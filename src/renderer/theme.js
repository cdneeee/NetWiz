// Apply the saved preference before styles load, avoiding a flash of the other theme.
// Follow the system until the user chooses a theme.
(function () {
  const key = 'netwiz.theme', system = matchMedia('(prefers-color-scheme: dark)');
  const valid = value => value === 'light' || value === 'dark' ? value : null;
  let preference = null;
  try { preference = valid(localStorage.getItem(key)); } catch { /* Use the system default. */ }

  function apply() {
    const theme = preference || (system.matches ? 'dark' : 'light');
    if (document.documentElement.dataset.theme !== theme) document.documentElement.dataset.theme = theme;
    const toggle = document.getElementById('themeToggle');
    if (toggle) {
      toggle.setAttribute('aria-checked', String(theme === 'dark'));
      toggle.title = theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode';
    }
  }
  apply();
  system.addEventListener('change', () => { if (!preference) apply(); });
  document.addEventListener('DOMContentLoaded', () => {
    document.getElementById('themeToggle').onclick = () => {
      preference = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
      apply();
      try { localStorage.setItem(key, preference); } catch { /* Stays for this session only. */ }
    };
    apply();
  });
})();
