(() => {
  const root = document.documentElement;
  const read = () => { try { return localStorage.getItem('theme'); } catch { return null; } };
  const save = (value) => { try { localStorage.setItem('theme', value); } catch { /* storage is off */ } };

  // Runs before the page is drawn, so the saved theme does not flash.
  const saved = read();
  if (saved === 'light' || saved === 'dark') root.dataset.theme = saved;

  // Replaces the old theme's saved pages right away. See sw.min.js.
  navigator.serviceWorker?.getRegistrations().then((all) => all.forEach((one) => one.update())).catch(() => {});

  document.addEventListener('DOMContentLoaded', () => {
    const isDark = () => (root.dataset.theme || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light')) === 'dark';
    const button = document.querySelector('.theme');
    const label = () => { button.textContent = isDark() ? 'Light' : 'Dark'; };
    label();
    button.hidden = false;
    button.addEventListener('click', () => {
      root.dataset.theme = isDark() ? 'light' : 'dark';
      save(root.dataset.theme);
      label();
    });

    // Lets keyboard users scroll wide code blocks and tables
    for (const box of document.querySelectorAll('pre, table')) {
      if (box.scrollWidth > box.clientWidth) box.tabIndex = 0;
    }

    if (!navigator.clipboard) return;
    for (const block of document.querySelectorAll('.language-bash')) {
      const copy = document.createElement('button');
      copy.type = 'button';
      copy.className = 'copy';
      copy.textContent = 'Copy';
      copy.addEventListener('click', async () => {
        try {
          await navigator.clipboard.writeText(block.querySelector('code').textContent.trimEnd());
          copy.textContent = 'Copied';
        } catch { copy.textContent = 'Failed'; }
        setTimeout(() => { copy.textContent = 'Copy'; }, 1500);
      });
      block.prepend(copy);
    }
  });
})();
