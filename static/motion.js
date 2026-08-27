(() => {
  const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (reduced) return;

  document.querySelectorAll('.interactive-card').forEach((card) => {
    if (!matchMedia('(hover:hover) and (pointer:fine)').matches) return;
    card.addEventListener('pointermove', (event) => {
      const rect = card.getBoundingClientRect();
      const x = (event.clientX - rect.left) / rect.width - 0.5;
      const y = (event.clientY - rect.top) / rect.height - 0.5;
      card.style.transform = `perspective(900px) rotateX(${(-y * 1.6).toFixed(2)}deg) rotateY(${(x * 1.6).toFixed(2)}deg) translateY(-1px)`;
      card.classList.add('is-hovered');
    }, { passive: true });
    card.addEventListener('pointerleave', () => {
      card.style.transform = '';
      card.classList.remove('is-hovered');
    });
  });

  const sections = [...document.querySelectorAll('.console-section,.profile-grid,.lower-grid,.live-panel')];
  if ('IntersectionObserver' in window) {
    const observer = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.animate([
            { opacity: 0.01, transform: 'translateY(10px)' },
            { opacity: 1, transform: 'translateY(0)' },
          ], { duration: 380, easing: 'cubic-bezier(.2,.8,.2,1)', fill: 'both' });
          observer.unobserve(entry.target);
        }
      });
    }, { threshold: 0.08 });
    sections.forEach((section) => observer.observe(section));
  }

  const links = [...document.querySelectorAll('.sidebar .nav[href^="#"]')];
  if (links.length && 'IntersectionObserver' in window) {
    const targets = links.map((link) => document.querySelector(link.getAttribute('href'))).filter(Boolean);
    const byId = new Map(links.map((link) => [link.getAttribute('href').slice(1), link]));
    const navObserver = new IntersectionObserver((entries) => {
      const visible = entries.filter((entry) => entry.isIntersecting).sort((a, b) => b.intersectionRatio - a.intersectionRatio)[0];
      if (!visible) return;
      links.forEach((link) => link.classList.remove('active'));
      byId.get(visible.target.id)?.classList.add('active');
    }, { rootMargin: '-20% 0px -65% 0px', threshold: [0.05, 0.2, 0.5] });
    targets.forEach((target) => navObserver.observe(target));
  }
})();
