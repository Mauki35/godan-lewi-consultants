// Mobile nav + small UX helpers
const nav = document.getElementById('nav');
const hamburger = document.getElementById('hamburger');
if (hamburger) {
  hamburger.addEventListener('click', () => nav.classList.toggle('show'));
}

// current year
const yearEl = document.getElementById('year');
if (yearEl) yearEl.textContent = new Date().getFullYear();

// booking form constraints
const dateEl = document.getElementById('date');
if (dateEl) {
  const today = new Date();
  today.setHours(0,0,0,0);
  const min = today.toISOString().split('T')[0];
  dateEl.min = min;
}
