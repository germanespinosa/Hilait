// Puts an eye button in every password box, including those added later by dialogs.
// It shows only what is typed in the box: saved passwords are never sent to the browser.
(() => {
  const EYE = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/><path class="reveal-slash" d="M4 20 20 4"/></svg>';
  function set(input, button, shown) {
    input.type = shown ? 'text' : 'password';
    button.setAttribute('aria-pressed', String(shown));
    button.title = shown ? 'Hide' : 'Show';
    button.setAttribute('aria-label', button.title + ' what you typed');
  }
  function add(input) {
    const wrap = document.createElement('span'), button = document.createElement('button');
    input.dataset.reveal = '';
    input.spellcheck = false; // some browsers send visible text to an online spelling checker
    input.autocapitalize = 'off';
    wrap.className = 'reveal'; button.type = 'button'; button.innerHTML = EYE;
    input.replaceWith(wrap); wrap.append(input, button);
    set(input, button, false);
    button.onmousedown = event => event.preventDefault(); // keep the cursor in the box
    button.onclick = event => { event.preventDefault(); set(input, button, input.type === 'password'); };
  }
  const scan = () => document.querySelectorAll('input[type="password"]:not([data-reveal])').forEach(add);
  // Hidden again when the form is sent or the page goes to the background.
  const hide = root => root.querySelectorAll('.reveal > input[type="text"]').forEach(input => set(input, input.nextElementSibling, false));
  document.addEventListener('submit', event => hide(event.target), true);
  document.addEventListener('visibilitychange', () => { if (document.hidden) hide(document); });
  new MutationObserver(scan).observe(document.documentElement, {childList: true, subtree: true});
  scan();
})();
