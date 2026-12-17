/* In-app replacement for window.confirm/prompt, both resolving a promise. */
(function () {
  const $ = (id) => document.getElementById(id);

  let resolveCurrent = null;

  function close(value) {
    $('askModal').hidden = true;
    $('askInput').value = '';
    $('askField').hidden = true;
    $('askConfirm').classList.remove('danger');
    const resolve = resolveCurrent;
    resolveCurrent = null;
    resolve?.(value);
  }

  function open({ title, message, label, value = '', confirmLabel = 'OK', danger = false, withInput, required = false, maxLength }) {
    // A second dialog while one is open would strand the first one's promise.
    if (resolveCurrent) close(null);

    $('askTitle').textContent = title;
    $('askMessage').textContent = message || '';

    const confirm = $('askConfirm');
    confirm.textContent = confirmLabel;
    confirm.classList.toggle('danger', !!danger);
    confirm.disabled = false;

    const input = $('askInput');
    $('askField').hidden = !withInput;
    input.required = withInput && required;
    if (withInput && maxLength) input.maxLength = maxLength; else input.removeAttribute('maxlength');
    input.oninput = () => { confirm.disabled = input.required && !input.value.trim(); };

    if (withInput) {
      $('askLabel').textContent = label || '';
      input.value = value;
      input.oninput();
    }

    $('askModal').hidden = false;
    (withInput ? input : confirm).focus();
    if (withInput && value) input.select();

    return new Promise((resolve) => {
      resolveCurrent = resolve;
    });
  }

  function wire() {
    $('askCancel').onclick = () => close(null);
    $('askConfirm').onclick = () => {
      if (!$('askField').hidden && $('askInput').required && !$('askInput').value.trim()) { $('askInput').focus(); return; }
      close($('askField').hidden ? true : $('askInput').value.trim());
    };

    $('askInput').onkeydown = (event) => {
      if (event.key !== 'Enter' || event.isComposing || event.keyCode === 229) return;
      event.preventDefault();
      $('askConfirm').click();
    };

    // Escape and a click on the backdrop both mean no, as everywhere else.
    $('askModal').onkeydown = (event) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        event.stopPropagation();
        close(null);
      }
    };
    $('askModal').onclick = (event) => {
      if (event.target === $('askModal')) close(null);
    };
  }

  document.addEventListener('DOMContentLoaded', wire);

  window.Ask = {
    confirm: (options) => open({ ...options, withInput: false }).then((value) => value === true),
    prompt: (options) => open({ ...options, withInput: true })
  };
})();
