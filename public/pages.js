'use strict';

/* Copy buttons for click-to-copy values on /developer and /brand. */
(function () {
  var nodes = document.querySelectorAll('[data-copy]');
  if (!nodes.length) return;

  function flash(button, text) {
    if (!button.dataset.label) button.dataset.label = button.textContent;
    button.textContent = text;
    clearTimeout(button._timer);
    button._timer = setTimeout(function () {
      button.textContent = button.dataset.label;
    }, 1200);
  }

  Array.prototype.forEach.call(nodes, function (button) {
    button.addEventListener('click', function () {
      var value = button.getAttribute('data-copy') || '';

      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(value).then(function () {
          flash(button, 'OK');
        }, function () {
          flash(button, 'FAIL');
        });
        return;
      }

      var area = document.createElement('textarea');
      area.value = value;
      area.setAttribute('readonly', 'readonly');
      area.style.position = 'fixed';
      area.style.left = '-9999px';
      document.body.appendChild(area);
      area.select();
      try {
        document.execCommand('copy');
        flash(button, 'OK');
      } catch (err) {
        flash(button, 'FAIL');
      }
      document.body.removeChild(area);
    });
  });
})();
