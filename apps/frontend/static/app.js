'use strict';

// All rendering uses textContent: user data never reaches innerHTML (XSS).
(function () {
  const form = document.getElementById('note-form');
  const list = document.getElementById('notes');
  const status = document.getElementById('status');

  function setStatus(msg) {
    status.textContent = msg;
  }

  function render(items) {
    list.replaceChildren();
    if (items.length === 0) {
      const li = document.createElement('li');
      li.className = 'empty';
      li.textContent = 'Todavía no hay notas.';
      list.appendChild(li);
      return;
    }
    for (const n of items) {
      const li = document.createElement('li');
      const h = document.createElement('strong');
      h.textContent = n.title;
      const p = document.createElement('p');
      p.textContent = n.body;
      const t = document.createElement('time');
      t.dateTime = n.createdAt;
      t.textContent = new Date(n.createdAt).toLocaleString();
      li.append(h, p, t);
      list.appendChild(li);
    }
  }

  async function load() {
    try {
      const res = await fetch('/api/v1/notes?limit=50', { credentials: 'same-origin' });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const data = await res.json();
      render(Array.isArray(data.items) ? data.items : []);
    } catch (e) {
      setStatus('No se pudieron cargar las notas.');
    }
  }

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const title = form.title.value.trim();
    const body = form.body.value.trim();
    if (title.length < 1 || title.length > 120 || body.length > 2000) {
      setStatus('Revisá el largo del título (1-120) y del texto (hasta 2000).');
      return;
    }
    try {
      const res = await fetch('/api/v1/notes', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ title, body }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        setStatus(typeof err.message === 'string' ? err.message : 'Error al guardar.');
        return;
      }
      form.reset();
      setStatus('Nota guardada.');
      load();
    } catch (e) {
      setStatus('Error de red.');
    }
  });

  load();
})();
