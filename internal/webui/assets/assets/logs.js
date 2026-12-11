function initLogs({sources: demoSources, frames}, records, detectionsRange) {
  const siNumber = new Intl.NumberFormat('ru-RU', {maximumSignificantDigits: 3});
  function siValue(value, units) {
    let scaled = Math.abs(value), index = 0;
    while (scaled >= 1000 && index < units.length - 1) { scaled /= 1000; index++; }
    return siNumber.format(value / (1000 ** index)) + ' ' + units[index];
  }
  const formatBytes = value => siValue(value, ['B','kB','MB','GB','TB','PB','EB']);
  const formatBitRate = value => siValue(value, ['bit/s','kbit/s','Mbit/s','Gbit/s','Tbit/s','Pbit/s','Ebit/s']);
  function recentRecords(source, start, finish, limit) {
    return (records[source] ?? []).filter(row => row.time >= start && row.time < finish).sort((a,b)=>b.time-a.time).slice(0, limit);
  }

  function explorer() {
    const get = key => document.getElementById('log-' + key);
    const range = detectionsRange;
    const pager = createTablePager(get, render);
    let graph, traffic;
    function loadSources() {
      const select = get('source');
      const isTrafficSource = item => ['nginx_combined','nginx_custom'].includes(item.format) &&
        (item.format === 'nginx_combined' || (item.pattern || '').includes('$request') && item.pattern.includes('$body_bytes_sent'));
      const allNames = [...new Set([...window.logbanSources().map(item => item.name), ...demoSources])];
      const names = [...new Set([...window.logbanSources().filter(isTrafficSource).map(item => item.name), ...demoSources])];
      if (graph && allNames.every((name, i) => select.options[i + 1]?.value === name) && select.length === allNames.length + 1) return;
      const selected = select.value;
      select.options.length = 1;
      for (const name of allNames) select.add(new Option(name, name));
      select.value = allNames.includes(selected) ? selected : '';
      graph?.destroy();
      traffic?.destroy();
      const palette = ['#d78c34', '#10828f', '#9370b5', '#4385f5'];
      const lines = names.map(name => {
        const index = demoSources.indexOf(name);
        return {name, index, color: palette[index < 0 ? palette.length - 1 : index % palette.length]};
      });
      graph = createSeriesChart(get, lines, frames, range, 'Обращений', {rateUnit: 'зап/с', axisUnit: ''});
      traffic = createSeriesChart(key => get('traffic-' + key), lines,
        frames, range, 'Объём ответов', {field:'responseSizes', rateUnit:'bit/s', factor:8,
          rateFormatter:formatBitRate, totalFormatter:formatBytes});
    }
    function element(tag, classes, text) {
      const node = document.createElement(tag);
      node.className = classes;
      node.textContent = text;
      return node;
    }
    function appendLogMessage(row, record) {
      const summary = record.method ? [record.method, record.status, record.path].join(' · ') : record.summary;
      const button = element('button', 'log-disclosure', '');
      button.type = 'button';
      const arrow = element('i', 'bi bi-chevron-down', '');
      arrow.setAttribute('aria-hidden', 'true');
      if (record.method) {
        button.classList.add('log-http-summary');
        button.append(element('span', '', record.method), element('span', '', record.status),
          element('span', 'text-truncate', record.path));
      } else {
        button.append(element('span', 'text-truncate', summary));
      }
      button.append(arrow);
      row.insertCell().append(button);

      const detail = row.parentNode.insertRow();
      detail.hidden = true;
      detail.id = 'log-detail-' + record.id + '-' + record.time;
      const cell = detail.insertCell();
      cell.colSpan = 3;
      cell.append(element('pre', 'log-raw mb-0', record.raw));
      button.setAttribute('aria-controls', detail.id);
      function setExpanded(open) {
        detail.hidden = !open;
        button.setAttribute('aria-expanded', String(open));
        button.setAttribute('aria-label', (open ? 'Свернуть' : 'Раскрыть') + ' строку журнала · ' + summary);
      }
      setExpanded(false);
      button.onclick = () => setExpanded(detail.hidden);
    }
    function render(liveTick = false) {
      const source = get('source').value;
      get('work').hidden = !source;
      graph.draw();
      traffic.draw();
      if (!source || document.getElementById('logs').hidden) return;
      const [start, finish] = range.current();
      const rows = recentRecords(source, start, finish, Number.MAX_SAFE_INTEGER);
      const headers = ['Время', 'IP-адрес', 'Сообщение'];
      const list = get('list');
      const expanded = new Set([...list.querySelectorAll('[aria-expanded="true"][aria-controls]')].map(button => button.getAttribute('aria-controls')));
      const focusedDetail = list.contains(document.activeElement) ? document.activeElement.getAttribute('aria-controls') : null;
      const classes = ['log-time-col', 'log-ip-col', ''];
      const cells = headers.map((text, index) => {
        const cell = element('th', classes[index] + (index === 1 ? ' text-nowrap' : ''), text);
        return cell;
      });
      get('head').replaceChildren(...cells);
      list.replaceChildren();
      for (const record of pager.rows(rows)) {
        const row = list.insertRow();
        row.insertCell().textContent = range.display(record.time);
        const address = row.insertCell();
        address.className = 'text-nowrap';
        address.textContent = record.ip;
        appendLogMessage(row, record);
        const detailId = 'log-detail-' + record.id + '-' + record.time;
        if (expanded.has(detailId)) list.querySelector(`[aria-controls="${CSS.escape(detailId)}"]`)?.click();
      }
      if (focusedDetail) list.querySelector(`[aria-controls="${CSS.escape(focusedDetail)}"]`)?.focus({preventScroll: true});
      if (!rows.length) {
        const cell = list.insertRow().insertCell();
        cell.colSpan = headers.length;
        cell.textContent = 'За выбранный период обращений нет.';
      }
    }
    get('page-size').addEventListener('change', render);
    document.addEventListener('logban-detections-range', event => {
      render(event.detail.liveTick);
    });
    document.addEventListener('logban-timezone', () => render());
    get('source').addEventListener('change', render);
    window.addEventListener('hashchange', () => {
      if (get('chart').getClientRects().length) loadSources();
      render();
    });
    loadSources();
    render();
  }
  explorer();
}
