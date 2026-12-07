function initIncidents({snapshot, rules, frames}, incidents) {
  const get = key => document.getElementById('hit-' + key);
  const minute = 60000;
  const day = 1440 * minute;
  const range = createTimeRange('hit', snapshot, day, draw);
  const graph = createSeriesChart(get, rules, frames, range, 'Срабатываний');
  function draw(liveTick = false) {
    graph.draw();
    if (!liveTick) document.dispatchEvent(new Event('logban-range'));
    document.dispatchEvent(new CustomEvent('logban-detections-range', {detail: {liveTick}}));
  }

  const pager = createTablePager(get, journal);
  const search = document.getElementById('hit-search');
  const ruleSelect = document.getElementById('hit-rule');
  search.addEventListener('input', () => { pager.showRow(0); journal(); });
  ruleSelect.addEventListener('change', () => { pager.showRow(0); journal(); });
  let ruleOptions = [];
  function journal() {
    const query = search.value.trim().toLowerCase();
    const selectedRule = ruleSelect.value;
    const rows = incidents.filter(row => row.hits &&
      (!selectedRule || row.rule.name === selectedRule) &&
      (!query || row.ips.some(ip => ip.toLowerCase().includes(query))));
    rows.sort((a, b) => b.start - a.start);
    const list = get('list');
    list.replaceChildren();
    const names = [...new Set(incidents.filter(row => row.hits).map(row => row.rule.name))].sort((a, b) => a.localeCompare(b, 'ru'));
    if (names.join('\u0000') !== ruleOptions.join('\u0000')) {
      ruleOptions = names;
      ruleSelect.replaceChildren(new Option('Все правила', ''), ...names.map(name => new Option(name, name)));
      ruleSelect.value = selectedRule;
    }
    for (const row of pager.rows(rows)) {
      const tr = list.insertRow();
      const start = range.format(row.start).replace(' ', ', ') + ' ' + range.timeZone();
      const avg = row.blocked ? (row.delay / row.blocked / 1000).toLocaleString('ru-RU', {maximumFractionDigits: 2}) + ' с' : '—';
      for (const value of [start, row.rule.name, row.hits]) tr.insertCell().textContent = value;
      const addresses = document.createElement('div');
      addresses.className = 'overflow-auto small';
      addresses.style.maxHeight = '10rem';
      for (const ip of row.ips) {
        const line = document.createElement('div');
        line.className = 'text-nowrap';
        line.textContent = ip;
        addresses.append(line);
      }
      tr.insertCell().append(addresses);
      for (const value of [row.requests, row.blocked ?? '—', avg]) tr.insertCell().textContent = value;
    }
    if (!rows.length) {
      const cell = list.insertRow().insertCell();
      cell.colSpan = 7;
      cell.textContent = query || selectedRule ? 'По заданным фильтрам срабатываний нет.' : 'Срабатываний пока нет.';
    }
  }
  function refresh(liveTick = false) {
    draw(liveTick);
    // Re-render on every data refresh so rows from an older UI version cannot
    // leave disclosure/details markup in the table after an upgrade.
    journal();
  }
  document.addEventListener('logban-data', () => refresh(true));
  refresh();
  return range;
}
