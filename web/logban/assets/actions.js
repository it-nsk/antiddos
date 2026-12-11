function initActions() {
  const builtins = [
    {id:'dry_run', name:'Наблюдение', command:'События фиксируются без выполнения команды.'},
    {id:'nftables', name:'Блокировка nftables', command:'nft add element inet antiddos blocked_ipv4 { <IP> timeout <срок> }'},
    {id:'iptables', name:'Блокировка iptables', command:'ipset add antiddos_blocked_ipv4 <IP> timeout <срок>'},
    {id:'soft_block', name:'Проверка CAPTCHA', command:'CAPTCHA-проверка через Nginx'}
  ];
  const get = id => document.getElementById('action-' + id);
  const modal = bootstrap.Modal.getOrCreateInstance(get('modal'));
  const isAdmin = () => session?.user?.role === 'admin';
  const customActions = () => configState?.config?.actions || [];
  const allActions = () => [...builtins, ...customActions().map(action => ({...action, builtin:false, key:'custom:' + action.id}))];

  window.logbanActions = () => allActions().map(action => ({
    id: action.key || action.id,
    name: action.name,
    command: action.command,
    enabled: true,
    builtin: action.builtin !== false
  }));

  function render() {
    const list = get('list');
    const actions = allActions();
    get('count').textContent = actions.length;
    get('add').hidden = !isAdmin();
    list.replaceChildren();
    for (const action of actions) {
      const row = list.insertRow();
      row.insertCell().textContent = action.name;
      row.insertCell().textContent = 'Включено';
      const command = row.insertCell();
      const code = document.createElement('code');
      code.textContent = action.command;
      command.append(code);
      const controls = row.insertCell();
      controls.className = 'text-end text-nowrap';
      const view = document.createElement('button');
      view.type = 'button'; view.className = 'btn btn-sm btn-outline-secondary me-1';
      const canEdit = action.builtin === false && isAdmin();
      view.textContent = canEdit ? 'Изменить' : 'Просмотр';
      view.onclick = () => open(action, !canEdit);
      controls.append(view);
      if (action.builtin === false && isAdmin()) {
        const remove = document.createElement('button');
        remove.type = 'button'; remove.className = 'btn btn-sm btn-outline-danger'; remove.textContent = 'Удалить';
        remove.onclick = () => removeAction(action);
        controls.append(remove);
      }
    }
    document.dispatchEvent(new Event('logban-actions'));
  }

  function open(action, readonly=false) {
    const editing = action && action.builtin === false;
    const showCustomHelp = !readonly && (!action || editing);
    get('title').textContent = readonly ? 'Просмотр действия' : editing ? 'Редактировать действие' : action ? 'Просмотр встроенного действия' : 'Добавить действие';
    get('name').value = action?.name || '';
    get('command').value = action?.command || '';
    get('name').readOnly = readonly;
    get('command').readOnly = readonly;
    get('save').hidden = readonly;
    get('save').disabled = readonly;
    get('form').dataset.readonly = readonly ? 'true' : 'false';
    get('command-help').hidden = !showCustomHelp;
    get('howto').hidden = !showCustomHelp;
    get('error').hidden = true;
    get('form').dataset.editId = editing ? action.id : '';
    modal.show();
  }

  get('add').onclick = () => open(null);
  get('form').onsubmit = async event => {
    event.preventDefault();
    if (!isAdmin() || get('form').dataset.readonly === 'true') return;
    const name = get('name').value.trim();
    const command = get('command').value.trim();
    const id = get('form').dataset.editId;
    const error = get('error');
    error.hidden = true;
    if (!name || !command) return;
    if (allActions().some(action => action.name.trim().toLocaleLowerCase() === name.toLocaleLowerCase() && action.id !== id)) {
      error.textContent = 'Действие с таким названием уже существует.';
      error.hidden = false;
      return;
    }
    const actions = customActions().map(action => ({...action}));
    if (id) {
      const target = actions.find(action => action.id === id);
      if (!target) { error.textContent = 'Действие больше не существует. Обновите страницу.'; error.hidden = false; return; }
      target.name = name; target.command = command;
    } else {
      const base = name.toLocaleLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'action';
      let actionId = base, suffix = 2;
      while (actions.some(action => action.id === actionId)) actionId = base + '-' + suffix++;
      actions.push({id:actionId, name, command});
    }
    try {
      await saveConfig({actions});
      modal.hide();
      render();
      get('status').textContent = 'Действия сохранены на сервере.';
    } catch (failure) { error.textContent = failure.message; error.hidden = false; }
  };

  async function removeAction(action) {
    if (!isAdmin() || !window.confirm('Удалить действие «' + action.name + '»?')) return;
    try {
      await saveConfig({actions:customActions().filter(item => item.id !== action.id)});
      render();
      get('status').textContent = 'Действие «' + action.name + '» удалено.';
    } catch (error) { get('status').textContent = error.message; }
  }

  render();
  document.addEventListener('logban-config', render);
  document.addEventListener('logban-session', event => { render(); get('add').hidden = event.detail.role !== 'admin'; });
}
