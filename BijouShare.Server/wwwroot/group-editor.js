'use strict';

const expandedGroups = new Set();
const groupEdits = new Map();

function resetGroupWorkspace() {
  expandedGroups.clear();
  groupEdits.clear();
}

function groupCount(count, noun) {
  return `${count} ${noun}${count === 1 ? '' : 's'}`;
}

function groupButton(action, label, options = {}) {
  return `<button type="button" class="${options.style ?? 'quiet'}" data-group-action="${action}"${options.ruleId ? ` data-rule-id="${escapeHtml(options.ruleId)}"` : ''}${options.disabled ? ' disabled' : ''}>${label}</button>`;
}

function groupShares(groupId, ruleId) {
  const assigned = new Set(state.rules.filter(rule => rule.groupId === groupId && rule.id !== ruleId).map(rule => rule.shareId));
  return state.shares.filter(share => !assigned.has(share.id));
}

function groupNameForm(edit, creating) {
  return `<form class="group-name-form" data-group-form="name" aria-label="${creating ? 'Create' : 'Rename'} group">
    <label><span class="sr-only">Group name</span><input name="groupName" value="${escapeHtml(edit.name)}" placeholder="Group name" maxlength="100" autocomplete="off" required></label>
    <button class="primary" type="submit">${creating ? 'Create group' : 'Save name'}</button>${groupButton('cancel', 'Cancel')}</form>`;
}

function targetName(target) {
  if (target.kind === 'vpn') return `${target.name} (VPN)`;
  return target.name + (target.isAggregate ? ' (built-in)' : target.kind === 'filesystem' ? '' : ` (${shareKinds[target.kind].toLowerCase()})`);
}

const networkDirections = [{name: 'Send to service', value: 1}, {name: 'Receive from service', value: 2}];
const printPermissions = [{name: 'Print documents', value: 1}];
const dropPermissions = [{name: 'Send and receive files', value: 1}];
function directionText(mask) {
  return networkDirections.filter(direction => mask & direction.value).map(direction => direction.name).join(', ') || 'None';
}
function ruleSummary(rule, editing) {
  const share = state.shares.find(share => share.id === rule.shareId);
  const fileRules = share.kind === 'filesystem' || share.isAggregate ? [rule, ...rule.additionalScopes].map(scope => `<li><div><strong>${escapeHtml(scope.path || (share.isAggregate ? 'Every file share root' : 'Share root'))}</strong><small>${scope.inherit ? 'Includes descendants' : 'This path only'}</small></div>
    <div><small>Allow</small> ${escapeHtml(permissionText(scope.allow))}</div><div><small>Deny</small> ${escapeHtml(permissionText(scope.deny))}</div></li>`).join('') : '';
  const networkRule = share.kind === 'network' || share.isAggregate ? `<li><strong>${share.isAggregate ? 'Every network service' : 'Network service'}</strong><div><small>Allow</small> ${directionText(rule.networkAllow)}</div><div><small>Deny</small> ${directionText(rule.networkDeny)}</div></li>` : '';
  const printerRule = share.kind === 'printer' || share.isAggregate ? `<li><strong>${share.isAggregate ? 'Every shared printer' : 'Printer'}</strong><div><small>Allow</small> ${rule.printAllow ? 'Print documents' : 'None'}</div><div><small>Deny</small> ${rule.printDeny ? 'Print documents' : 'None'}</div></li>` : '';
  const dropRule = share.kind === 'drop' || share.isAggregate ? `<li><strong>${share.isAggregate ? 'Every Data Drop' : 'Data Drop'}</strong><div><small>Allow</small> ${rule.dropAllow ? 'Send and receive' : 'None'}</div><div><small>Deny</small> ${rule.dropDeny ? 'Send and receive' : 'None'}</div></li>` : '';
  const vpnRules = (rule.vpnRules ?? []).map(row => `<li>
    <div><strong>${escapeHtml(row.name)}</strong>${share.isAggregate ? '<small>Every VPN</small>' : ''}</div>
    <div><strong>${protocolLabel(row.protocol)}</strong> · <small>Source</small> ${escapeHtml(row.sourcePort ?? 'Any')} → <small>Destination</small> ${escapeHtml(row.destinationPort ?? 'Any')}</div>
    <div><span class="pill${row.enabled ? '' : ' off'}">${row.enabled ? 'Enabled' : 'Disabled'}</span> ${row.broadcast ? 'UDP broadcasts included' : 'Unicast only'}</div></li>`).join('');
  return `<section class="group-rule" aria-label="${escapeHtml(targetName(share))} permissions">
    <div class="group-rule-heading"><h3>${tile(shareIcon(share.kind),shareColor(share.kind))}${escapeHtml(targetName(share))}${share.enabled ? '' : '<span class="pill off">Disabled</span>'}</h3>
    <div class="group-actions">${groupButton('edit-rule', 'Edit rule', {ruleId: rule.id, disabled: editing})}${groupButton('delete-rule', 'Delete rule', {ruleId: rule.id, disabled: editing})}</div></div>
    <ul class="group-path-list">${fileRules}${networkRule}${printerRule}${dropRule}${vpnRules}</ul></section>`;
}

function newVpnRow() {
  return {name: '', enabled: true, protocol: 3, sourcePort: 'Any', destinationPort: '', broadcast: false};
}

function vpnRows(edit, target) {
  // Never carry a single VPN's ports over to every current and future VPN.
  if (target.isAggregate) return edit.allVpnRules;
  return edit.vpnRules ??= [newVpnRow()];
}

function vpnEditor(edit, target) {
  const rows = vpnRows(edit, target);
  const portField = (name, label, value) => `<label>${label}<input name="${name}" type="text" spellcheck="false" autocomplete="off" required
    maxlength="5" value="${escapeHtml(value)}" placeholder="8088" pattern="[Aa][Nn][Yy]|[0-9]{1,5}" title="Enter Any or a port from 1 to 65535."></label>`;
  return `<div class="network-permissions vpn-permissions">
    <div class="group-rule-heading"><h3>${target.isAggregate ? 'All VPNs' : 'VPN permissions'}</h3>
      ${groupButton('add-port', `${icon('plus')}Add port rule`, {disabled: rows.length >= 128})}</div>
    ${target.isAggregate ? '<p class="hint">These rules apply to every current and future VPN. Leave the list empty to grant no VPN access through this rule.</p>' : ''}
    <p class="hint">Peer TCP and UDP traffic is blocked by default. Enabled rules grant matching traffic and replies. All members can use VPN status and ping, regardless of port rules.</p>
    <div class="vpn-port-list">${rows.map((row, i) => `<div class="vpn-port-row" data-port-index="${i}" role="group" aria-label="Port rule ${i + 1}">
      <label>Rule name<input name="vpnName" maxlength="64" autocomplete="off" required placeholder="Game server" value="${escapeHtml(row.name)}"></label>
      <label>Protocol<select name="vpnProtocol">${[1, 2, 3].map(value => `<option value="${value}"${row.protocol === value ? ' selected' : ''}>${value === 3 ? 'Both' : protocolLabel(value)}</option>`).join('')}</select></label>
      ${portField('sourcePort', 'Source port', row.sourcePort)}
      ${portField('destinationPort', 'Destination port', row.destinationPort)}
      <div class="vpn-port-actions">
        <label class="check"><input name="vpnBroadcast" type="checkbox"${row.broadcast ? ' checked' : ''}${row.protocol === 1 ? ' disabled' : ''}>UDP broadcasts</label>
        <label class="check"><input name="vpnEnabled" type="checkbox"${row.enabled ? ' checked' : ''}>Enabled</label>
        ${groupButton('remove-port', 'Remove', {disabled: rows.length === 1 && !target.isAggregate})}
      </div>
    </div>`).join('')}</div>
    ${rows.length ? '<p class="hint">Enter Any or a port from 1 to 65535. UDP broadcasts stay within the VPN.</p>' : ''}
  </div>`;
}

function vpnPayload(edit, target) {
  if (target.kind !== 'vpn' && !target.isAggregate) return [];
  const seen = new Set(), names = new Set();
  return vpnRows(edit, target).map((row, index) => {
    const name = row.name.trim();
    if (!name || name.length > 64 || /\p{Cc}/u.test(name))
      throw new Error(`Enter a name of 1 to 64 characters for VPN rule ${index + 1}.`);
    if (names.has(name.toUpperCase())) throw new Error(`VPN rule ${index + 1} needs a unique name.`);
    names.add(name.toUpperCase());
    const port = value => {
      if (/^any$/i.test(value)) return null;
      if (!/^[0-9]{1,5}$/.test(value) || Number(value) < 1 || Number(value) > 65535)
        throw new Error(`In VPN rule ${index + 1}, enter Any or a port from 1 to 65535.`);
      return Number(value);
    };
    const sourcePort = port(row.sourcePort), destinationPort = port(row.destinationPort);
    const key = `${row.protocol}/${sourcePort}/${destinationPort}/${row.broadcast}`;
    if (seen.has(key)) throw new Error(`VPN rule ${index + 1} repeats an existing protocol, port pair and broadcast setting.`);
    seen.add(key);
    return {name, enabled: row.enabled, protocol: row.protocol, sourcePort, destinationPort, broadcast: row.broadcast};
  });
}

function ruleOptions(items, id) {
  return items.map(item => `<option value="${escapeHtml(item.id)}"${item.id === id ? ' selected' : ''}>${escapeHtml(targetName(item))}${item.enabled === false ? ' (disabled)' : ''}</option>`).join('');
}

function permissionMatrix(scope, kind = 'file', readOnly = false) {
  const rights = readOnly ? state.permissions.filter(item => item.value & 643) : state.permissions;
  const split = Math.ceil(rights.length / 2);
  const columns = kind === 'file' ? [rights.slice(0, split), rights.slice(split)]
    : [kind === 'network' ? networkDirections : kind === 'drop' ? dropPermissions : printPermissions];
  return `<div class="group-matrix">${columns.map(permissions =>
    `<table><caption class="sr-only">${({file: 'Path', network: 'Network', printer: 'Printer', drop: 'Data Drop'})[kind]} permissions</caption><thead><tr><th scope="col">Permission</th><th scope="col">Allow</th><th scope="col">Deny</th></tr></thead><tbody>${permissions.map(permission => {
      const label = escapeHtml(permissionLabels[permission.name] ?? permission.name);
      return `<tr><th scope="row">${label}</th>${['allow', 'deny'].map(mask => `<td><input type="checkbox" name="${mask}" data-${kind}-permission value="${permission.value}" aria-label="${mask === 'allow' ? 'Allow' : 'Deny'} ${label}"${scope[mask] & permission.value ? ' checked' : ''}></td>`).join('')}</tr>`;
    }).join('')}</tbody></table>`).join('')}</div>`;
}

function ruleForm(groupId, edit) {
  const scope = edit.scopes[edit.index];
  const shares = groupShares(groupId, edit.id);
  const target = shares.find(share => share.id === edit.shareId);
  const invalidTarget = !target, aggregate = target?.isAggregate;
  const network = target?.kind === 'network', printer = target?.kind === 'printer', vpn = target?.kind === 'vpn';
  const drop = target?.kind === 'drop', readOnly = target?.publisher && target.kind === 'filesystem';
  return `<form class="group-rule-form" data-group-form="rule" aria-label="${edit.existing ? 'Edit' : 'Add'} permission rule">
    <div class="group-rule-fields"><label>Share<select name="ruleShare" required>${invalidTarget ? '<option value="">Choose a share</option>' : ''}${ruleOptions(shares, edit.shareId)}</select></label></div>
    ${network || printer || vpn || drop ? '' : `<div class="group-scope-editor"><div class="group-scope-nav"><h3>Paths</h3><div class="group-scope-list" role="group" aria-label="Permission paths">${edit.scopes.map((item, index) =>
      `<button type="button" data-group-action="scope" data-scope-index="${index}" aria-pressed="${index === edit.index}"><strong>${escapeHtml(item.path || (aggregate ? 'Every file share root' : 'Share root'))}</strong><small>${item.inherit ? 'Includes descendants' : 'This path only'}</small></button>`).join('')}</div>${aggregate ? '' : groupButton('add-path', `${icon('plus')}Add path`)}</div>
    <div class="group-scope-fields"><div class="group-scope-heading">${aggregate ? '' : `<label>Relative path<input name="rulePath" value="${escapeHtml(scope.path)}" maxlength="2048" placeholder="Share root" spellcheck="false"></label>`}
    ${edit.scopes.length > 1 ? groupButton('remove-path', 'Remove path') : ''}</div><p class="hint">${aggregate ? 'These file permissions apply to every current and future file system share.' : 'Leave empty for the share root. Separate folders with /.'}</p>
    <label class="check"><input type="checkbox" name="descendants"${scope.inherit ? ' checked' : ''}>Include files and folders below this path</label>
    <div class="group-presets" role="group" aria-label="Replace path permissions"><span>Presets</span>${[['read','Read only'],['write','Read and write'],['full','Full control'],['clear','Clear']].filter(([v]) => !readOnly || v === 'read' || v === 'clear').map(([value, label]) =>
      `<button type="button" data-group-action="preset" data-preset-value="${value}"${value === 'write' ? ' title="Includes creating and editing. Excludes delete and rename."' : ''}>${label}</button>`).join('')}</div>
    ${permissionMatrix(scope, 'file', readOnly)}</div></div>`}
    ${drop || aggregate ? `<div class="network-permissions"><h3>${aggregate ? 'All Data Drops' : 'Data Drop permissions'}</h3>${permissionMatrix(edit.drop, 'drop')}<p class="hint">Members can send files to devices that have enabled receiving in the same Data Drop.</p></div>` : ''}
    ${network || aggregate ? `<div class="network-permissions"><h3>${aggregate ? 'All network services' : 'Network permissions'}</h3>${aggregate ? '<p class="hint">These directions apply to every current and future network service independently of file permissions.</p>' : ''}${permissionMatrix(edit.network, 'network')}</div>` : ''}
    ${printer || aggregate ? `<div class="network-permissions"><h3>${aggregate ? 'All shared printers' : 'Printer permissions'}</h3>${permissionMatrix(edit.printer, 'printer')}</div>` : ''}
    ${vpn || aggregate ? vpnEditor(edit, target) : ''}
    <div class="group-actions group-save">${groupButton('cancel', 'Cancel')}<button class="primary" type="submit"${invalidTarget ? ' disabled' : ''}>Save rule</button></div></form>`;
}

function groupDeletion(group, rules, edit, members) {
  const isGroup = edit.kind === 'delete-group';
  const invites = state.invites.filter(invite => invite.groupIds.includes(group.id)).length;
  const rule = rules.find(rule => rule.id === edit.id);
  const share = state.shares.find(share => share.id === rule?.shareId);
  const name = isGroup ? group.name : share ? targetName(share) : 'share';
  const detail = isGroup
    ? `Deleting this group removes ${groupCount(rules.length, 'rule')} and its membership from ${groupCount(members, 'device')} and ${groupCount(invites, 'invite')}.`
    : share?.kind === 'vpn' ? 'This removes all port rules for this VPN from the group. Other groups may still grant access.'
    : 'Removing a deny can grant access through another matching rule.';
  return `<form class="group-confirm" data-group-form="delete"><div><strong>Delete ${escapeHtml(name)}${isGroup ? '' : ' rule'}?</strong><p>${detail}</p></div><div class="group-actions">${groupButton('cancel', 'Cancel')}<button type="submit" class="destructive">Delete ${isGroup ? 'group' : 'rule'}</button></div></form>`;
}

function renderGroup(group) {
  const id = escapeHtml(group.id);
  const rules = state.rules.filter(rule => rule.groupId === group.id);
  const members = state.devices.filter(device => device.groupIds.includes(group.id)).length;
  const edit = groupEdits.get(group.id);
  const open = expandedGroups.has(group.id);
  const admin = group.isAdministrator;
  const addingRule = edit?.kind === 'rule' && !edit.existing;
  let detail = '';
  if (open) {
    if (admin) detail = '<p class="group-note">Administrator grants full control on every enabled share, including all VPN ports and broadcasts. On other share types, matching denies from other groups take precedence.</p>';
    else {
      const shares = groupShares(group.id);
      detail = `<div class="group-rule-heading"><h3>Share permissions</h3>${groupButton('add-rule', `${icon('plus')}Add rule`, { disabled: Boolean(edit) || !shares.length })}</div>`;
      if (!rules.length && !addingRule) detail += '<p class="group-note">This group has no share permissions.</p>';
      if (addingRule) detail += ruleForm(group.id, edit);
      for (const rule of rules) {
        if (edit?.kind === 'rule' && edit.id === rule.id) detail += ruleForm(group.id, edit);
        else {
          detail += ruleSummary(rule, Boolean(edit));
          if (edit?.kind === 'delete-rule' && edit.id === rule.id) detail += groupDeletion(group, rules, edit, members);
        }
      }
      if (edit?.kind === 'delete-group') detail += groupDeletion(group, rules, edit, members);
    }
  }
  return `<fieldset class="group-entry" data-group-key="${id}"${edit?.busy ? ' disabled aria-busy="true"' : ''}><legend class="sr-only">${escapeHtml(group.name)}</legend>
    <div class="group-row">${edit?.kind === 'name' ? groupNameForm(edit, false) :
      `<button type="button" class="group-toggle" data-group-action="toggle" aria-expanded="${open}" aria-controls="group-detail-${id}">${icon('chevron')}${admin ? tile('shield','amber') : tile('users',group.inherited ? 'violet' : 'blue')}<strong>${escapeHtml(group.name)}</strong></button>`}
    <span class="group-counts">${groupCount(members, 'device')} <span aria-hidden="true">·</span> ${admin ? 'Full control' : groupCount(rules.length, 'rule')}</span>
    ${group.inherited ? `<span class="group-permanent" title="${escapeHtml(group.inherited.parent)}">${icon('lock')}Parent · ${escapeHtml(group.inherited.parent.slice(0,8))}</span>` : admin ? `<span class="group-permanent">${icon('lock')}Permanent</span>` : `<div class="group-actions">${edit?.kind === 'name' ? '' : groupButton('rename', 'Rename', {disabled: Boolean(edit)})}${groupButton('delete-group', 'Delete', {disabled: Boolean(edit)})}</div>`}</div>
    <div class="group-detail" id="group-detail-${id}" ${open ? '' : 'hidden'}>${detail}</div>${groupError(edit)}</fieldset>`;
}

function groupError(edit) {
  return `<p class="group-error error" role="alert">${escapeHtml(edit?.error)}</p>`;
}

function renderGroupWorkspace() {
  const groups = new Set(state.groups.map(group => group.id));
  for (const id of expandedGroups) if (!groups.has(id)) expandedGroups.delete(id);
  for (const [key, draft] of groupEdits) {
    if (key === 'new' || draft.busy) continue;
    const referencesRule = draft.kind === 'delete-rule' || (draft.kind === 'rule' && draft.existing);
    if (!groups.has(key) || (referencesRule && !state.rules.some(rule => rule.id === draft.id && rule.groupId === key))) {
      groupEdits.delete(key);
    }
  }
  const edit = groupEdits.get('new');
  return heading('Groups', 'Manage share access for each group. VPNs use allow lists. For other shares, matching denies take precedence.',
    groupButton('new', `${icon('plus')}Add group`, {style: 'primary', disabled: Boolean(edit)})) +
    `<div class="panel group-workspace"><div class="panel-title"><h2>Access groups<span class="count">${state.groups.length}</span></h2><a class="text-link" href="#devices">Manage devices${icon('arrow')}</a></div>${edit ? `<fieldset class="group-entry group-create" data-group-key="new"${edit.busy ? ' disabled aria-busy="true"' : ''}><legend class="sr-only">New group</legend>${groupNameForm(edit, true)}${groupError(edit)}</fieldset>` : ''}
    ${state.groups.map(renderGroup).join('')}</div>`;
}

function refreshGroupEditor(key, focus) {
  if (!state || tab !== 'groups') return;
  const selector = `[data-group-key="${CSS.escape(key)}"]`;
  const current = groupsContent.querySelector(selector);
  const group = state.groups.find(group => group.id === key);
  const previousList = current?.querySelector('.group-scope-list');
  const top = previousList?.scrollTop ?? 0, left = previousList?.scrollLeft ?? 0;
  if (current && group) current.outerHTML = renderGroup(group);
  else groupsContent.innerHTML = renderGroupWorkspace();
  const row = groupsContent.querySelector(selector);
  const list = row?.querySelector('.group-scope-list');
  if (list) {
    list.scrollTop = top;
    list.scrollLeft = left;
    const selected = list.querySelector('[aria-pressed="true"]').getBoundingClientRect();
    const viewport = list.getBoundingClientRect();
    list.scrollTop += Math.min(0, selected.top - viewport.top) + Math.max(0, selected.bottom - viewport.bottom);
    list.scrollLeft += Math.min(0, selected.left - viewport.left) + Math.max(0, selected.right - viewport.right);
  }
  const target = row?.querySelector(focus || '[data-group-action="toggle"]') ?? document.querySelector('[data-group-action="new"]');
  target?.focus();
  if (target?.name === 'groupName') target.select();
}

function startRule(key, rule) {
  const empty = {path: '', inherit: true, allow: 0, deny: 0};
  const scopes = rule ? [rule, ...rule.additionalScopes].map(({path, inherit, allow, deny}) => ({path, inherit, allow, deny})) : [empty];
  const available = groupShares(key);
  const target = state.shares.find(share => share.id === rule?.shareId);
  const ports = (rule?.vpnRules ?? []).map(row => ({
    sourcePort: String(row.sourcePort ?? 'Any'), destinationPort: String(row.destinationPort ?? 'Any'),
    name: row.name, enabled: row.enabled, protocol: row.protocol, broadcast: row.broadcast
  }));
  return {kind: 'rule', existing: Boolean(rule), id: rule?.id ?? crypto.randomUUID(),
    shareId: rule?.shareId ?? (available.length === 1 && !available[0].isAggregate ? available[0].id : ''),
    allVpnRules: target?.isAggregate ? ports : [], vpnRules: target?.kind === 'vpn' ? ports : null,
    network: {allow: rule?.networkAllow ?? 0, deny: rule?.networkDeny ?? 0},
    drop: {allow: Number(Boolean(rule?.dropAllow)), deny: Number(Boolean(rule?.dropDeny))},
    printer: {allow: Number(Boolean(rule?.printAllow)), deny: Number(Boolean(rule?.printDeny))}, scopes, index: 0};
}

function applyGroupPreset(scope, preset) {
  const read = ['ListDirectory', 'ReadData', 'ReadAttributes', 'ReadPermissions'];
  const write = ['WriteData', 'CreateFiles', 'CreateDirectories', 'WriteAttributes'];
  scope.allow = state.permissions.filter(permission => preset === 'full' || (preset !== 'clear' && read.includes(permission.name)) ||
    (preset === 'write' && write.includes(permission.name))).reduce((mask, permission) => mask | permission.value, 0);
  scope.deny = 0;
}

const groupsContent = document.getElementById('content');
groupsContent.addEventListener('click', event => {
  const button = event.target.closest('button[data-group-action]');
  if (!button || button.disabled || tab !== 'groups') return;
  const action = button.dataset.groupAction;
  const key = button.closest('[data-group-key]')?.dataset.groupKey ?? 'new';
  const group = state.groups.find(group => group.id === key);
  const edit = groupEdits.get(key);
  if (edit?.busy) return;
  let focus = '[data-group-action="toggle"]';
  switch (action) {
    case 'toggle':
      if (expandedGroups.has(key)) expandedGroups.delete(key); else expandedGroups.add(key);
      break;
    case 'new':
    case 'rename':
      groupEdits.set(key, {kind: 'name', id: group?.id ?? crypto.randomUUID(), name: group?.name ?? ''});
      focus = '[name="groupName"]';
      break;
    case 'cancel':
      groupEdits.delete(key);
      if (edit.kind === 'name') focus = '[data-group-action="rename"]';
      else if (edit.kind === 'rule' || edit.kind === 'delete-rule') focus = edit.existing || edit.kind === 'delete-rule'
        ? `[data-group-action="edit-rule"][data-rule-id="${CSS.escape(edit.id)}"]` : '[data-group-action="add-rule"]';
      else focus = '[data-group-action="delete-group"]';
      break;
    case 'delete-group':
    case 'delete-rule':
      groupEdits.set(key, {kind: action, id: button.dataset.ruleId ?? key});
      expandedGroups.add(key);
      focus = '.group-confirm [data-group-action="cancel"]';
      break;
    case 'add-rule':
    case 'edit-rule':
      groupEdits.set(key, startRule(key, state.rules.find(rule => rule.id === button.dataset.ruleId)));
      focus = '[name="ruleShare"]';
      break;
    case 'scope':
      edit.index = Number(button.dataset.scopeIndex);
      focus = '[data-group-action="scope"][aria-pressed="true"]';
      break;
    case 'add-path':
      edit.scopes.push({path: '', inherit: true, allow: 0, deny: 0});
      edit.index = edit.scopes.length - 1;
      focus = '[name="rulePath"]';
      break;
    case 'remove-path':
      edit.scopes.splice(edit.index, 1);
      edit.index = Math.min(edit.index, edit.scopes.length - 1);
      focus = '[name="rulePath"]';
      break;
    case 'add-port':
    case 'remove-port': {
      const target = state.shares.find(share => share.id === edit.shareId);
      if (!target || (!target.isAggregate && target.kind !== 'vpn')) return;
      const rows = vpnRows(edit, target);
      if (action === 'add-port') {
        if (rows.length >= 128) return;
        rows.push(newVpnRow());
        focus = `[data-port-index="${rows.length - 1}"] [name="vpnName"]`;
      } else {
        if (rows.length === 1 && !target.isAggregate) return;
        const i = Number(button.closest('[data-port-index]').dataset.portIndex);
        rows.splice(i, 1);
        focus = rows.length ? `[data-port-index="${Math.min(i, rows.length - 1)}"] [name="vpnName"]` : '[data-group-action="add-port"]';
      }
      edit.error = '';
      break;
    }
    case 'preset':
      applyGroupPreset(edit.scopes[edit.index], button.dataset.presetValue);
      focus = `[data-preset-value="${button.dataset.presetValue}"]`;
      break;
    default: return;
  }
  refreshGroupEditor(key, focus);
});

groupsContent.addEventListener('input', event => {
  const input = event.target;
  const row = input.closest('[data-group-key]');
  if (!row) return;
  const key = row.dataset.groupKey;
  const edit = groupEdits.get(key);
  if (!edit || edit.busy) return;
  if (input.name === 'groupName') edit.name = input.value;
  if (edit.kind !== 'rule') return;
  const portRow = input.closest('[data-port-index]');
  if (portRow) {
    const target = state.shares.find(share => share.id === edit.shareId);
    if (!target) return;
    edit.error = '';
    row.querySelector('.group-error').textContent = '';
    const entry = vpnRows(edit, target)[Number(portRow.dataset.portIndex)];
    if (input.name === 'vpnName') entry.name = input.value;
    else if (input.name === 'vpnEnabled') entry.enabled = input.checked;
    else if (input.name === 'vpnProtocol') {
      entry.protocol = Number(input.value);
      const broadcast = portRow.querySelector('[name="vpnBroadcast"]');
      broadcast.disabled = entry.protocol === 1;
      if (broadcast.disabled) entry.broadcast = broadcast.checked = false;
    }
    else if (input.name === 'vpnBroadcast') entry.broadcast = input.checked;
    else if (input.name === 'sourcePort' || input.name === 'destinationPort') entry[input.name] = input.value;
    return;
  }
  const scope = edit.scopes[edit.index];
  const current = row.querySelector('[data-group-action="scope"][aria-pressed="true"]');
  switch (input.name) {
    case 'rulePath': scope.path = input.value; current.querySelector('strong').textContent = scope.path || 'Share root'; break;
    case 'descendants': scope.inherit = input.checked; current.querySelector('small').textContent = scope.inherit ? 'Includes descendants' : 'This path only'; break;
    case 'ruleShare': {
      const target = state.shares.find(share => share.id === input.value);
      if (target && target.kind !== 'filesystem' && (edit.scopes.length > 1 || edit.scopes[0].path)) {
        input.value = edit.shareId;
        row.querySelector('.group-error').textContent = 'Remove additional paths and clear the relative path before switching to this share.';
        break;
      }
      edit.shareId = input.value;
      edit.error = '';
      refreshGroupEditor(key, '[name="ruleShare"]');
      break;
    }
    case 'allow':
    case 'deny': {
      const bit = Number(input.value);
      const permissions = input.hasAttribute('data-network-permission') ? edit.network :
        input.hasAttribute('data-drop-permission') ? edit.drop :
        input.hasAttribute('data-printer-permission') ? edit.printer : scope;
      permissions[input.name] = input.checked ? permissions[input.name] | bit : permissions[input.name] & ~bit;
      if (input.checked) {
        const other = input.name === 'allow' ? 'deny' : 'allow';
        permissions[other] &= ~bit;
        input.closest('tr').querySelector(`[name="${other}"]`).checked = false;
      }
      break;
    }
  }
});

groupsContent.addEventListener('keydown', event => {
  if (event.key === 'Escape' && event.target.closest('.group-name-form')) {
    event.preventDefault();
    event.target.closest('form').querySelector('[data-group-action="cancel"]').click();
  }
});

groupsContent.addEventListener('submit', async event => {
  const form = event.target.closest('[data-group-form]');
  if (!form) return;
  event.preventDefault();
  const row = form.closest('[data-group-key]');
  const key = row.dataset.groupKey;
  const edit = groupEdits.get(key);
  if (!edit || edit.busy) return;
  edit.busy = row.disabled = true;
  row.setAttribute('aria-busy', 'true');
  row.querySelector('.group-error').textContent = '';
  let savedKey = key;
  let message;
  try {
    if (edit.kind === 'name') {
      const name = edit.name.trim();
      if (!name) throw new Error('Enter a group name.');
      await api(`/groups/${edit.id}`, 'PUT', {id: edit.id, name});
      savedKey = edit.id;
      message = key === 'new' ? 'Group created.' : 'Group renamed.';
    } else if (edit.kind === 'rule') {
      const [first, ...additionalScopes] = edit.scopes;
      const target = state.shares.find(share => share.id === edit.shareId);
      const file = target.kind === 'filesystem' || target.isAggregate ? {...first, additionalScopes} : {path: '', inherit: false, allow: 0, deny: 0, additionalScopes: []};
      const directions = target.kind === 'network' || target.isAggregate ? edit.network : {allow: 0, deny: 0};
      const print = target.kind === 'printer' || target.isAggregate;
      const drop = target.kind === 'drop' || target.isAggregate;
      if (target.publisher && target.kind === 'filesystem') {
        for (const scope of [file, ...file.additionalScopes]) { scope.allow &= 643; scope.deny &= 643; }
      }
      await api(`/rules/${edit.id}`, 'PUT', {id: edit.id, groupId: key, shareId: edit.shareId, ...file,
        networkAllow: directions.allow, networkDeny: directions.deny,
        dropAllow: drop && Boolean(edit.drop.allow), dropDeny: drop && Boolean(edit.drop.deny),
        vpnRules: vpnPayload(edit, target),
        printAllow: print && Boolean(edit.printer.allow), printDeny: print && Boolean(edit.printer.deny)});
      message = 'Permissions saved.';
    } else {
      const entity = edit.kind === 'delete-group' ? 'groups' : 'rules';
      await api(`/${entity}/${edit.id}`, 'DELETE');
      message = entity === 'groups' ? 'Group deleted.' : 'Permission rule deleted.';
    }
  } catch (error) {
    edit.busy = false;
    edit.error = error.message;
    if (state && tab === 'groups' && groupEdits.get(key) === edit) {
      const ruleFocus = form.querySelector('[name="destinationPort"]') ? '[name="destinationPort"]' : '[name="rulePath"]';
      refreshGroupEditor(key, form.dataset.groupForm === 'rule' ? ruleFocus : form.dataset.groupForm === 'name' ? '[name="groupName"]' : '.group-confirm button');
    }
    return;
  }
  if (groupEdits.get(key) !== edit) return;
  groupEdits.delete(key);
  if (edit.kind === 'delete-group') expandedGroups.delete(key);
  else if (key === 'new' || edit.kind === 'rule') expandedGroups.add(savedKey);
  const epoch = viewEpoch;
  try {
    if (!await reload(false, 'groups')) return;
    if (state && tab === 'groups') refreshGroupEditor(savedKey);
    toast(message);
  } catch (error) {
    if (epoch !== viewEpoch) return;
    if (state && tab === 'groups') refreshGroupEditor(key);
    toast(`${message} Refresh to load the latest changes. ${error.message}`);
  }
});
