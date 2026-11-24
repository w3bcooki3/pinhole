/**
 * Data and storage page: your snapshots kept in this browser, the sample data,
 * how much room is left, and deleting everything.
 */
import { h } from './dom.js';
import * as D from './data.js';
import type { Snap } from './data.js';
import type { Stored, Usage } from './store.js';
import { LOW_SPACE, bytes, isLow, sizeOf } from './store.js';
import { confirmBtn, scopeOfRecord } from './trash.js';
import { boxHead, btn, stacked } from './ui.js';
import { iconSvg } from './graph.js';

export interface DataCtx {
  stored: Stored[];
  /** Your snapshots as loaded now, kept or not. */
  own: Snap[];
  unsaved: ReadonlyMap<string, Stored>;
  /** The sample is on screen. */
  sampleOn: boolean;
  sampleRemoved: boolean;
  sampleScopes: { accounts: number; regions: number; snapshots: number };
  space: Usage | undefined;
  persisted: boolean | undefined;
  available: boolean;
  /** Bytes of saved progress and settings (local storage). */
  settingsBytes: number;
  load: () => void;
  connect: () => void;
  backup: () => void;
  trash: (keys: string[]) => void;
  toTrash: () => void;
  emptyTrash: () => void;
  viewSample: () => void;
  backToOwn: () => void;
  resetSample: () => void;
  removeSample: () => void;
  askKeep: () => void;
  forgetAll: () => void;
}

const collected = (s: Snap | undefined) => (s?.collectedAt ? s.collectedAt.replace('T', ' ').replace(/:\d\d(\.\d+)?Z$/, ' UTC') : 'unknown');

export function dataPage(c: DataCtx): HTMLElement {
  const live = c.stored.filter((r) => r.deletedAt === undefined);
  const trash = c.stored.filter((r) => r.deletedAt !== undefined);
  const liveBytes = live.reduce((t, r) => t + sizeOf(r), 0);
  const trashBytes = trash.reduce((t, r) => t + sizeOf(r), 0);
  const byKey = new Map(c.own.map((s) => [s.key, s]));
  const notKept = c.own.filter((s) => c.unsaved.has(s.key));

  // ---- your snapshots
  const rowsOf = [
    ...live.map((r) => ({ key: r.id, name: r.name, scope: scopeOfRecord(r), snap: byKey.get(r.id), size: bytes(sizeOf(r)), kept: true })),
    ...notKept.map((s) => ({ key: s.key, name: s.name, scope: `${s.account} / ${s.region}`, snap: s, size: '', kept: false })),
  ];
  const table = h(
    'table',
    { class: 't' },
    h('thead', {}, h('tr', {}, h('th', { class: 'first' }, 'Snapshot'), h('th', {}, 'Account and Region'), h('th', {}, 'Collected'), h('th', { class: 'num' }, 'Size'), h('th', { class: 'last' }, h('span', { class: 'sr-only' }, 'Actions')))),
    h(
      'tbody',
      {},
      ...rowsOf.map((r) =>
        h(
          'tr',
          {},
          h('td', { class: 'first' }, h('strong', { class: 'break' }, r.name), r.kept ? null : h('div', { class: 'stale-t' }, 'Not kept: gone after a refresh')),
          h('td', {}, r.scope),
          h('td', { class: 'mono' }, collected(r.snap)),
          h('td', { class: 'num' }, r.size || '—'),
          h('td', { class: 'last' }, r.kept ? btn([iconSvg('trash', 14), 'Move to trash'], 'sm', () => c.trash([r.key]), { 'aria-label': `Move ${r.name} to the trash` }) : null),
        ),
      ),
    ),
  );
  const yours = h(
    'section',
    { class: 'box', style: 'margin-bottom:1rem', id: 'your-data' },
    boxHead('Your snapshots', rowsOf.length ? `${D.plural(rowsOf.length, 'snapshot')}${live.length ? `, about ${bytes(liveBytes)}` : ''}${notKept.length ? `, ${notKept.length} not kept` : ''}` : '', h('div', { class: 'row-actions' }, btn([iconSvg('upload', 14), 'Load snapshots'], 'sm', c.load), rowsOf.length ? btn([iconSvg('download', 14), 'Download a backup'], 'sm', c.backup) : null)),
    rowsOf.length
      ? h('div', {}, h('div', { class: 'table-wrap' }, stacked(table)), h('p', { class: 'pad dim', style: 'margin:0' }, 'The backup is one file with every snapshot above. Load it with Load snapshots in any browser to carry your data over.'))
      : h('div', { class: 'pad' }, h('p', { style: 'margin:0 0 0.75rem' }, 'You have not loaded any snapshots of your own. Snapshots you load are kept here, in this browser only, until you remove them.'), h('div', { class: 'row-actions' }, btn('Load snapshots', 'primary sm', c.load), btn('Connect an account', 'sm', c.connect))),
  );

  // ---- sample data
  const sc = c.sampleScopes;
  const sampleState = c.sampleOn
    ? 'On screen now.'
    : c.sampleRemoved
      ? c.own.length
        ? 'Removed.'
        : 'Removed. Pinhole opens empty until you load snapshots.'
      : 'Shown whenever you have no snapshots of your own.';
  const sample = h(
    'section',
    { class: 'box', style: 'margin-bottom:1rem', id: 'sample' },
    boxHead('Sample data', ''),
    h(
      'div',
      { class: 'pad' },
      h('p', { style: 'margin:0 0 0.5rem' }, `A made-up company of ${D.plural(sc.accounts, 'account')} in ${D.plural(sc.regions, 'Region')} (${D.plural(sc.snapshots, 'snapshot')}), built into Pinhole so you can see how every page works before loading your own. Account IDs and addresses are documentation values; nothing in it is real, and it is never mixed with your snapshots or kept with them.`),
      h('p', { style: 'margin:0 0 0.75rem' }, h('strong', {}, sampleState), c.sampleOn ? ' Reset clears what you changed in it (simulator changes, filters, selections) and starts it over.' : ''),
      h(
        'div',
        { class: 'row-actions' },
        ...(c.sampleOn
          ? [c.own.length ? btn('Back to your snapshots', 'primary sm', c.backToOwn) : null, btn('Reset sample data', 'sm', c.resetSample), btn('Remove sample data', 'sm', c.removeSample)]
          : c.sampleRemoved
            ? [btn('Bring back sample data', 'sm', c.viewSample)]
            : [btn('View sample data', 'sm', c.viewSample), btn('Remove sample data', 'sm', c.removeSample)]),
      ),
    ),
  );

  // ---- storage
  const sp = c.space;
  const free = sp ? Math.max(0, sp.quota - sp.usage) : 0;
  const pct = sp ? Math.min(100, (sp.usage / sp.quota) * 100) : 0;
  const low = sp ? isLow(sp) : false;
  const storage = h(
    'section',
    { class: 'box', style: 'margin-bottom:1rem', id: 'storage' },
    boxHead('Browser storage', ''),
    h(
      'div',
      { class: 'pad' },
      !c.available
        ? h('div', { class: 'warn-bar', style: 'margin:0 0 0.75rem' }, 'This browser is not letting Pinhole keep data (a private window, or storage turned off). Everything works, but snapshots and the trash last only until this tab is closed.')
        : null,
      sp
        ? h(
            'div',
            { class: 'meter-wrap' },
            h('p', { style: 'margin:0 0 0.5rem' }, `Pinhole uses about ${bytes(sp.usage)} of the ${bytes(sp.quota)} this browser allows it, so about ${bytes(free)} is free.`),
            h('div', { class: `meter${low ? ' low' : ''}`, role: 'meter', 'aria-label': 'Browser storage used', 'aria-valuemin': '0', 'aria-valuemax': '100', 'aria-valuenow': String(Math.round(pct)), 'aria-valuetext': `${bytes(sp.usage)} of ${bytes(sp.quota)} used` }, h('span', { style: `width:${Math.max(pct, 0.5).toFixed(2)}%` })),
          )
        : h('p', { style: 'margin:0' }, 'This browser does not say how much room is left. If it runs out, Pinhole tells you when you load snapshots.'),
      low && sp ? h('div', { class: 'warn-bar', role: 'status', style: 'margin:0.75rem 0 0' }, `Almost full: less than ${bytes(Math.min(LOW_SPACE, sp.quota * 0.1))} is left, so the next snapshots you load may not be kept. Delete snapshots you no longer need: move them to the trash, then empty it.`) : null,
      h(
        'table',
        { class: 't kv', style: 'margin-top:0.75rem' },
        h(
          'tbody',
          {},
          h('tr', {}, h('th', { scope: 'row' }, 'Your snapshots'), h('td', {}, live.length ? `${D.plural(live.length, 'snapshot')}, about ${bytes(liveBytes)}` : 'None'), h('td', { class: 'last' })),
          h(
            'tr',
            {},
            h('th', { scope: 'row' }, 'Trash'),
            h('td', {}, trash.length ? `${D.plural(trash.length, 'snapshot')}, about ${bytes(trashBytes)}` : 'Empty'),
            h('td', { class: 'last' }, trash.length ? h('div', { class: 'row-actions' }, btn('Open trash', 'sm', c.toTrash), confirmBtn('Empty trash', `Delete ${D.plural(trash.length, 'snapshot')} for good?`, 'sm', c.emptyTrash)) : null),
          ),
          h('tr', {}, h('th', { scope: 'row' }, 'Progress and settings'), h('td', {}, `about ${bytes(c.settingsBytes)}: where you were on each page, simulator changes, your policy, the theme`), h('td', { class: 'last' })),
        ),
      ),
      c.available
        ? h(
            'div',
            { style: 'margin-top:0.75rem' },
            h(
              'p',
              { style: 'margin:0 0 0.5rem' },
              c.persisted
                ? 'The browser has agreed to keep this data: it will not clear it on its own when the device runs low on space.'
                : `The browser may clear this data on its own if the device runs low on space. Ask it to keep the data${live.length ? ', or download a backup' : ''}.`,
            ),
            c.persisted ? null : h('div', { class: 'row-actions' }, btn('Ask the browser to keep it', 'sm', c.askKeep)),
          )
        : null,
    ),
  );

  // ---- delete everything
  const danger = h(
    'section',
    { class: 'box', id: 'forget' },
    boxHead('Delete everything', ''),
    h(
      'div',
      { class: 'pad' },
      h('p', { style: 'margin:0 0 0.75rem' }, 'Deletes every snapshot, the trash and saved progress from this browser. Your policy and the theme are kept. This cannot be undone.'),
      confirmBtn('Delete everything', 'Delete every snapshot, the trash and saved progress for good?', '', c.forgetAll, 'Yes, delete everything'),
    ),
  );

  return h(
    'div',
    { class: 'page' },
    h('div', { class: 'ph' }, h('div', {}, h('h1', {}, 'Data and storage'), h('p', {}, 'What Pinhole keeps in this browser, the sample data, and how much room is left. Everything stays on this device; nothing is ever uploaded.'))),
    yours,
    sample,
    storage,
    danger,
  );
}

/** Shown on analysis pages when there is nothing to analyse. */
export function startPage(c: { load: () => void; connect: () => void; viewSample: () => void; loading: boolean }): HTMLElement {
  if (c.loading) return h('div', { class: 'page' }, h('div', { class: 'empty', role: 'status' }, h('h2', {}, 'Opening your snapshots'), h('p', {}, 'Reading what this browser kept from last time.')));
  return h(
    'div',
    { class: 'page' },
    h(
      'section',
      { class: 'box start' },
      h(
        'div',
        { class: 'pad' },
        h('h1', {}, 'No snapshots loaded'),
        h('p', {}, 'Load the snapshot files of your AWS accounts to see what the internet can reach, what an attacker could reach next, and what to change. Snapshots are read in this tab and kept in this browser only.'),
        h('div', { class: 'row-actions' }, btn([iconSvg('upload', 15), 'Load snapshots'], 'primary', c.load), btn([iconSvg('plug', 15), 'Connect an account'], '', c.connect), btn('View sample data', 'ghost', c.viewSample)),
        h('p', { class: 'dim', style: 'margin:1rem 0 0' }, 'Connect an account shows the read-only commands that collect a snapshot. View sample data opens a made-up company so you can see every page first.'),
        h(
          'details',
          { class: 'why' },
          h('summary', {}, 'Why not read the configuration or the logs yourself?'),
          h('p', {}, 'Whether the internet reaches a server is what its public IP, routes, internet gateway, network ACLs in both directions, security groups, and any load balancer, peering or firewall add up to. The AWS console shows each on its own page; nothing shows the sum. Checking one rule at a time flags servers nothing can reach and misses paths no single rule shows.'),
          h('p', {}, 'Flow logs record traffic that already happened: an open port nobody has tried yet leaves no trace, and a log line does not say which rule let it in. AWS\'s own analysers work it out exactly but are billed per analysis, one source and destination at a time. Pinhole works out every path for every address and port, for free, in this tab.'),
        ),
      ),
    ),
  );
}
