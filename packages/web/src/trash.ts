/** Trash page: snapshots removed from the console, restorable for 30 days. */
import { h, on } from './dom.js';
import * as D from './data.js';
import type { Stored } from './store.js';
import { TRASH_DAYS, bytes, sizeOf } from './store.js';
import { boxHead, btn, empty, stacked } from './ui.js';

export interface TrashCtx {
  trash: Stored[];
  available: boolean;
  restore: (ids: string[]) => void;
  purge: (ids: string[]) => void;
  toData: () => void;
}

const DAY = 864e5;
const when = (t: number) => {
  const days = Math.floor((Date.now() - t) / DAY);
  return days <= 0 ? 'today' : days === 1 ? 'yesterday' : `${days} days ago`;
};
const left = (t: number) => Math.max(1, Math.ceil(TRASH_DAYS - (Date.now() - t) / DAY));
export const scopeOfRecord = (r: Stored) => r.id.split('/').slice(0, 2).join(' / ');

/** A button that asks once more in place before doing something that cannot be undone. */
export function confirmBtn(label: string, question: string, cls: string, run: () => void, yes = 'Yes, delete'): HTMLElement {
  const host = h('span', { class: 'confirm' });
  const ask = () => {
    host.replaceChildren(
      h('span', { class: 'confirm-q', role: 'alert' }, question),
      btn(yes, `${cls} danger`, run),
      on(h('button', { type: 'button', class: `btn ${cls} ghost` }, 'Cancel'), 'click', () => reset(true)),
    );
    (host.querySelector('.danger') as HTMLElement | null)?.focus();
  };
  const reset = (focus = false) => {
    host.replaceChildren(btn(label, cls, ask));
    if (focus) (host.firstElementChild as HTMLElement | null)?.focus();
  };
  reset();
  return host;
}

export function trashPage(c: TrashCtx): HTMLElement {
  const list = [...c.trash].sort((a, b) => (b.deletedAt ?? 0) - (a.deletedAt ?? 0));
  const total = list.reduce((t, r) => t + sizeOf(r), 0);
  const table = h(
    'table',
    { class: 't trash-t' },
    h('thead', {}, h('tr', {}, h('th', { class: 'first' }, 'Snapshot'), h('th', {}, 'Account and Region'), h('th', {}, 'Removed'), h('th', {}, 'Deleted in'), h('th', { class: 'num' }, 'Size'), h('th', { class: 'last' }, h('span', { class: 'sr-only' }, 'Actions')))),
    h(
      'tbody',
      {},
      ...list.map((r) =>
        h(
          'tr',
          {},
          h('td', { class: 'first' }, h('strong', { class: 'break' }, r.name)),
          h('td', {}, scopeOfRecord(r)),
          h('td', {}, when(r.deletedAt ?? r.addedAt)),
          h('td', {}, D.plural(left(r.deletedAt ?? r.addedAt), 'day')),
          h('td', { class: 'num' }, bytes(sizeOf(r))),
          h('td', { class: 'last' }, h('div', { class: 'row-actions' }, btn('Restore', 'sm', () => c.restore([r.id])), confirmBtn('Delete forever', `Delete ${r.name} for good?`, 'sm', () => c.purge([r.id])))),
        ),
      ),
    ),
  );
  return h(
    'div',
    { class: 'page' },
    h('div', { class: 'ph' }, h('div', {}, h('h1', {}, 'Trash'), h('p', {}, `Snapshots you remove stay here for ${TRASH_DAYS} days and can be restored, then they are deleted for good. Deleting them sooner frees the space they take in this browser.`))),
    c.available ? null : h('div', { class: 'warn-bar', style: 'margin:0 0 1rem' }, 'This browser is not letting Pinhole keep data (a private window, or storage turned off), so snapshots and the trash last only until this tab is closed.'),
    list.length
      ? h(
          'section',
          { class: 'box', style: 'margin-bottom:1rem' },
          boxHead(`${D.plural(list.length, 'snapshot')} in the trash`, `about ${bytes(total)}`, h('div', { class: 'row-actions' }, btn('Restore all', 'sm', () => c.restore(list.map((r) => r.id))), confirmBtn('Empty trash', `Delete ${D.plural(list.length, 'snapshot')} for good?`, 'sm', () => c.purge(list.map((r) => r.id))))),
          h('div', { class: 'table-wrap' }, stacked(table)),
        )
      : empty('The trash is empty', 'Snapshots you remove (the × next to an account in the top bar, or Move to trash on Data and storage) come here and can be restored.'),
    h('p', { class: 'dim', style: 'margin:0' }, 'Space used and everything else Pinhole keeps in this browser: ', on(h('a', { href: '#/data' }, 'Data and storage'), 'click', (e) => { e.preventDefault(); c.toData(); }), '.'),
  );
}
