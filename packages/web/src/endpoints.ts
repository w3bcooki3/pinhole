/** APIs page: API Gateway APIs and Lambda function URLs — doors no security group guards, and where their open routes lead. */
import { analyzeEndpoints, endpointKindLabel } from '@pinhole/engine';
import type { EndpointFinding, EndpointReport } from '@pinhole/engine';
import { h, on } from './dom.js';
import * as D from './data.js';
import type { Snap } from './data.js';
import { boxHead, empty, sevPill, stacked } from './ui.js';

const cache = new WeakMap<Snap, EndpointReport>();
export function endpointsOf(snap: Snap): EndpointReport {
  let r = cache.get(snap);
  if (!r) cache.set(snap, (r = analyzeEndpoints(snap.model)));
  return r;
}

const routes = (l: string[]) => (l.length ? h('span', { class: 'mono' }, l.join(', ')) : h('span', { class: 'faint' }, 'none'));

function detail(f: EndpointFinding): HTMLElement {
  return h(
    'section',
    { class: 'box' },
    boxHead(`${endpointKindLabel(f.kind)} ${f.resourceName}`, f.reasons.join(' ')),
    h(
      'div',
      { class: 'pad' },
      h(
        'dl',
        { class: 'kv' },
        h('dt', {}, 'ID'),
        h('dd', { class: 'mono' }, f.resourceId),
        h('dt', {}, 'Address'),
        h('dd', {}, ...f.urls.slice(0, 6).map((u) => h('div', { class: 'mono' }, u))),
        h('dt', {}, 'Open to everyone'),
        h('dd', {}, routes(f.open)),
        ...(f.keyOnly.length ? [h('dt', {}, 'Only an API key'), h('dd', {}, routes(f.keyOnly))] : []),
        h('dt', {}, 'Need authorization'),
        h('dd', {}, routes(f.guarded)),
        h('dt', {}, 'Who can call'),
        h('dd', {}, f.callers.length ? f.callers.join(', ') : 'No one from the internet'),
        ...(f.caveats.length ? [h('dt', {}, 'Not evaluated'), h('dd', {}, ...f.caveats.map((c) => h('div', {}, c)))] : []),
      ),
      ...f.reaches.map((r) =>
        h(
          'div',
          { class: 'ep-reach' },
          h('h3', {}, r.via === 'function' ? `The function runs in ${r.vpcId ?? 'a VPC'}` : `${r.route} → VPC link ${r.vpcLinkId ?? ''}${r.loadBalancerName ? ` → ${r.loadBalancerName}${r.listenerPort ? `:${r.listenerPort}` : ''}` : ''}`),
          ...(r.targets ?? []).map((t) => h('div', {}, h('span', { class: `pl-v ${t.verdict}` }, t.verdict), ` ${t.targetId}:${t.port}`, t.blockedAt ? h('span', { class: 'faint' }, ` at ${t.blockedAt.resourceId}: ${t.blockedAt.detail}`) : null)),
          ...r.notes.map((n) => h('p', { class: 'faint' }, n)),
        ),
      ),
      h('p', {}, h('a', { href: f.docUrl, target: '_blank', rel: 'noopener noreferrer' }, 'AWS documentation')),
    ),
  );
}

export function endpointsPage(ctx: { st: { snaps: Snap[] } }): HTMLElement {
  const rows = D.latestPerScope(ctx.st.snaps).flatMap((snap) => endpointsOf(snap).findings.map((f) => ({ snap, f })));
  const head = h('div', { class: 'ph' }, h('div', {}, h('h1', {}, 'APIs and function URLs'), h('p', {}, 'API Gateway APIs and Lambda function URLs take calls from the internet through AWS, not through your network: no security group guards them. Their routes’ authorization and resource policies decide who gets in, and VPC links and functions in a VPC decide where an open route leads.')));
  if (!rows.length) return h('div', { class: 'page' }, head, h('div', { class: 'box' }, empty('No APIs or function URLs', 'The loaded snapshots have no API Gateway APIs and no Lambda function URLs, or were collected before Pinhole read them.')));
  const box = h('div', { class: 'pl-detail' });
  const table = h(
    'table',
    { class: 't ep-list' },
    h('thead', {}, h('tr', {}, h('th', { class: 'first' }, 'Severity'), h('th', {}, 'Endpoint'), h('th', {}, 'Open routes'), h('th', {}, 'Who can call'), h('th', {}, 'Leads into'), h('th', { class: 'last hide-sm' }, 'Account and Region'))),
    h(
      'tbody',
      {},
      ...rows.map(({ snap, f }) => {
        const into = f.reaches.map((r) => (r.via === 'function' ? `function in ${r.vpcId ?? 'a VPC'}` : `${r.loadBalancerName ?? r.vpcLinkId ?? 'VPC link'}${r.listenerPort ? `:${r.listenerPort}` : ''}`));
        const tr = h(
          'tr',
          { class: 'click', tabindex: '0' },
          h('td', { class: 'first' }, sevPill(f.severity)),
          h('td', {}, f.resourceName, h('div', { class: 'faint' }, endpointKindLabel(f.kind))),
          h('td', { class: 'mono' }, [...f.open, ...f.keyOnly.map((k) => `${k} (API key)`)].slice(0, 4).join(', ') || '—'),
          h('td', {}, f.callers.join(', ') || '—'),
          h('td', { class: 'mono' }, into.join(', ') || '—'),
          h('td', { class: 'last hide-sm dim' }, `${snap.account} / ${snap.region}`),
        );
        const show = () => {
          table.querySelectorAll('tr.sel').forEach((x) => x.classList.remove('sel'));
          tr.classList.add('sel');
          box.replaceChildren(detail(f));
        };
        on(tr, 'click', show);
        on(tr, 'keydown', (e) => {
          if ((e as KeyboardEvent).key === 'Enter') show();
        });
        return tr;
      }),
    ),
  );
  const open = rows.filter((r) => r.f.severity !== 'info').length;
  return h('div', { class: 'page' }, head, h('section', { class: 'box', style: 'margin-bottom:1rem' }, boxHead('Endpoints', `${D.plural(rows.length, 'endpoint')}, ${open} open to callers without authorization or with only an API key · select one for details`), h('div', { class: 'table-wrap' }, stacked(table))), box);
}
