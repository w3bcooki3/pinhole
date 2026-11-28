/**
 * Managed endpoints: API Gateway APIs and Lambda function URLs.
 *
 * These are doors into an account that no security group or network ACL
 * guards: the internet reaches them through AWS's own front end. What decides
 * who gets in is the route's authorization, the resource policy, and whether
 * the execute-api address is turned on at all. Behind a door, a private
 * integration (VPC link) or a function attached to a VPC reaches inside the
 * network, and from there the usual rules apply: the targets behind a VPC
 * link are evaluated like the targets behind a load balancer.
 *
 * Method: routes are classified by their authorization; the resource policy
 * is read for statements that allow or deny everyone, and for the source
 * address and VPC endpoint conditions that narrow them. Conditions on other
 * keys are reported as not evaluated rather than guessed.
 */
import { DOCS } from './docs.js';
import type { LbTargetResult } from './exposure.js';
import { evaluateTargets, lbLabel } from './exposure.js';
import { RangeSet, isIpv4Cidr } from './ipv4.js';
import type { Severity } from './risk.js';
import { compareSeverity } from './risk.js';
import { PROTO_TCP } from './types.js';
import type { EndpointRoute, Listener, LoadBalancer, ManagedEndpoint, NetworkModel, PolicyStatement, SgRule, VpcLink, Warning } from './types.js';

export interface EndpointReach {
  /** The route that leads inside ("GET /orders"), or "ANY /*" for a function URL. */
  route: string;
  via: 'vpc-link' | 'function';
  vpcLinkId?: string;
  loadBalancerArn?: string;
  loadBalancerName?: string;
  listenerPort?: number;
  /** What the load balancer behind the VPC link can reach, evaluated like any load balancer's targets. */
  targets?: LbTargetResult[];
  vpcId?: string;
  securityGroupIds?: string[];
  notes: string[];
}

export interface EndpointFinding {
  kind: ManagedEndpoint['kind'];
  resourceId: string;
  resourceName: string;
  urls: string[];
  severity: Severity;
  reasons: string[];
  /** Routes anyone who can reach the endpoint may call without credentials. */
  open: string[];
  /** Routes that need only an API key: a usage-plan key, not proof of who is calling. */
  keyOnly: string[];
  /** Routes that need IAM signatures, a JWT, a Cognito token or a Lambda authorizer. */
  guarded: string[];
  /** Who can reach it: "anyone", or the address ranges / VPC endpoints its resource policy allows. */
  callers: string[];
  /** Parts of the resource policy that were not evaluated (conditions on other keys). */
  caveats: string[];
  /** Ways the endpoint leads into a VPC. */
  reaches: EndpointReach[];
  docUrl: string;
}

export interface EndpointReport {
  findings: EndpointFinding[];
  warnings: Warning[];
}

const AUTH_LABEL: Record<EndpointRoute['auth'], string> = { none: 'no authorization', iam: 'IAM', cognito: 'Cognito', jwt: 'JWT', custom: 'Lambda authorizer' };
const KIND_LABEL: Record<ManagedEndpoint['kind'], string> = { 'rest-api': 'REST API', 'http-api': 'HTTP API', 'websocket-api': 'WebSocket API', 'function-url': 'Lambda function URL' };
export const endpointKindLabel = (k: ManagedEndpoint['kind']): string => KIND_LABEL[k];

const lower = (s: Severity): Severity => (s === 'critical' ? 'high' : s === 'high' ? 'medium' : s === 'medium' ? 'low' : 'info');

interface Callers {
  /** false when nobody on the internet gets through. */
  reachable: boolean;
  /** CIDRs when the policy narrows callers by address; undefined for anyone. */
  ranges?: string[];
  vpces?: string[];
  caveats: string[];
  why?: string;
}

/**
 * Who on the internet can call, from the resource policy.
 * REST APIs: with no policy, anyone; with one, a caller that does not sign with IAM needs an Allow that covers them, and any Deny wins.
 * Function URLs with AuthType NONE: callable only when a statement allows everyone to invoke it.
 */
function callers(ep: ManagedEndpoint): Callers {
  const caveats: string[] = [];
  const P = ep.policy;
  if (P === null) return { reachable: true, caveats: ['The resource policy is not in the snapshot; it may narrow who can call.'] };
  const needsAllow = ep.kind === 'function-url' || P !== undefined;
  const stmts = (P ?? []).filter((s) => s.invoke);
  const vpces = [...new Set(stmts.flatMap((s) => s.sourceVpces))];
  if (vpces.length) return { reachable: false, vpces, caveats, why: `its resource policy admits only calls through VPC endpoint${vpces.length > 1 ? 's' : ''} ${vpces.join(', ')}` };
  const note = (s: PolicyStatement) => { if (s.otherConditions.length) caveats.push(`A statement that ${s.effect === 'Allow' ? 'allows' : 'denies'} everyone has conditions that are not evaluated: ${s.otherConditions.join(', ')}.`); };
  // Deny statements for everyone
  let ranges: RangeSet | undefined;
  for (const s of stmts.filter((x) => x.effect === 'Deny' && x.anyone)) {
    note(s);
    if (s.otherConditions.length) continue;
    if (!s.sourceIps.length && !s.notSourceIps.length) return { reachable: false, caveats, why: 'its resource policy denies everyone' };
    if (s.notSourceIps.length) { const r = v4set(s.notSourceIps); ranges = ranges ? ranges.intersect(r) : r; }
    if (s.sourceIps.length) { const r = v4set(s.sourceIps); ranges = (ranges ?? ALL).subtract(r); }
  }
  if (needsAllow) {
    const allows = stmts.filter((x) => x.effect === 'Allow' && x.anyone);
    if (ep.kind === 'function-url' && allows.length) {
      // Public calls to a URL need both lambda:InvokeFunctionUrl and lambda:InvokeFunction allowed to everyone (Lambda documentation).
      const has = (re: RegExp) => allows.some((x) => x.actions.some((a) => a === '*' || a === 'lambda:*' || re.test(a)));
      if (!has(/^lambda:invokefunctionurl$|^lambda:invoke\*$/)) return { reachable: false, caveats, why: 'no statement in its resource policy lets everyone call the URL, so it answers 403' };
      if (!has(/^lambda:invokefunction$|^lambda:invoke\*$/)) caveats.push('The policy lets everyone call the URL (lambda:InvokeFunctionUrl) but not lambda:InvokeFunction, which Lambda now also requires for public calls: the URL may answer 403. Counted as open until checked.');
    }
    if (!allows.length) return { reachable: false, caveats, why: ep.kind === 'function-url' ? 'no statement in its resource policy lets everyone call the URL, so it answers 403' : 'its resource policy allows no one who does not sign with IAM' };
    allows.forEach(note);
    const open = allows.filter((x) => !x.otherConditions.length);
    if (!open.length) return { reachable: true, caveats };
    if (!open.some((x) => !x.sourceIps.length)) {
      const r = v4set(open.flatMap((x) => x.sourceIps));
      ranges = ranges ? ranges.intersect(r) : r;
    }
  }
  if (!ranges) return { reachable: true, caveats };
  if (ranges.isEmpty()) return { reachable: false, caveats, why: 'its resource policy leaves no address that may call' };
  const cidrs = ranges.toCidrs();
  return cidrs.length === 1 && cidrs[0] === '0.0.0.0/0' ? { reachable: true, caveats } : { reachable: true, ranges: cidrs, caveats };
}
const isV4 = (c: string) => /^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(c) && isIpv4Cidr(c.includes('/') ? c : c + '/32');
const ALL = RangeSet.of([{ start: 0, end: 0xffffffff }]);
/** IPv4 addresses and CIDRs from a policy condition; IPv6 ones are left out (IPv6 callers are not modelled for these). */
const v4set = (list: string[]) => RangeSet.fromCidrs(list.filter(isV4).map((c) => (c.includes('/') ? c : c + '/32')));

function listenerFor(model: NetworkModel, lb: LoadBalancer, port: number | undefined): Listener | undefined {
  const ls = model.listeners.filter((l) => l.loadBalancerArn === lb.arn);
  return port === undefined ? ls[0] : ls.find((l) => l.port === port);
}

/** Does any security group of the load balancer admit the VPC link's interfaces on this port? Undefined when it cannot be told. */
function admitsLink(model: NetworkModel, lb: LoadBalancer, link: VpcLink, port: number): boolean | undefined {
  if (!lb.securityGroupIds.length || !link.securityGroupIds.length) return undefined;
  const linkCidrs = link.subnetIds.map((id) => model.subnets.get(id)?.cidr).filter((c): c is NonNullable<typeof c> => !!c);
  const covers = (r: SgRule) => (r.protocol === '-1' || r.protocol === PROTO_TCP) && (r.fromPort === undefined || r.fromPort === -1 || (r.fromPort <= port && (r.toPort ?? r.fromPort) >= port));
  for (const gid of lb.securityGroupIds) {
    for (const r of model.securityGroups.get(gid)?.ingress ?? []) {
      if (!covers(r)) continue;
      if (r.referencedGroupId && link.securityGroupIds.includes(r.referencedGroupId)) return true;
      if (r.cidr && linkCidrs.some((c) => r.cidr!.start <= c.start && r.cidr!.end >= c.end)) return true;
    }
  }
  return false;
}

function reachThroughLink(model: NetworkModel, route: EndpointRoute, warnings: Warning[]): EndpointReach[] {
  const it = route.integration!;
  const base = { route: route.key, via: 'vpc-link' as const, ...(it.vpcLinkId ? { vpcLinkId: it.vpcLinkId } : {}) };
  const link = it.vpcLinkId ? model.vpcLinks?.get(it.vpcLinkId) : undefined;
  if (it.vpcLinkId && /\$\{/.test(it.vpcLinkId)) return [{ ...base, notes: [`The VPC link comes from a stage variable (${it.vpcLinkId}); which one each stage uses is not in the snapshot.`] }];
  if (!link) return [{ ...base, notes: [`VPC link ${it.vpcLinkId ?? '(none named)'} is not in the snapshot; what it reaches is not evaluated.`] }];
  const out: EndpointReach[] = [];
  const evalLb = (lb: LoadBalancer, listener: Listener | undefined, extra: string[]) => {
    const notes = [...extra];
    if (!listener) { out.push({ ...base, loadBalancerArn: lb.arn, loadBalancerName: lb.name, notes: [...notes, `No listener of ${lbLabel(lb)} ${lb.name} on port ${it.port ?? '(any)'}; the integration fails.`] }); return; }
    if (link.version === 2) {
      const ok = admitsLink(model, lb, link, listener.port);
      if (ok === false) notes.push(`The security groups of ${lbLabel(lb)} ${lb.name} do not admit the VPC link's interfaces (${link.securityGroupIds.join(', ')}) on port ${listener.port}: calls fail before the load balancer.`);
    }
    out.push({ ...base, loadBalancerArn: lb.arn, loadBalancerName: lb.name, listenerPort: listener.port, targets: evaluateTargets(model, lb, listener.port, PROTO_TCP, undefined, listener.targetGroupArns), vpcId: lb.vpcId, notes });
  };
  if (link.version === 1) {
    for (const arn of link.targetArns) {
      const lb = model.loadBalancers.get(arn);
      if (!lb) { out.push({ ...base, loadBalancerArn: arn, notes: [`Load balancer ${arn} is not in the snapshot.`] }); continue; }
      evalLb(lb, listenerFor(model, lb, it.port), []);
    }
  } else if (it.target && /^arn:aws[a-z-]*:elasticloadbalancing:.*:listener\//.test(it.target)) {
    const listener = model.listeners.find((l) => l.arn === it.target);
    const lb = listener ? model.loadBalancers.get(listener.loadBalancerArn) : undefined;
    if (!lb) out.push({ ...base, notes: [`Listener ${it.target} is not in the snapshot.`] });
    else evalLb(lb, listener, []);
  } else {
    out.push({ ...base, notes: [`The integration goes to ${it.target ?? 'a target that is not named'} (a Cloud Map service, say); its targets are not in the snapshot.`] });
  }
  if (!out.length) warnings.push({ code: 'vpc-link-empty', message: `VPC link ${link.id} has no targets in the snapshot.`, resourceIds: [link.id] });
  return out;
}

function analyseOne(model: NetworkModel, ep: ManagedEndpoint, warnings: Warning[]): EndpointFinding | undefined {
  if (ep.kind === 'rest-api' && ep.endpointTypes.length && ep.endpointTypes.every((t) => t.toUpperCase() === 'PRIVATE')) return undefined;   // reached only through interface endpoints
  // A WebSocket API is entered through $connect: its authorization decides for every other route.
  const connect = ep.kind === 'websocket-api' ? ep.routes.find((r) => r.key === '$connect') : undefined;
  const effective = (r: EndpointRoute) => (connect && r !== connect ? connect.auth : r.auth);
  const open = ep.routes.filter((r) => effective(r) === 'none' && !r.apiKey);
  const keyOnly = ep.routes.filter((r) => effective(r) === 'none' && r.apiKey);
  const guarded = ep.routes.filter((r) => effective(r) !== 'none');
  const who = callers(ep);
  const reasons: string[] = [];
  const reaches: EndpointReach[] = [];
  for (const r of open) if (r.integration?.kind === 'vpc-link') reaches.push(...reachThroughLink(model, r, warnings));
  if (ep.kind === 'function-url' && ep.functionVpc) {
    const sgs = ep.functionVpc.securityGroupIds;
    const wideOut = sgs.some((g) => (model.securityGroups.get(g)?.egress ?? []).some((e) => e.protocol === '-1' && e.cidr && e.cidr.prefixLength === 0));
    reaches.push({ route: 'ANY /*', via: 'function', ...(ep.functionVpc.vpcId ? { vpcId: ep.functionVpc.vpcId } : {}), securityGroupIds: sgs,
      notes: [`The function runs inside ${ep.functionVpc.vpcId ?? 'a VPC'} (subnets ${ep.functionVpc.subnetIds.join(', ')}): what it can reach there is set by the outbound rules of ${sgs.join(', ') || 'its security groups'}${wideOut ? ', which allow all traffic to anywhere' : ''}.`] });
  }

  let severity: Severity;
  const byPolicy = ep.kind !== 'function-url' && ep.policy !== undefined && (!!who.ranges || !!who.vpces || !who.reachable);
  const docUrl = ep.kind === 'function-url' ? DOCS.lambdaUrlAuth : byPolicy ? DOCS.apigwResourcePolicy : reaches.some((x) => x.via === 'vpc-link') ? (ep.kind === 'rest-api' ? DOCS.apigwRestVpcLink : DOCS.apigwHttpVpcLink) : DOCS.apigwAccess;
  if (ep.defaultEndpointDisabled) {
    severity = 'info';
    reasons.push('The execute-api address is turned off: the API answers only on its custom domain names, which are not in the snapshot.');
  } else if (!open.length && !keyOnly.length) {
    severity = 'info';
    reasons.push(ep.routes.length ? (ep.kind === 'function-url' ? 'Every call must be signed with IAM credentials.' : 'Every route needs authorization.') : 'No routes in the snapshot.');
  } else if (!who.reachable) {
    severity = 'info';
    reasons.push(`Not callable from the internet: ${who.why}.`);
  } else if (open.length) {
    const inside = reaches.filter((x) => x.via === 'function' || (x.targets ?? []).some((t) => t.verdict === 'reachable' || t.verdict === 'partial') || (!x.targets && x.via === 'vpc-link'));
    severity = inside.length ? 'high' : 'medium';
    if (ep.kind === 'function-url') reasons.push('Anyone can run the function: its URL takes calls without authorization.');
    else reasons.push(`${open.length} route${open.length > 1 ? 's' : ''} take${open.length > 1 ? '' : 's'} calls without authorization${connect && connect.auth === 'none' ? ' ($connect is open, so every route is)' : ''}.`);
    if (inside.some((x) => x.via === 'vpc-link')) reasons.push('Open routes lead into the VPC through a VPC link.');
    if (inside.some((x) => x.via === 'function')) reasons.push('The function runs inside a VPC.');
    if (who.ranges) { severity = lower(severity); reasons.push(`Its resource policy narrows callers to ${who.ranges.slice(0, 4).join(', ')}${who.ranges.length > 4 ? ` and ${who.ranges.length - 4} more` : ''}.`); }
  } else {
    severity = 'low';
    reasons.push(`${keyOnly.length} route${keyOnly.length > 1 ? 's need' : ' needs'} only an API key, which identifies a usage plan, not a caller.`);
  }
  if (ep.kind === 'function-url' && open.length && ep.corsOrigins?.includes('*')) reasons.push('CORS allows any origin: any web page can call it from a visitor’s browser.');
  const label = (r: EndpointRoute) => r.key + (effective(r) !== 'none' ? ` (${AUTH_LABEL[effective(r)]})` : '');
  return {
    kind: ep.kind, resourceId: ep.id, resourceName: ep.name, urls: ep.urls, severity, reasons,
    open: open.map(label), keyOnly: keyOnly.map(label), guarded: guarded.map(label),
    callers: who.vpces ? who.vpces.map((v) => `through ${v}`) : who.ranges ?? (who.reachable ? ['anyone'] : []),
    caveats: who.caveats, reaches, docUrl,
  };
}

export function analyzeEndpoints(model: NetworkModel): EndpointReport {
  const warnings: Warning[] = [];
  const findings = (model.endpoints ?? []).map((ep) => analyseOne(model, ep, warnings)).filter((f): f is EndpointFinding => !!f);
  findings.sort((a, b) => compareSeverity(a.severity, b.severity) || a.resourceName.localeCompare(b.resourceName));
  return { findings, warnings };
}
