/**
 * Read-only snapshot collection.
 *
 * Every call goes through a `Send` function. In production it is backed by
 * the AWS SDK (sdk.ts); in tests by a fake. The collector refuses to send any
 * operation whose name does not start with Describe, Get, List or Search, so a
 * mutating call cannot slip in through a future edit.
 *
 * Failures of individual calls (typically AccessDenied for one API) do not
 * abort collection: they are recorded in `errors` and the analysis marks the
 * affected results as incomplete.
 */
import { SNAPSHOT_SCHEMA_VERSION } from '@pinhole/engine';
import type { Snapshot } from '@pinhole/engine';

export type Service = 'ec2' | 'elbv2' | 'elb' | 'network-firewall' | 'apigateway' | 'apigatewayv2' | 'lambda' | 'cloudfront' | 'sts';
export type Send = (service: Service, operation: string, input: Record<string, unknown>) => Promise<Record<string, unknown>>;

export const READ_ONLY_OPERATION = /^(Describe|Get|List|Search)[A-Z]/;

export interface CollectOptions {
  region: string;
  /** Called with a short message as each API is read. */
  onProgress?: (message: string) => void;
  toolVersion?: string;
}

/* eslint-disable @typescript-eslint/no-explicit-any */
type Json = any;

class Collector {
  readonly errors: { api: string; message: string }[] = [];

  constructor(
    private readonly send: Send,
    private readonly progress: (m: string) => void,
  ) {}

  private async call(service: Service, op: string, input: Record<string, unknown>): Promise<Json> {
    if (!READ_ONLY_OPERATION.test(op)) throw new Error(`Refusing to call non-read-only operation ${service}:${op}`);
    return this.send(service, op, input);
  }

  /** Follows NextToken (EC2, API Gateway v2), NextMarker/Marker (Elastic Load Balancing, Lambda) or position (API Gateway) until exhausted. */
  async all(service: Service, op: string, key: string, input: Record<string, unknown> = {}): Promise<Json[] | undefined> {
    this.progress(`${service}:${op}`);
    const out: Json[] = [];
    let token: string | undefined;
    const [ask, answer] = service === 'elbv2' || service === 'elb' || service === 'lambda' ? ['Marker', 'NextMarker'] : service === 'apigateway' ? ['position', 'position'] : ['NextToken', 'NextToken'];
    try {
      do {
        const page = token === undefined ? input : { ...input, [ask]: token };
        const res = await this.call(service, op, page);
        out.push(...((res[key] as Json[] | undefined) ?? []));
        const next = res[answer] as string | undefined;
        token = next && next !== token ? next : undefined;
      } while (token);
      return out;
    } catch (e) {
      this.errors.push({ api: `${service}:${op}`, message: errorMessage(e) });
      return undefined;
    }
  }

  /** A function's resource policy text; '' when it has none (GetPolicy answers ResourceNotFoundException), undefined when it could not be read. */
  async policy(functionArn: string): Promise<string | undefined> {
    try {
      const r = await this.call('lambda', 'GetPolicy', { FunctionName: functionArn });
      return typeof r.Policy === 'string' ? r.Policy : '';
    } catch (e) {
      if ((e as { name?: string }).name === 'ResourceNotFoundException') return '';
      this.errors.push({ api: 'lambda:GetPolicy', message: errorMessage(e) });
      return undefined;
    }
  }

  async one(service: Service, op: string, input: Record<string, unknown>): Promise<Json | undefined> {
    try {
      return await this.call(service, op, input);
    } catch (e) {
      this.errors.push({ api: `${service}:${op}`, message: errorMessage(e) });
      return undefined;
    }
  }
}

/** API Gateway methods, keeping only who may call and where the call goes. */
function methods(m: Json): Json {
  if (!m || typeof m !== 'object') return undefined;
  const out: Json = {};
  for (const [verb, x] of Object.entries(m as Record<string, Json>)) {
    const mi = x?.methodIntegration;
    out[verb] = { httpMethod: x?.httpMethod, authorizationType: x?.authorizationType, apiKeyRequired: x?.apiKeyRequired,
      ...(mi ? { methodIntegration: { type: mi.type, connectionType: mi.connectionType, connectionId: mi.connectionId, uri: mi.uri } } : {}) };
  }
  return out;
}

function errorMessage(e: unknown): string {
  let text = String(e);
  if (e && typeof e === 'object') {
    const name = (e as { name?: string }).name;
    const msg = (e as { message?: string }).message;
    text = [name, msg].filter(Boolean).join(': ') || text;
  }
  // One line, no control characters, bounded: it ends up in a file people read in a terminal.
  // eslint-disable-next-line no-control-regex
  return text.replace(/[\r\n\t]+/g, ' ').replace(/[\u0000-\u001f\u007f-\u009f]/g, '').slice(0, 4000);
}

/** Removes SDK response metadata and turns Dates into ISO strings. */
function clean<T>(value: T): T {
  return JSON.parse(JSON.stringify(value, (k, v) => (k === '$metadata' ? undefined : v))) as T;
}

function vpnConnection(v: Json): Json {
  return {
    VpnConnectionId: v.VpnConnectionId,
    ...(v.State ? { State: v.State } : {}),
    ...(v.VpnGatewayId ? { VpnGatewayId: v.VpnGatewayId } : {}),
    ...(v.TransitGatewayId ? { TransitGatewayId: v.TransitGatewayId } : {}),
    ...(typeof v.Options?.StaticRoutesOnly === 'boolean' ? { Options: { StaticRoutesOnly: v.Options.StaticRoutesOnly } } : {}),
    Routes: ((v.Routes as Json[] | undefined) ?? []).map((r) => ({ DestinationCidrBlock: r.DestinationCidrBlock, State: r.State })),
    VgwTelemetry: ((v.VgwTelemetry as Json[] | undefined) ?? []).map((t) => ({ Status: t.Status })),
  };
}

function set<T extends object, K extends keyof T>(obj: T, key: K, value: T[K] | undefined) {
  if (value !== undefined) obj[key] = value;
}

export async function collectSnapshot(send: Send, opts: CollectOptions): Promise<Snapshot> {
  const c = new Collector(send, opts.onProgress ?? (() => {}));
  const ec2: NonNullable<Snapshot['ec2']> = {};
  const elbv2: NonNullable<Snapshot['elbv2']> = {};

  const identity = await c.one('sts', 'GetCallerIdentity', {});

  // Independent describe calls. Kept sequential: accounts with many resources
  // hit EC2 API rate limits quickly, and the SDK already retries throttling.
  set(ec2, 'Vpcs', await c.all('ec2', 'DescribeVpcs', 'Vpcs'));
  set(ec2, 'Subnets', await c.all('ec2', 'DescribeSubnets', 'Subnets'));
  set(ec2, 'RouteTables', await c.all('ec2', 'DescribeRouteTables', 'RouteTables'));
  set(ec2, 'InternetGateways', await c.all('ec2', 'DescribeInternetGateways', 'InternetGateways'));
  set(ec2, 'EgressOnlyInternetGateways', await c.all('ec2', 'DescribeEgressOnlyInternetGateways', 'EgressOnlyInternetGateways'));
  set(ec2, 'NatGateways', await c.all('ec2', 'DescribeNatGateways', 'NatGateways'));
  // Elastic IPs, including those attached to nothing (billed by the hour either way).
  set(ec2, 'Addresses', await c.all('ec2', 'DescribeAddresses', 'Addresses'));
  set(ec2, 'VpnGateways', await c.all('ec2', 'DescribeVpnGateways', 'VpnGateways'));
  // Only the fields the analysis uses: the response also holds the customer
  // gateway configuration and tunnel options, which contain the pre-shared keys.
  set(ec2, 'VpnConnections', (await c.all('ec2', 'DescribeVpnConnections', 'VpnConnections'))?.map(vpnConnection));
  set(ec2, 'VpcPeeringConnections', await c.all('ec2', 'DescribeVpcPeeringConnections', 'VpcPeeringConnections'));
  set(ec2, 'TransitGateways', await c.all('ec2', 'DescribeTransitGateways', 'TransitGateways'));
  set(ec2, 'TransitGatewayAttachments', await c.all('ec2', 'DescribeTransitGatewayAttachments', 'TransitGatewayAttachments'));
  set(ec2, 'TransitGatewayVpcAttachments', await c.all('ec2', 'DescribeTransitGatewayVpcAttachments', 'TransitGatewayVpcAttachments'));
  set(ec2, 'TransitGatewayRouteTables', await c.all('ec2', 'DescribeTransitGatewayRouteTables', 'TransitGatewayRouteTables'));
  set(ec2, 'NetworkAcls', await c.all('ec2', 'DescribeNetworkAcls', 'NetworkAcls'));
  set(ec2, 'SecurityGroups', await c.all('ec2', 'DescribeSecurityGroups', 'SecurityGroups'));
  set(ec2, 'SecurityGroupRules', await c.all('ec2', 'DescribeSecurityGroupRules', 'SecurityGroupRules'));
  set(ec2, 'ManagedPrefixLists', await c.all('ec2', 'DescribeManagedPrefixLists', 'PrefixLists'));
  set(ec2, 'NetworkInterfaces', await c.all('ec2', 'DescribeNetworkInterfaces', 'NetworkInterfaces'));
  const reservations = await c.all('ec2', 'DescribeInstances', 'Reservations');
  set(ec2, 'Instances', reservations?.flatMap((r: Json) => r.Instances ?? []));
  set(ec2, 'VpcEndpoints', await c.all('ec2', 'DescribeVpcEndpoints', 'VpcEndpoints'));
  // PrivateLink: the endpoint services this account provides, who may connect, and who has.
  set(ec2, 'VpcEndpointServiceConfigurations', await c.all('ec2', 'DescribeVpcEndpointServiceConfigurations', 'ServiceConfigurations'));
  if (ec2.VpcEndpointServiceConfigurations?.length) {
    const perms: Record<string, Json[]> = {};
    for (const s of ec2.VpcEndpointServiceConfigurations) {
      const list = await c.all('ec2', 'DescribeVpcEndpointServicePermissions', 'AllowedPrincipals', { ServiceId: s.ServiceId });
      if (list) perms[s.ServiceId] = list.map((p: Json) => ({ Principal: p.Principal, PrincipalType: p.PrincipalType }));
    }
    ec2.VpcEndpointServicePermissions = perms;
    set(ec2, 'VpcEndpointConnections', (await c.all('ec2', 'DescribeVpcEndpointConnections', 'VpcEndpointConnections'))?.map((x: Json) => ({ ServiceId: x.ServiceId, VpcEndpointId: x.VpcEndpointId, VpcEndpointOwner: x.VpcEndpointOwner, VpcEndpointState: x.VpcEndpointState, ...(x.VpcEndpointRegion ? { VpcEndpointRegion: x.VpcEndpointRegion } : {}) })));
  }

  // Transit gateway routes, per route table. Only route tables owned by this
  // account can be searched; others are recorded as errors.
  const tgwRoutes: Record<string, Json[]> = {};
  for (const t of ec2.TransitGatewayRouteTables ?? []) {
    // Not paginated: at most MaxResults (1000) routes, with a flag when more exist.
    const res = await c.one('ec2', 'SearchTransitGatewayRoutes', {
      TransitGatewayRouteTableId: t.TransitGatewayRouteTableId,
      Filters: [{ Name: 'state', Values: ['active', 'blackhole'] }],
      MaxResults: 1000,
    });
    if (res?.AdditionalRoutesAvailable) {
      // A partial route table could make a path look blocked; leave it out so
      // paths through it are reported as unknown instead.
      c.errors.push({ api: 'ec2:SearchTransitGatewayRoutes', message: `${t.TransitGatewayRouteTableId} has more than 1000 routes; its routes were not used.` });
    } else if (res) tgwRoutes[t.TransitGatewayRouteTableId] = (res.Routes as Json[] | undefined) ?? [];
  }
  ec2.TransitGatewayRoutes = tgwRoutes;

  // Prefix list entries, only for lists that rules or routes actually use.
  const used = new Set<string>();
  for (const r of ec2.SecurityGroupRules ?? []) if (r.PrefixListId) used.add(r.PrefixListId);
  for (const rt of ec2.RouteTables ?? []) for (const r of rt.Routes ?? []) if (r.DestinationPrefixListId) used.add(r.DestinationPrefixListId);
  const entries: Record<string, Json[]> = {};
  for (const id of [...used].sort()) {
    const e = await c.all('ec2', 'GetManagedPrefixListEntries', 'Entries', { PrefixListId: id });
    if (e) entries[id] = e;
  }
  ec2.PrefixListEntries = entries;

  // Elastic Load Balancing v2.
  const lbs = await c.all('elbv2', 'DescribeLoadBalancers', 'LoadBalancers');
  set(elbv2, 'LoadBalancers', lbs);
  const listeners: Json[] = [];
  const rules: Json[] = [];
  for (const lb of lbs ?? []) {
    const ls = await c.all('elbv2', 'DescribeListeners', 'Listeners', { LoadBalancerArn: lb.LoadBalancerArn });
    for (const l of ls ?? []) {
      listeners.push(l);
      // Only application load balancers have listener rules beyond the default.
      if (lb.Type === 'application') {
        const rs = await c.all('elbv2', 'DescribeRules', 'Rules', { ListenerArn: l.ListenerArn });
        for (const r of rs ?? []) rules.push({ ...r, ListenerArn: l.ListenerArn });
      }
    }
  }
  elbv2.Listeners = listeners;
  elbv2.Rules = rules;
  const tgs = await c.all('elbv2', 'DescribeTargetGroups', 'TargetGroups');
  set(elbv2, 'TargetGroups', tgs);
  const health: Record<string, Json[]> = {};
  const attrs: Record<string, Json[]> = {};
  for (const tg of tgs ?? []) {
    const h = await c.one('elbv2', 'DescribeTargetHealth', { TargetGroupArn: tg.TargetGroupArn });
    if (h) health[tg.TargetGroupArn] = h.TargetHealthDescriptions ?? [];
    const a = await c.one('elbv2', 'DescribeTargetGroupAttributes', { TargetGroupArn: tg.TargetGroupArn });
    if (a) attrs[tg.TargetGroupArn] = a.Attributes ?? [];
  }
  elbv2.TargetHealth = health;
  elbv2.TargetGroupAttributes = attrs;

  // Classic Load Balancers (Elastic Load Balancing v1): old, often forgotten, often internet-facing.
  // Each one's listeners and registered instances are in the description; health is a separate call.
  const elb: NonNullable<Snapshot['elb']> = {};
  const classic = await c.all('elb', 'DescribeLoadBalancers', 'LoadBalancerDescriptions');
  set(elb, 'LoadBalancerDescriptions', classic);
  const classicHealth: Record<string, Json[]> = {};
  for (const lb of classic ?? []) {
    if (!lb.LoadBalancerName || !(lb.Instances ?? []).length) continue;
    const h = await c.one('elb', 'DescribeInstanceHealth', { LoadBalancerName: lb.LoadBalancerName });
    if (h) classicHealth[lb.LoadBalancerName] = (h.InstanceStates ?? []).map((x: Json) => ({ InstanceId: x.InstanceId, State: x.State }));
  }
  if (classic) elb.InstanceHealth = classicHealth;

  // AWS Network Firewall: each firewall, its policy, and the policy's rule groups.
  // AWS managed rule groups are not described: their rules are not published.
  const networkFirewall: NonNullable<Snapshot['networkFirewall']> = {};
  const firewalls = await c.all('network-firewall', 'ListFirewalls', 'Firewalls');
  if (firewalls?.length) {
    const described: Json[] = [];
    for (const f of firewalls) {
      const d = await c.one('network-firewall', 'DescribeFirewall', { FirewallArn: f.FirewallArn });
      if (d) described.push({ Firewall: d.Firewall, FirewallStatus: d.FirewallStatus });
    }
    networkFirewall.Firewalls = described;
    const policies: Record<string, Json> = {};
    for (const arn of new Set<string>(described.map((d) => d.Firewall?.FirewallPolicyArn).filter(Boolean))) {
      const p = await c.one('network-firewall', 'DescribeFirewallPolicy', { FirewallPolicyArn: arn });
      if (p) policies[arn] = { FirewallPolicyResponse: p.FirewallPolicyResponse, FirewallPolicy: p.FirewallPolicy };
    }
    networkFirewall.FirewallPolicies = policies;
    const groups: Record<string, Json> = {};
    const refs = Object.values(policies).flatMap((p: Json) => [...(p.FirewallPolicy?.StatelessRuleGroupReferences ?? []), ...(p.FirewallPolicy?.StatefulRuleGroupReferences ?? [])]);
    for (const arn of new Set<string>(refs.map((r: Json) => r.ResourceArn).filter((a: string) => a && !a.includes(':aws-managed:')))) {
      const g = await c.one('network-firewall', 'DescribeRuleGroup', { RuleGroupArn: arn });
      if (g) groups[arn] = { RuleGroupResponse: g.RuleGroupResponse, RuleGroup: g.RuleGroup };
    }
    networkFirewall.RuleGroups = groups;
  }

  // API Gateway and Lambda function URLs: doors into the account that no security group guards.
  // Only their configuration is read: routes and their authorization, integrations, resource policies.
  const apigateway: NonNullable<Snapshot['apigateway']> = {};
  const restApis = await c.all('apigateway', 'GetRestApis', 'items', { limit: 500 });
  if (restApis) {
    const out: Json[] = [];
    for (const a of restApis) {
      const resources = await c.all('apigateway', 'GetResources', 'items', { restApiId: a.id, embed: ['methods'], limit: 500 });
      const stages = await c.one('apigateway', 'GetStages', { restApiId: a.id });
      out.push({ id: a.id, name: a.name, endpointConfiguration: a.endpointConfiguration, disableExecuteApiEndpoint: a.disableExecuteApiEndpoint, policy: a.policy,
        ...(resources ? { Resources: resources.map((r: Json) => ({ id: r.id, path: r.path, resourceMethods: methods(r.resourceMethods) })) } : {}),
        ...(stages ? { Stages: (stages.item ?? []).map((x: Json) => ({ stageName: x.stageName, webAclArn: x.webAclArn })) } : {}) });
    }
    apigateway.RestApis = out;
    const links = await c.all('apigateway', 'GetVpcLinks', 'items', { limit: 500 });
    if (links) apigateway.VpcLinks = links.map((l: Json) => ({ id: l.id, name: l.name, targetArns: l.targetArns, status: l.status }));
  }
  const apigatewayv2: NonNullable<Snapshot['apigatewayv2']> = {};
  const apis = await c.all('apigatewayv2', 'GetApis', 'Items');
  if (apis) {
    const out: Json[] = [];
    for (const a of apis) {
      const routes = await c.all('apigatewayv2', 'GetRoutes', 'Items', { ApiId: a.ApiId });
      const ints = await c.all('apigatewayv2', 'GetIntegrations', 'Items', { ApiId: a.ApiId });
      const stages = await c.all('apigatewayv2', 'GetStages', 'Items', { ApiId: a.ApiId });
      out.push({ ApiId: a.ApiId, Name: a.Name, ProtocolType: a.ProtocolType, ApiEndpoint: a.ApiEndpoint, DisableExecuteApiEndpoint: a.DisableExecuteApiEndpoint,
        ...(routes ? { Routes: routes.map((r: Json) => ({ RouteId: r.RouteId, RouteKey: r.RouteKey, AuthorizationType: r.AuthorizationType, ApiKeyRequired: r.ApiKeyRequired, Target: r.Target })) } : {}),
        ...(ints ? { Integrations: ints.map((i: Json) => ({ IntegrationId: i.IntegrationId, IntegrationType: i.IntegrationType, ConnectionType: i.ConnectionType, ConnectionId: i.ConnectionId, IntegrationUri: i.IntegrationUri })) } : {}),
        ...(stages ? { Stages: stages.map((x: Json) => ({ StageName: x.StageName })) } : {}) });
    }
    apigatewayv2.Apis = out;
    const links = await c.all('apigatewayv2', 'GetVpcLinks', 'Items');
    if (links) apigatewayv2.VpcLinks = links.map((l: Json) => ({ VpcLinkId: l.VpcLinkId, Name: l.Name, SubnetIds: l.SubnetIds, SecurityGroupIds: l.SecurityGroupIds, VpcLinkStatus: l.VpcLinkStatus }));
  }
  const lambda: NonNullable<Snapshot['lambda']> = {};
  const fns = await c.all('lambda', 'ListFunctions', 'Functions');
  if (fns) {
    // Only where a function sits and who may call its URL: never its code, environment variables or configuration beyond that.
    lambda.Functions = fns.map((f: Json) => ({ FunctionName: f.FunctionName, FunctionArn: f.FunctionArn, ...(f.VpcConfig?.SubnetIds?.length ? { VpcConfig: { VpcId: f.VpcConfig.VpcId, SubnetIds: f.VpcConfig.SubnetIds, SecurityGroupIds: f.VpcConfig.SecurityGroupIds } } : {}) }));
    const urls: Json[] = [];
    const policies: Record<string, string> = {};
    let policiesKnown = true;
    for (const f of fns) {
      const u = await c.all('lambda', 'ListFunctionUrlConfigs', 'FunctionUrlConfigs', { FunctionName: f.FunctionName });
      for (const x of u ?? []) {
        urls.push({ FunctionArn: x.FunctionArn, FunctionUrl: x.FunctionUrl, AuthType: x.AuthType, ...(x.Cors?.AllowOrigins ? { Cors: { AllowOrigins: x.Cors.AllowOrigins } } : {}) });
        const p = await c.policy(x.FunctionArn);
        if (p === undefined) policiesKnown = false;
        else if (p) policies[x.FunctionArn] = p;
      }
    }
    lambda.FunctionUrlConfigs = urls;
    // A URL with no entry here has no policy; when a policy could not be read, the whole map is left out so nothing is assumed.
    if (urls.length && policiesKnown) lambda.Policies = policies;
  }

  // CloudFront is global: every distribution of the account, kept only for where it fetches from. The headers it
  // adds to origin requests are kept by name only: their values are often a shared secret.
  const distributions: Json[] = [];
  let marker: string | undefined;
  let cfOk = true;
  do {
    const r = await c.one('cloudfront', 'ListDistributions', marker ? { Marker: marker } : {});
    if (!r) { cfOk = false; break; }
    const list = r.DistributionList ?? {};
    for (const d of list.Items ?? []) {
      distributions.push({
        Id: d.Id, ARN: d.ARN, DomainName: d.DomainName, Enabled: d.Enabled, ...(d.WebACLId ? { WebACLId: d.WebACLId } : {}),
        Origins: { Items: (d.Origins?.Items ?? []).map((o: Json) => ({
          Id: o.Id, DomainName: o.DomainName,
          ...(o.CustomOriginConfig ? { CustomOriginConfig: { OriginProtocolPolicy: o.CustomOriginConfig.OriginProtocolPolicy, HTTPPort: o.CustomOriginConfig.HTTPPort, HTTPSPort: o.CustomOriginConfig.HTTPSPort } } : {}),
          ...(o.VpcOriginConfig?.VpcOriginId ? { VpcOriginConfig: { VpcOriginId: o.VpcOriginConfig.VpcOriginId } } : {}),
          ...(o.CustomHeaders?.Items?.length ? { CustomHeaders: { Items: o.CustomHeaders.Items.map((h: Json) => ({ HeaderName: h.HeaderName })) } } : {}),
        })) },
      });
    }
    const next = list.IsTruncated ? list.NextMarker : undefined;
    marker = next && next !== marker ? next : undefined;
  } while (marker);

  const snapshot: Snapshot = {
    schemaVersion: SNAPSHOT_SCHEMA_VERSION,
    source: 'aws-sdk',
    tool: { name: 'pinhole', ...(opts.toolVersion ? { version: opts.toolVersion } : {}) },
    collectedAt: new Date().toISOString(),
    ...(identity?.Account ? { accountId: identity.Account } : {}),
    region: opts.region,
    ec2,
    elbv2,
    ...(elb.LoadBalancerDescriptions?.length ? { elb } : {}),
    ...(networkFirewall.Firewalls ? { networkFirewall } : {}),
    ...(apigateway.RestApis?.length ? { apigateway } : {}),
    ...(apigatewayv2.Apis?.length ? { apigatewayv2 } : {}),
    ...(lambda.FunctionUrlConfigs?.length ? { lambda } : {}),
    ...(cfOk && distributions.length ? { cloudfront: { Distributions: distributions } } : {}),
    ...(c.errors.length ? { errors: c.errors } : {}),
  };
  return clean(snapshot);
}
