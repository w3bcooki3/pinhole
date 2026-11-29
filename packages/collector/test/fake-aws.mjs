#!/usr/bin/env node
// A fake AWS backend that answers read-only API calls from a fixture snapshot.
//
// Used two ways:
//  - imported by collector.test.ts as the collector's `Send` function;
//  - executed as an `aws` binary on PATH to test scripts/cloudshell-collect.sh.
//    The fixture path comes from FAKE_AWS_SNAPSHOT; FAKE_AWS_FAIL lists
//    operations to fail with AccessDenied; FAKE_AWS_LOG records each call.
import { readFileSync, appendFileSync, realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export class AccessDenied extends Error {
  constructor(op) {
    super(`User is not authorized to perform: ${op}`);
    this.name = 'UnauthorizedOperation';
  }
}

/** Answers one call. Lists are split into pages of `pageSize` to exercise pagination. */
export function respond(snap, service, op, input, pageSize = 1) {
  const ec2 = snap.ec2 ?? {};
  const elb = snap.elbv2 ?? {};
  const page = (key, list) => {
    const start = Number(input.NextToken ?? input.Marker ?? input.position ?? 0);
    const items = (list ?? []).slice(start, start + pageSize);
    const next = start + pageSize < (list ?? []).length ? String(start + pageSize) : undefined;
    return { [key]: items, ...(next ? (service === 'elbv2' || service === 'elb' || service === 'lambda' ? { NextMarker: next } : service === 'apigateway' ? { position: next } : { NextToken: next }) : {}) };
  };
  const rest = (snap.apigateway?.RestApis ?? []), v2 = (snap.apigatewayv2?.Apis ?? []), fn = snap.lambda ?? {};
  switch (`${service}:${op}`) {
    case 'sts:GetCallerIdentity': return { Account: snap.accountId ?? '111122223333' };
    case 'ec2:DescribeVpcs': return page('Vpcs', ec2.Vpcs);
    case 'ec2:DescribeSubnets': return page('Subnets', ec2.Subnets);
    case 'ec2:DescribeRouteTables': return page('RouteTables', ec2.RouteTables);
    case 'ec2:DescribeInternetGateways': return page('InternetGateways', ec2.InternetGateways);
    case 'ec2:DescribeEgressOnlyInternetGateways': return page('EgressOnlyInternetGateways', ec2.EgressOnlyInternetGateways);
    case 'ec2:DescribeNatGateways': return page('NatGateways', ec2.NatGateways);
    // Not paginated in the real API. Real responses carry the customer gateway configuration and the tunnel keys.
    case 'ec2:DescribeAddresses': return { Addresses: ec2.Addresses ?? [] };
    case 'ec2:DescribeVpnGateways': return { VpnGateways: ec2.VpnGateways ?? [] };
    case 'ec2:DescribeVpnConnections': return { VpnConnections: (ec2.VpnConnections ?? []).map((v) => ({ ...v, CustomerGatewayConfiguration: '<vpn_connection><pre_shared_key>secret-psk</pre_shared_key></vpn_connection>', Options: { ...(v.Options ?? {}), TunnelOptions: [{ PreSharedKey: 'secret-psk' }] } })) };
    case 'ec2:DescribeVpcPeeringConnections': return page('VpcPeeringConnections', ec2.VpcPeeringConnections);
    case 'ec2:DescribeTransitGateways': return page('TransitGateways', ec2.TransitGateways);
    case 'ec2:DescribeTransitGatewayAttachments': return page('TransitGatewayAttachments', ec2.TransitGatewayAttachments);
    case 'ec2:DescribeTransitGatewayVpcAttachments': return page('TransitGatewayVpcAttachments', ec2.TransitGatewayVpcAttachments);
    case 'ec2:DescribeTransitGatewayRouteTables': return page('TransitGatewayRouteTables', ec2.TransitGatewayRouteTables);
    case 'ec2:SearchTransitGatewayRoutes': {
      // Not paginated in the real API: up to MaxResults, plus a flag when more exist.
      const all = (ec2.TransitGatewayRoutes ?? {})[input.TransitGatewayRouteTableId] ?? [];
      const max = Number(input.MaxResults ?? 1000);
      return { Routes: all.slice(0, max), AdditionalRoutesAvailable: all.length > max };
    }
    case 'ec2:DescribeNetworkAcls': return page('NetworkAcls', ec2.NetworkAcls);
    case 'ec2:DescribeSecurityGroups': return page('SecurityGroups', ec2.SecurityGroups);
    case 'ec2:DescribeSecurityGroupRules': return page('SecurityGroupRules', ec2.SecurityGroupRules);
    case 'ec2:DescribeManagedPrefixLists': return page('PrefixLists', ec2.ManagedPrefixLists);
    case 'ec2:GetManagedPrefixListEntries': return page('Entries', (ec2.PrefixListEntries ?? {})[input.PrefixListId]);
    case 'ec2:DescribeNetworkInterfaces': return page('NetworkInterfaces', ec2.NetworkInterfaces);
    case 'ec2:DescribeInstances': return page('Reservations', (ec2.Instances ?? []).map((i) => ({ Instances: [i] })));
    case 'ec2:DescribeVpcEndpoints': return page('VpcEndpoints', ec2.VpcEndpoints);
    case 'ec2:DescribeVpcEndpointServiceConfigurations': return page('ServiceConfigurations', ec2.VpcEndpointServiceConfigurations);
    case 'ec2:DescribeVpcEndpointServicePermissions': return page('AllowedPrincipals', ((ec2.VpcEndpointServicePermissions ?? {})[input.ServiceId] ?? []).map((p) => ({ ...p, ServiceId: input.ServiceId, ServicePermissionId: 'vpce-svc-perm-1' })));
    case 'ec2:DescribeVpcEndpointConnections': return page('VpcEndpointConnections', (ec2.VpcEndpointConnections ?? []).map((c) => ({ ...c, DnsEntries: [], CreationTimestamp: '2026-01-01T00:00:00Z' })));
    case 'elbv2:DescribeLoadBalancers': return page('LoadBalancers', elb.LoadBalancers);
    case 'elbv2:DescribeListeners': return page('Listeners', (elb.Listeners ?? []).filter((l) => l.LoadBalancerArn === input.LoadBalancerArn));
    case 'elbv2:DescribeRules':
      return page('Rules', (elb.Rules ?? []).filter((r) => r.ListenerArn === input.ListenerArn).map(({ ListenerArn, ...r }) => r));
    case 'elbv2:DescribeTargetGroups': return page('TargetGroups', elb.TargetGroups);
    case 'elbv2:DescribeTargetHealth': return { TargetHealthDescriptions: (elb.TargetHealth ?? {})[input.TargetGroupArn] ?? [] };
    case 'elbv2:DescribeTargetGroupAttributes': return { Attributes: (elb.TargetGroupAttributes ?? {})[input.TargetGroupArn] ?? [] };
    // Classic Load Balancers. Real health responses also carry a reason code and description.
    case 'elb:DescribeLoadBalancers': return page('LoadBalancerDescriptions', snap.elb?.LoadBalancerDescriptions);
    case 'elb:DescribeInstanceHealth':
      return { InstanceStates: ((snap.elb?.InstanceHealth ?? {})[input.LoadBalancerName] ?? []).map((h) => ({ ...h, ReasonCode: 'N/A', Description: 'N/A' })) };
    case 'network-firewall:ListFirewalls': return page('Firewalls', (snap.networkFirewall?.Firewalls ?? []).map((f) => ({ FirewallName: f.Firewall.FirewallName, FirewallArn: f.Firewall.FirewallArn })));
    case 'network-firewall:DescribeFirewall': {
      const f = (snap.networkFirewall?.Firewalls ?? []).find((x) => x.Firewall.FirewallArn === input.FirewallArn);
      return { UpdateToken: 'token', ...f };
    }
    case 'network-firewall:DescribeFirewallPolicy': return { UpdateToken: 'token', ...(snap.networkFirewall?.FirewallPolicies ?? {})[input.FirewallPolicyArn] };
    case 'network-firewall:DescribeRuleGroup': return { UpdateToken: 'token', ...(snap.networkFirewall?.RuleGroups ?? {})[input.RuleGroupArn] };
    // API Gateway. Real REST API answers carry more fields (createdDate, apiKeySource...); the collector keeps only what decides access.
    case 'apigateway:GetRestApis': return page('items', rest.map(({ Resources, Stages, ...a }) => ({ ...a, createdDate: '2026-01-01T00:00:00Z', apiKeySource: 'HEADER' })));
    case 'apigateway:GetResources': return page('items', (rest.find((a) => a.id === (input.restApiId ?? input.RestApiId))?.Resources ?? []).map((r) => ({ ...r, parentId: 'root' })));
    case 'apigateway:GetStages': return { item: (rest.find((a) => a.id === (input.restApiId ?? input.RestApiId))?.Stages ?? []).map((x) => ({ ...x, deploymentId: 'd1', variables: { secretish: 'stage-variable-value' } })) };
    case 'apigateway:GetVpcLinks': return page('items', snap.apigateway?.VpcLinks);
    case 'apigatewayv2:GetApis': return page('Items', v2.map(({ Routes, Integrations, Stages, ...a }) => ({ ...a, CreatedDate: '2026-01-01T00:00:00Z' })));
    case 'apigatewayv2:GetRoutes': return page('Items', v2.find((a) => a.ApiId === input.ApiId)?.Routes);
    case 'apigatewayv2:GetIntegrations': return page('Items', v2.find((a) => a.ApiId === input.ApiId)?.Integrations);
    case 'apigatewayv2:GetStages': return page('Items', v2.find((a) => a.ApiId === input.ApiId)?.Stages);
    case 'apigatewayv2:GetVpcLinks': return page('Items', snap.apigatewayv2?.VpcLinks);
    // Lambda. Real function configurations carry environment variables, which often hold secrets: the collector must drop them.
    case 'cloudfront:ListDistributions': {
      // Real answers carry each origin header's value, which is often a shared secret: the collectors keep names only.
      const all = (snap.cloudfront?.Distributions ?? []).map((d) => ({ ...d, Status: 'Deployed', Origins: { Quantity: (d.Origins?.Items ?? []).length, Items: (d.Origins?.Items ?? []).map((o) => ({ ...o, OriginPath: '', CustomHeaders: { Quantity: (o.CustomHeaders?.Items ?? []).length, Items: (o.CustomHeaders?.Items ?? []).map((h) => ({ ...h, HeaderValue: 'origin-secret-value' })) } })) } }));
      const start = Number(input.Marker ?? 0);
      const items = all.slice(start, start + pageSize);
      const next = start + pageSize < all.length ? String(start + pageSize) : undefined;
      return { DistributionList: { Quantity: items.length, Items: items, IsTruncated: !!next, ...(next ? { NextMarker: next } : {}) } };
    }
    case 'lambda:ListFunctions': return page('Functions', (fn.Functions ?? []).map((f) => ({ ...f, Runtime: 'nodejs22.x', Environment: { Variables: { DB_PASSWORD: 'secret-env-value' } } })));
    case 'lambda:ListFunctionUrlConfigs': return page('FunctionUrlConfigs', (fn.FunctionUrlConfigs ?? []).filter((u) => u.FunctionArn.endsWith(`:${input.FunctionName}`)).map((u) => ({ ...u, CreationTime: '2026-01-01T00:00:00Z' })));
    case 'lambda:GetPolicy': {
      const p = (fn.Policies ?? {})[input.FunctionName];
      if (p === undefined) { const e = new Error('The resource you requested does not exist.'); e.name = 'ResourceNotFoundException'; throw e; }
      return { Policy: p, RevisionId: 'r1' };
    }
    default: throw new Error(`fake-aws: unexpected call ${service}:${op}`);
  }
}

// ---------------------------------------------------------------- CLI mode

const pascal = (kebab) => kebab.split('-').map((w) => w[0].toUpperCase() + w.slice(1)).join('');

function main(argv) {
  const [service, command, ...rest] = argv;
  const op = pascal(command);
  const input = {};
  let query;
  let output = 'json';
  for (let i = 0; i < rest.length; i += 2) {
    const flag = rest[i];
    const value = rest[i + 1];
    if (flag === '--region') continue;
    if (flag === '--output') { output = value; continue; }
    if (flag === '--query') { query = value; continue; }
    if (flag === '--filters') continue;
    input[pascal(flag.replace(/^--/, ''))] = value;
  }
  if (process.env.FAKE_AWS_LOG) appendFileSync(process.env.FAKE_AWS_LOG, `${service}:${op}\n`);
  if ((process.env.FAKE_AWS_FAIL ?? '').split(',').includes(op)) {
    process.stderr.write(`An error occurred (UnauthorizedOperation) when calling the ${op} operation: not authorized\n`);
    process.exit(254);
  }
  const snap = JSON.parse(readFileSync(process.env.FAKE_AWS_SNAPSHOT, 'utf8'));
  const svc = service === 'elbv2' ? 'elbv2' : service;
  // The real CLI follows pagination itself; emulate by using one big page.
  let res;
  try {
    res = respond(snap, svc, op, input, Number.MAX_SAFE_INTEGER);
  } catch (e) {
    process.stderr.write(`An error occurred (${e.name}) when calling the ${op} operation: ${e.message}\n`);
    process.exit(254);
  }
  if (op === 'DescribeVpnConnections' && query) {
    // The projection the script asks for (checked against JMESPath separately): missing fields become null.
    const n = (v) => (v === undefined ? null : v);
    const map = (xs, f) => (Array.isArray(xs) ? xs.map(f) : null);
    process.stdout.write(JSON.stringify({ VpnConnections: res.VpnConnections.map((v) => ({ VpnConnectionId: n(v.VpnConnectionId), State: n(v.State), VpnGatewayId: n(v.VpnGatewayId), TransitGatewayId: n(v.TransitGatewayId), Options: { StaticRoutesOnly: n(v.Options?.StaticRoutesOnly) }, Routes: map(v.Routes, (r) => ({ DestinationCidrBlock: n(r.DestinationCidrBlock), State: n(r.State) })), VgwTelemetry: map(v.VgwTelemetry, (t) => ({ Status: n(t.Status) })) })) }));
    return;
  }
  if (query === 'Account' && output === 'text') {
    process.stdout.write(`${res.Account}\n`);
    return;
  }
  process.stdout.write(JSON.stringify(res));
}

// Compare real paths: the test runs this file through an `aws` symlink.
if (process.argv[1] && fileURLToPath(import.meta.url) === realpathSync(process.argv[1])) {
  main(process.argv.slice(2));
}
