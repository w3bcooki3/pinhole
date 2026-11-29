/**
 * Converts a raw snapshot into the NetworkModel the evaluator works on.
 *
 * Everything that needs interpreting AWS field conventions lives here, so the
 * evaluator can assume clean data: numeric protocol strings, parsed CIDRs,
 * route targets classified by type, NACL entries sorted.
 */
import { normalizeFirewalls } from './firewall.js';
import { isIpv4Cidr, parseCidr } from './ipv4.js';
import { parseCidr6 } from './ipv6.js';
import { normalizeProtocol } from './packet.js';
import type { RawAction, RawIpPermission, RawListenerRule, RawRoute, Snapshot } from './snapshot.js';
import { assertSnapshot } from './snapshot.js';
import type {
  Cidr,
  Distribution,
  EndpointAuth,
  EndpointIntegration,
  EndpointRoute,
  Eni,
  Listener,
  ManagedEndpoint,
  NaclEntry,
  NetworkModel,
  PolicyStatement,
  Route,
  RouteTargetType,
  SgRule,
  TargetGroup,
  Warning,
  Route6,
  VpcLink,
} from './types.js';

/**
 * An Elastic IP is owned by an account (12 digits). Auto-assigned public IPs
 * report the owner "amazon", load balancer node addresses "amazon-elb".
 */
function isAccountOwner(owner: string | undefined): boolean {
  return owner !== undefined && /^\d{12}$/.test(owner);
}

function tagName(tags: { Key?: string; Value?: string }[] | undefined): string | undefined {
  return tags?.find((t) => t.Key === 'Name')?.Value;
}

function tagMap(tags: { Key?: string; Value?: string }[] | undefined): { tags?: Record<string, string> } {
  const out: Record<string, string> = {};
  for (const t of tags ?? []) if (t.Key !== undefined) out[t.Key] = t.Value ?? '';
  return Object.keys(out).length ? { tags: out } : {};
}

function tryCidr(text: string | undefined, warnings: Warning[], resourceId: string): Cidr | undefined {
  if (!text || !isIpv4Cidr(text)) return undefined;
  try {
    return parseCidr(text);
  } catch {
    warnings.push({ code: 'bad-cidr', message: `Could not parse CIDR "${text}".`, resourceIds: [resourceId] });
    return undefined;
  }
}

function classifyTarget(r: RawRoute): { type: RouteTargetType; id: string } {
  const gw = r.GatewayId;
  if (gw === 'local') return { type: 'local', id: 'local' };
  if (r.NatGatewayId) return { type: 'nat', id: r.NatGatewayId };
  if (r.VpcPeeringConnectionId) return { type: 'pcx', id: r.VpcPeeringConnectionId };
  if (r.TransitGatewayId) return { type: 'tgw', id: r.TransitGatewayId };
  if (r.EgressOnlyInternetGatewayId) return { type: 'eigw', id: r.EgressOnlyInternetGatewayId };
  if (r.NetworkInterfaceId) return { type: 'eni', id: r.NetworkInterfaceId };
  if (r.InstanceId) return { type: 'instance', id: r.InstanceId };
  if (gw?.startsWith('igw-')) return { type: 'igw', id: gw };
  if (gw?.startsWith('vgw-')) return { type: 'vgw', id: gw };
  if (gw?.startsWith('vpce-')) return { type: 'vpce', id: gw };
  const other = gw ?? r.CarrierGatewayId ?? r.LocalGatewayId ?? r.CoreNetworkArn ?? 'unknown';
  return { type: 'other', id: other };
}

function routeOrigin(r: RawRoute): Route['origin'] {
  if (r.Origin === 'CreateRouteTable' || r.GatewayId === 'local') return 'local';
  if (r.Origin === 'EnableVgwRoutePropagation') return 'propagated';
  return 'static';
}

/** Expands the classic IpPermissions shape into one rule per source. */
function rulesFromPermissions(groupId: string, perms: RawIpPermission[] | undefined, egress: boolean): SgRule[] {
  const out: SgRule[] = [];
  (perms ?? []).forEach((p, i) => {
    const base = {
      groupId,
      egress,
      protocol: normalizeProtocol(p.IpProtocol),
      ...(p.FromPort !== undefined ? { fromPort: p.FromPort } : {}),
      ...(p.ToPort !== undefined ? { toPort: p.ToPort } : {}),
    };
    // Synthetic IDs: stable and readable, but clearly not real sgr- IDs.
    let j = 0;
    const id = () => `${groupId}:${egress ? 'egress' : 'ingress'}:${i}.${j++}`;
    for (const r of p.IpRanges ?? []) {
      if (r.CidrIp && isIpv4Cidr(r.CidrIp)) out.push({ ...base, id: id(), cidr: parseCidr(r.CidrIp), ...(r.Description ? { description: r.Description } : {}) });
    }
    for (const r of p.Ipv6Ranges ?? []) {
      if (r.CidrIpv6) out.push({ ...base, id: id(), ipv6CidrText: r.CidrIpv6 });
    }
    for (const r of p.PrefixListIds ?? []) {
      if (r.PrefixListId) out.push({ ...base, id: id(), prefixListId: r.PrefixListId });
    }
    for (const r of p.UserIdGroupPairs ?? []) {
      if (r.GroupId) {
        out.push({
          ...base,
          id: id(),
          referencedGroupId: r.GroupId,
          ...(r.VpcId ? { referencedVpcId: r.VpcId } : {}),
          ...(r.VpcPeeringConnectionId ? { referencedPeeringConnectionId: r.VpcPeeringConnectionId } : {}),
        });
      }
    }
  });
  return out;
}

/**
 * CloudFront distributions whose origin is a load balancer of this snapshot. An origin names a load balancer by its
 * DNS name (dualstack. in front for dual-stack ones); only those are kept, since only their network can be judged.
 */
function normalizeDistributions(snap: Snapshot, model: NetworkModel): void {
  const byDns = new Map<string, string>();
  for (const lb of model.loadBalancers.values()) if (lb.dnsName) byDns.set(lb.dnsName, lb.arn);
  const out: Distribution[] = [];
  for (const d of snap.cloudfront?.Distributions ?? []) {
    const lbs = new Set<string>(), headers: Record<string, string[]> = {};
    for (const o of d.Origins?.Items ?? []) {
      if (o.VpcOriginConfig) continue; // a VPC origin reaches an internal load balancer privately
      const host = (o.DomainName ?? '').toLowerCase().replace(/\.$/, '').replace(/^dualstack\./, '');
      const arn = byDns.get(host);
      if (!arn) continue;
      lbs.add(arn);
      headers[arn] = [...new Set([...(headers[arn] ?? []), ...(o.CustomHeaders?.Items ?? []).map((h) => (h.HeaderName ?? '').toLowerCase()).filter(Boolean)])];
    }
    if (lbs.size) out.push({ id: d.Id, domain: d.DomainName ?? d.Id, enabled: d.Enabled !== false, waf: !!d.WebACLId, lbOrigins: [...lbs], originHeaders: headers });
  }
  if (out.length) model.distributions = out;
}

/**
 * What stands between a visitor and the targets of an Application Load Balancer listener: a sign-in action before the
 * forward (https://docs.aws.amazon.com/elasticloadbalancing/latest/application/listener-authenticate-users.html), or
 * no forward at all (a redirect to HTTPS, a fixed response). Each way in is the default actions or one rule's actions.
 */
export function listenerGate(ways: RawAction[][]): Pick<Listener, 'signIn' | 'forwardsNothing'> {
  const forwarding = ways.filter((w) => w.some((a) => a.Type === 'forward' || a.TargetGroupArn));
  if (forwarding.length === 0) {
    const types = new Set(ways.flat().map((a) => a.Type));
    if (types.size === 1 && types.has('redirect')) return { forwardsNothing: 'redirect' };
    if (types.size > 0 && [...types].every((t) => t === 'redirect' || t === 'fixed-response')) return { forwardsNothing: 'fixed-response' };
    return {};
  }
  const auth = (w: RawAction[]) => w.find((a) => a.Type === 'authenticate-oidc' || a.Type === 'authenticate-cognito');
  const signed = forwarding.map(auth).filter((a): a is RawAction => !!a);
  if (signed.length === 0) return {};
  const a = signed[0]!;
  const by = a.Type === 'authenticate-oidc'
    ? (a.AuthenticateOidcConfig?.Issuer ?? 'an OpenID Connect provider').replace(/^https?:\/\//, '').replace(/\/$/, '')
    : (a.AuthenticateCognitoConfig?.UserPoolArn?.split('/').pop() ?? 'a Cognito user pool');
  return { signIn: { kind: a.Type === 'authenticate-oidc' ? 'OIDC' : 'Cognito', by, skipped: forwarding.length - signed.length } };
}

function forwardTargets(actions: RawAction[] | undefined): string[] {
  const arns: string[] = [];
  for (const a of actions ?? []) {
    if (a.Type !== 'forward') continue;
    if (a.TargetGroupArn) arns.push(a.TargetGroupArn);
    for (const tg of a.ForwardConfig?.TargetGroups ?? []) if (tg.TargetGroupArn) arns.push(tg.TargetGroupArn);
  }
  return arns;
}

/**
 * ELB node interfaces carry the description "ELB <type>/<name>/<id>", where
 * the second part is the tail of the load balancer ARN.
 */
function elbEniDescription(lbArn: string): string | undefined {
  const m = /:loadbalancer\/((?:app|net|gwy)\/[^/]+\/[^/]+)$/.exec(lbArn);
  return m ? `ELB ${m[1]}` : undefined;
}

export function normalize(input: unknown): NetworkModel {
  assertSnapshot(input);
  const snap: Snapshot = input;
  const ec2 = snap.ec2 ?? {};
  const elb = snap.elbv2 ?? {};
  const warnings: Warning[] = [];

  const model: NetworkModel = {
    ...(snap.accountId ? { accountId: snap.accountId } : {}),
    ...(snap.region ? { region: snap.region } : {}),
    vpcs: new Map(),
    subnets: new Map(),
    routeTables: new Map(),
    nacls: new Map(),
    securityGroups: new Map(),
    prefixLists: new Map(),
    internetGateways: new Map(),
    natGateways: new Map(),
    elasticIps: new Map(),
    ...(ec2.Addresses ? { elasticIpsKnown: true } : {}),
    vpnGateways: new Map(),
    vpnConnections: new Map(),
    peerings: new Map(),
    transitGateways: new Map(),
    tgwAttachments: new Map(),
    tgwRouteTables: new Map(),
    enis: new Map(),
    instances: new Map(),
    loadBalancers: new Map(),
    listeners: [],
    targetGroups: new Map(),
    vpcEndpoints: new Map(),
    endpointServices: new Map(),
    firewalls: new Map(),
    firewallPolicies: new Map(),
    firewallRuleGroups: new Map(),
    warnings,
  };

  for (const e of snap.errors ?? []) {
    warnings.push({
      code: 'collection-error',
      message: `Collector could not read ${e.api}: ${e.message}. Results involving this data may be incomplete.`,
      resourceIds: [],
    });
  }

  // ---- VPCs and subnets
  for (const v of ec2.Vpcs ?? []) {
    const texts = new Set<string>();
    for (const a of v.CidrBlockAssociationSet ?? []) {
      const state = a.CidrBlockState?.State;
      if (a.CidrBlock && (!state || state === 'associated')) texts.add(a.CidrBlock);
    }
    if (texts.size === 0 && v.CidrBlock) texts.add(v.CidrBlock);
    model.vpcs.set(v.VpcId, {
      id: v.VpcId,
      cidrs: [...texts].map((t) => tryCidr(t, warnings, v.VpcId)).filter((c): c is Cidr => !!c),
      ipv6CidrTexts: (v.Ipv6CidrBlockAssociationSet ?? []).map((a) => a.Ipv6CidrBlock).filter((x): x is string => !!x),
      ...(v.OwnerId ? { ownerId: v.OwnerId } : {}),
      ...tagMap(v.Tags),
    });
  }
  for (const s of ec2.Subnets ?? []) {
    const cidr = tryCidr(s.CidrBlock, warnings, s.SubnetId);
    if (!cidr) continue;
    model.subnets.set(s.SubnetId, {
      id: s.SubnetId,
      vpcId: s.VpcId,
      cidr,
      availabilityZone: s.AvailabilityZone ?? '',
      ...(s.AvailabilityZoneId ? { availabilityZoneId: s.AvailabilityZoneId } : {}),
      ...tagMap(s.Tags),
    });
  }

  // ---- Prefix lists (needed by routes and SG rules)
  const entriesById = ec2.PrefixListEntries ?? {};
  const listIds = new Set<string>([...(ec2.ManagedPrefixLists ?? []).map((p) => p.PrefixListId), ...Object.keys(entriesById)]);
  for (const id of listIds) {
    const meta = (ec2.ManagedPrefixLists ?? []).find((p) => p.PrefixListId === id);
    const raw = Object.hasOwn(entriesById, id) ? entriesById[id] : undefined;
    const entries: Cidr[] = [];
    let hasIpv6 = false;
    for (const e of raw ?? []) {
      if (e.Cidr && isIpv4Cidr(e.Cidr)) entries.push(parseCidr(e.Cidr));
      else if (e.Cidr) hasIpv6 = true;
    }
    model.prefixLists.set(id, { id, name: meta?.PrefixListName ?? id, entries, entriesKnown: raw !== undefined, hasIpv6Entries: hasIpv6 });
  }

  // ---- Route tables
  for (const rt of ec2.RouteTables ?? []) {
    const routes: Route[] = [];
    const routes6: Route6[] = [];
    for (const r of rt.Routes ?? []) {
      if (r.DestinationIpv6CidrBlock && !r.DestinationCidrBlock) {
        try {
          routes6.push({ destination: parseCidr6(r.DestinationIpv6CidrBlock).text, target: r.EgressOnlyInternetGatewayId ? { type: 'eigw', id: r.EgressOnlyInternetGatewayId } : classifyTarget(r), state: r.State === 'blackhole' ? 'blackhole' : 'active' });
        } catch {
          warnings.push({ code: 'bad-cidr', message: `Could not parse IPv6 CIDR "${r.DestinationIpv6CidrBlock}".`, resourceIds: [rt.RouteTableId] });
        }
        continue;
      }
      if (!r.DestinationCidrBlock && !r.DestinationPrefixListId) continue;
      const destination = tryCidr(r.DestinationCidrBlock, warnings, rt.RouteTableId);
      if (r.DestinationCidrBlock && !destination) continue;
      routes.push({
        ...(destination ? { destination } : {}),
        ...(r.DestinationPrefixListId && !destination ? { destinationPrefixListId: r.DestinationPrefixListId } : {}),
        target: classifyTarget(r),
        state: r.State === 'blackhole' ? 'blackhole' : 'active',
        origin: routeOrigin(r),
      });
    }
    const assoc = (rt.Associations ?? []).filter((a) => !a.AssociationState?.State || a.AssociationState.State === 'associated');
    model.routeTables.set(rt.RouteTableId, {
      id: rt.RouteTableId,
      vpcId: rt.VpcId,
      isMain: assoc.some((a) => a.Main === true),
      subnetIds: assoc.map((a) => a.SubnetId).filter((x): x is string => !!x),
      gatewayIds: assoc.map((a) => a.GatewayId).filter((x): x is string => !!x),
      routes,
      routes6,
    });
  }

  // ---- Network ACLs
  for (const n of ec2.NetworkAcls ?? []) {
    const entries: NaclEntry[] = [];
    for (const e of n.Entries ?? []) {
      const cidr = tryCidr(e.CidrBlock, warnings, n.NetworkAclId);
      const protocol = normalizeProtocol(e.Protocol);
      entries.push({
        ruleNumber: e.RuleNumber,
        egress: e.Egress,
        action: e.RuleAction === 'allow' ? 'allow' : 'deny',
        protocol,
        ...(cidr ? { cidr } : {}),
        ...(e.Ipv6CidrBlock ? { ipv6CidrText: e.Ipv6CidrBlock } : {}),
        ...(e.PortRange && e.PortRange.From !== undefined ? { portRange: { from: e.PortRange.From, to: e.PortRange.To ?? e.PortRange.From } } : {}),
        ...(e.IcmpTypeCode ? { icmp: { type: e.IcmpTypeCode.Type ?? -1, code: e.IcmpTypeCode.Code ?? -1 } } : {}),
      });
    }
    entries.sort((a, b) => a.ruleNumber - b.ruleNumber);
    model.nacls.set(n.NetworkAclId, {
      id: n.NetworkAclId,
      vpcId: n.VpcId,
      isDefault: n.IsDefault === true,
      entries,
      subnetIds: (n.Associations ?? []).map((a) => a.SubnetId).filter((x): x is string => !!x),
    });
  }

  // ---- Security groups. Prefer DescribeSecurityGroupRules because it carries
  // the sgr- rule IDs we cite in findings.
  const rulesByGroup = new Map<string, SgRule[]>();
  for (const r of ec2.SecurityGroupRules ?? []) {
    const rule: SgRule = {
      id: r.SecurityGroupRuleId,
      groupId: r.GroupId,
      egress: r.IsEgress,
      protocol: normalizeProtocol(r.IpProtocol),
      ...(r.FromPort !== undefined ? { fromPort: r.FromPort } : {}),
      ...(r.ToPort !== undefined ? { toPort: r.ToPort } : {}),
      ...(r.CidrIpv4 ? { cidr: parseCidr(r.CidrIpv4) } : {}),
      ...(r.CidrIpv6 ? { ipv6CidrText: r.CidrIpv6 } : {}),
      ...(r.PrefixListId ? { prefixListId: r.PrefixListId } : {}),
      ...(r.ReferencedGroupInfo?.GroupId ? { referencedGroupId: r.ReferencedGroupInfo.GroupId } : {}),
      ...(r.ReferencedGroupInfo?.VpcId ? { referencedVpcId: r.ReferencedGroupInfo.VpcId } : {}),
      ...(r.ReferencedGroupInfo?.VpcPeeringConnectionId ? { referencedPeeringConnectionId: r.ReferencedGroupInfo.VpcPeeringConnectionId } : {}),
      ...(r.Description ? { description: r.Description } : {}),
    };
    const list = rulesByGroup.get(r.GroupId) ?? [];
    list.push(rule);
    rulesByGroup.set(r.GroupId, list);
  }
  for (const g of ec2.SecurityGroups ?? []) {
    const fromRulesApi = rulesByGroup.get(g.GroupId);
    const rules = fromRulesApi ?? [...rulesFromPermissions(g.GroupId, g.IpPermissions, false), ...rulesFromPermissions(g.GroupId, g.IpPermissionsEgress, true)];
    model.securityGroups.set(g.GroupId, {
      id: g.GroupId,
      name: g.GroupName ?? g.GroupId,
      vpcId: g.VpcId ?? '',
      ...tagMap(g.Tags),
      ingress: rules.filter((r) => !r.egress),
      egress: rules.filter((r) => r.egress),
    });
  }

  // ---- Gateways
  for (const g of ec2.InternetGateways ?? []) {
    const att = (g.Attachments ?? []).find((a) => a.State === 'available' || a.State === 'attached');
    model.internetGateways.set(g.InternetGatewayId, { id: g.InternetGatewayId, ...(att?.VpcId ? { vpcId: att.VpcId } : {}) });
  }
  for (const n of ec2.NatGateways ?? []) {
    model.natGateways.set(n.NatGatewayId, {
      id: n.NatGatewayId,
      vpcId: n.VpcId,
      subnetId: n.SubnetId,
      state: n.State ?? 'available',
      connectivity: n.ConnectivityType === 'private' ? 'private' : 'public',
      privateIps: (n.NatGatewayAddresses ?? []).map((a) => a.PrivateIp).filter((x): x is string => !!x),
      publicIps: (n.NatGatewayAddresses ?? []).map((a) => a.PublicIp).filter((x): x is string => !!x),
    });
  }
  for (const a of ec2.Addresses ?? []) {
    if (!a.PublicIp) continue;
    const name = a.Tags?.find((t) => t.Key === 'Name')?.Value;
    const id = a.AllocationId ?? a.PublicIp;
    model.elasticIps.set(id, { id, publicIp: a.PublicIp, ...(name ? { name } : {}), ...(a.AssociationId ? { associationId: a.AssociationId } : {}), ...(a.NetworkInterfaceId ? { eniId: a.NetworkInterfaceId } : {}), ...(a.InstanceId ? { instanceId: a.InstanceId } : {}) });
  }
  for (const g of ec2.VpnGateways ?? []) {
    model.vpnGateways.set(g.VpnGatewayId, { id: g.VpnGatewayId, state: g.State ?? 'available', vpcIds: (g.VpcAttachments ?? []).filter((a) => a.State === 'attached' && a.VpcId).map((a) => a.VpcId!) });
  }
  for (const v of ec2.VpnConnections ?? []) {
    const tel = v.VgwTelemetry ?? [];
    model.vpnConnections.set(v.VpnConnectionId, {
      id: v.VpnConnectionId,
      state: v.State ?? 'available',
      ...(v.VpnGatewayId ? { vgwId: v.VpnGatewayId } : {}),
      ...(v.TransitGatewayId ? { tgwId: v.TransitGatewayId } : {}),
      staticRoutes: (v.Routes ?? []).filter((r) => r.State !== 'deleted' && r.DestinationCidrBlock).map((r) => tryCidr(r.DestinationCidrBlock!, warnings, v.VpnConnectionId)).filter((c): c is Cidr => !!c),
      tunnels: tel.length,
      tunnelsUp: tel.filter((t) => t.Status === 'UP').length,
    });
  }
  for (const p of ec2.VpcPeeringConnections ?? []) {
    const cidrs = (info: typeof p.RequesterVpcInfo) => {
      const texts = new Set<string>((info?.CidrBlockSet ?? []).map((c) => c.CidrBlock).filter((x): x is string => !!x));
      if (texts.size === 0 && info?.CidrBlock) texts.add(info.CidrBlock);
      return [...texts].map((t) => tryCidr(t, warnings, p.VpcPeeringConnectionId)).filter((c): c is Cidr => !!c);
    };
    model.peerings.set(p.VpcPeeringConnectionId, {
      id: p.VpcPeeringConnectionId,
      status: p.Status?.Code ?? 'unknown',
      requesterVpcId: p.RequesterVpcInfo?.VpcId ?? '',
      requesterCidrs: cidrs(p.RequesterVpcInfo),
      ...(p.RequesterVpcInfo?.Region ? { requesterRegion: p.RequesterVpcInfo.Region } : {}),
      accepterVpcId: p.AccepterVpcInfo?.VpcId ?? '',
      accepterCidrs: cidrs(p.AccepterVpcInfo),
      ...(p.AccepterVpcInfo?.Region ? { accepterRegion: p.AccepterVpcInfo.Region } : {}),
    });
  }

  // ---- Transit gateways
  for (const t of ec2.TransitGateways ?? []) {
    model.transitGateways.set(t.TransitGatewayId, { id: t.TransitGatewayId, sgReferencing: t.Options?.SecurityGroupReferencingSupport === 'enable' });
  }
  const vpcAttach = new Map((ec2.TransitGatewayVpcAttachments ?? []).map((a) => [a.TransitGatewayAttachmentId, a]));
  for (const a of ec2.TransitGatewayAttachments ?? []) {
    const va = vpcAttach.get(a.TransitGatewayAttachmentId);
    const assocState = a.Association?.State;
    model.tgwAttachments.set(a.TransitGatewayAttachmentId, {
      id: a.TransitGatewayAttachmentId,
      tgwId: a.TransitGatewayId,
      resourceType: a.ResourceType ?? 'unknown',
      resourceId: a.ResourceId ?? '',
      state: a.State ?? 'available',
      ...(a.Association?.TransitGatewayRouteTableId && (!assocState || assocState === 'associated')
        ? { associatedRouteTableId: a.Association.TransitGatewayRouteTableId }
        : {}),
      subnetIds: va?.SubnetIds ?? [],
      // The attachment option defaults to enabled (TGW VPC attachments guide);
      // the TGW-level option must also be on, which the evaluator checks.
      sgReferencing: va?.Options?.SecurityGroupReferencingSupport !== 'disable',
    });
  }
  const tgwRoutes = ec2.TransitGatewayRoutes ?? {};
  for (const t of ec2.TransitGatewayRouteTables ?? []) {
    const raw = Object.hasOwn(tgwRoutes, t.TransitGatewayRouteTableId) ? tgwRoutes[t.TransitGatewayRouteTableId] : undefined;
    model.tgwRouteTables.set(t.TransitGatewayRouteTableId, {
      id: t.TransitGatewayRouteTableId,
      tgwId: t.TransitGatewayId,
      routesKnown: raw !== undefined,
      routes: (raw ?? [])
        .filter((r) => r.DestinationCidrBlock ? isIpv4Cidr(r.DestinationCidrBlock) : !!r.PrefixListId)
        .map((r) => ({
          ...(r.DestinationCidrBlock ? { destination: parseCidr(r.DestinationCidrBlock) } : {}),
          ...(r.PrefixListId && !r.DestinationCidrBlock ? { prefixListId: r.PrefixListId } : {}),
          attachmentIds: (r.TransitGatewayAttachments ?? []).map((x) => x.TransitGatewayAttachmentId).filter((x): x is string => !!x),
          type: r.Type === 'propagated' ? 'propagated' : 'static',
          state: r.State === 'blackhole' ? 'blackhole' : 'active',
        })),
    });
  }

  // ---- Interfaces and instances
  for (const n of ec2.NetworkInterfaces ?? []) {
    const privs = [...(n.PrivateIpAddresses ?? [])].sort((a, b) => Number(b.Primary === true) - Number(a.Primary === true));
    const privateIps = privs.map((p) => p.PrivateIpAddress).filter((x): x is string => !!x);
    if (privateIps.length === 0 && n.PrivateIpAddress) privateIps.push(n.PrivateIpAddress);
    const publicAddresses: Eni['publicAddresses'] = [];
    for (const p of privs) {
      if (p.Association?.PublicIp && p.PrivateIpAddress) {
        publicAddresses.push({ publicIp: p.Association.PublicIp, privateIp: p.PrivateIpAddress, elastic: isAccountOwner(p.Association.IpOwnerId) });
      }
    }
    if (publicAddresses.length === 0 && n.Association?.PublicIp && privateIps[0]) {
      publicAddresses.push({ publicIp: n.Association.PublicIp, privateIp: privateIps[0], elastic: isAccountOwner(n.Association.IpOwnerId) });
    }
    model.enis.set(n.NetworkInterfaceId, {
      id: n.NetworkInterfaceId,
      subnetId: n.SubnetId,
      vpcId: n.VpcId,
      interfaceType: n.InterfaceType ?? 'interface',
      description: n.Description ?? '',
      requesterManaged: n.RequesterManaged === true,
      privateIps,
      publicAddresses,
      groupIds: (n.Groups ?? []).map((g) => g.GroupId).filter((x): x is string => !!x),
      ...(n.Attachment?.InstanceId ? { instanceId: n.Attachment.InstanceId } : {}),
      hasIpv6: (n.Ipv6Addresses ?? []).length > 0,
      ipv6Addresses: (n.Ipv6Addresses ?? []).map((a) => a.Ipv6Address).filter((x): x is string => !!x),
    });
  }
  for (const i of ec2.Instances ?? []) {
    const nics = i.NetworkInterfaces ?? [];
    const primary = nics.find((x) => x.Attachment?.DeviceIndex === 0) ?? nics[0];
    const name = tagName(i.Tags);
    model.instances.set(i.InstanceId, {
      id: i.InstanceId,
      ...(name ? { name } : {}),
      ...tagMap(i.Tags),
      state: i.State?.Name ?? 'unknown',
      ...(primary?.NetworkInterfaceId ? { primaryEniId: primary.NetworkInterfaceId } : {}),
      eniIds: nics.map((x) => x.NetworkInterfaceId).filter((x): x is string => !!x),
    });
  }
  // Instances that were not collected still get a record from their ENIs.
  for (const eni of model.enis.values()) {
    if (eni.instanceId && !model.instances.has(eni.instanceId)) {
      model.instances.set(eni.instanceId, { id: eni.instanceId, state: 'unknown', primaryEniId: eni.id, eniIds: [eni.id] });
    }
  }

  for (const e of ec2.VpcEndpoints ?? []) {
    model.vpcEndpoints.set(e.VpcEndpointId, {
      id: e.VpcEndpointId,
      type: e.VpcEndpointType ?? 'unknown',
      serviceName: e.ServiceName ?? '',
      vpcId: e.VpcId ?? '',
      ...(e.SubnetIds?.length ? { subnetIds: e.SubnetIds } : {}),
      ...(e.NetworkInterfaceIds?.length ? { eniIds: e.NetworkInterfaceIds } : {}),
      ...(e.Groups?.length ? { groupIds: e.Groups.map((g) => g.GroupId).filter((x): x is string => !!x) } : {}),
      ...(typeof e.PolicyDocument === 'string' ? { policy: e.PolicyDocument } : {}),
      ...(e.State ? { state: e.State } : {}),
    });
  }
  const perms = ec2.VpcEndpointServicePermissions;
  for (const c of ec2.VpcEndpointServiceConfigurations ?? []) {
    const p = perms?.[c.ServiceId];
    model.endpointServices.set(c.ServiceId, {
      id: c.ServiceId,
      name: c.ServiceName ?? c.ServiceId,
      state: c.ServiceState ?? 'Available',
      acceptanceRequired: c.AcceptanceRequired !== false,
      nlbArns: c.NetworkLoadBalancerArns ?? [],
      gwlbArns: c.GatewayLoadBalancerArns ?? [],
      ...(p ? { principals: p.filter((x) => x.Principal).map((x) => ({ principal: x.Principal!, type: x.PrincipalType ?? '' })) } : {}),
      connections: (ec2.VpcEndpointConnections ?? []).filter((x) => x.ServiceId === c.ServiceId && x.VpcEndpointId).map((x) => ({ endpointId: x.VpcEndpointId!, owner: x.VpcEndpointOwner ?? '', state: x.VpcEndpointState ?? '', ...(x.VpcEndpointRegion ? { region: x.VpcEndpointRegion } : {}) })),
      remoteRegions: (c.SupportedRegions ?? []).map((r) => r.Region).filter((r): r is string => !!r && r !== snap.region),
    });
  }
  normalizeFirewalls(snap, model, warnings);

  // ---- Load balancers
  for (const lb of elb.LoadBalancers ?? []) {
    const desc = elbEniDescription(lb.LoadBalancerArn);
    const nodeEnis = [...model.enis.values()].filter((e) => desc !== undefined && e.description === desc);
    const type = lb.Type === 'network' ? 'network' : lb.Type === 'gateway' ? 'gateway' : 'application';
    model.loadBalancers.set(lb.LoadBalancerArn, {
      arn: lb.LoadBalancerArn,
      name: lb.LoadBalancerName ?? lb.LoadBalancerArn,
      type,
      scheme: lb.Scheme === 'internal' ? 'internal' : 'internet-facing',
      vpcId: lb.VpcId ?? '',
      subnetIds: (lb.AvailabilityZones ?? []).map((z) => z.SubnetId).filter((x): x is string => !!x),
      securityGroupIds: lb.SecurityGroups ?? [],
      nodeIps: nodeEnis.flatMap((e) => e.privateIps.slice(0, 1)),
      nodeEniIds: nodeEnis.map((e) => e.id),
      ...(lb.IpAddressType === 'ipv4' || lb.IpAddressType === 'dualstack' || lb.IpAddressType === 'dualstack-without-public-ipv4' ? { ipAddressType: lb.IpAddressType } : {}),
      ...(type === 'network' && lb.EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic ? { privateLinkRules: lb.EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic !== 'off' } : {}),
      ...(lb.DNSName ? { dnsName: lb.DNSName.toLowerCase().replace(/\.$/, '') } : {}),
    });
  }
  normalizeClassicLoadBalancers(snap, model);
  normalizeEndpoints(snap, model);
  normalizeDistributions(snap, model);
  const rulesByListener = new Map<string, RawListenerRule[]>();
  for (const r of elb.Rules ?? []) {
    if (!r.ListenerArn || r.IsDefault) continue; // the default rule repeats the listener's default actions
    rulesByListener.set(r.ListenerArn, [...(rulesByListener.get(r.ListenerArn) ?? []), r]);
  }
  for (const l of elb.Listeners ?? []) {
    const rules = rulesByListener.get(l.ListenerArn) ?? [];
    const ways = [l.DefaultActions ?? [], ...rules.map((r) => r.Actions ?? [])];
    const tgs = new Set(ways.flatMap((w) => forwardTargets(w)));
    const out: Listener = { arn: l.ListenerArn, loadBalancerArn: l.LoadBalancerArn, port: l.Port ?? 0, protocol: l.Protocol ?? 'TCP', targetGroupArns: [...tgs] };
    Object.assign(out, listenerGate(ways));
    // a header every way in to a target requires: the default does not forward, and each forwarding rule checks it
    const fwd = (a: RawAction[]) => a.some((x) => x.Type === 'forward' || x.TargetGroupArn);
    const forwarding = rules.filter((r) => fwd(r.Actions ?? []));
    if (forwarding.length && !fwd(l.DefaultActions ?? [])) {
      const names = (r: RawListenerRule) => new Set((r.Conditions ?? []).filter((c) => c.Field === 'http-header').map((c) => (c.HttpHeaderConfig?.HttpHeaderName ?? '').toLowerCase()).filter(Boolean));
      const common = [...names(forwarding[0]!)].filter((h) => forwarding.every((r) => names(r).has(h)));
      if (common.length) out.requiredHeaders = common;
    }
    model.listeners.push(out);
  }
  for (const tg of elb.TargetGroups ?? []) {
    const attrs = elb.TargetGroupAttributes && Object.hasOwn(elb.TargetGroupAttributes, tg.TargetGroupArn) ? elb.TargetGroupAttributes[tg.TargetGroupArn] : undefined;
    const pci = attrs?.find((a) => a.Key === 'preserve_client_ip.enabled')?.Value;
    const targetType = (['instance', 'ip', 'lambda', 'alb'].includes(tg.TargetType ?? '') ? tg.TargetType : 'instance') as TargetGroup['targetType'];
    model.targetGroups.set(tg.TargetGroupArn, {
      arn: tg.TargetGroupArn,
      name: tg.TargetGroupName ?? tg.TargetGroupArn,
      ...(tg.Protocol ? { protocol: tg.Protocol } : {}),
      ...(tg.Port !== undefined ? { port: tg.Port } : {}),
      targetType,
      ...(tg.VpcId ? { vpcId: tg.VpcId } : {}),
      ...(tg.HealthCheckPort ? { healthCheckPort: tg.HealthCheckPort } : {}),
      ...(pci !== undefined ? { preserveClientIp: pci === 'true' } : {}),
      targets: ((elb.TargetHealth && Object.hasOwn(elb.TargetHealth, tg.TargetGroupArn) ? elb.TargetHealth[tg.TargetGroupArn] : undefined) ?? [])
        .filter((t) => t.Target?.Id)
        .map((t) => ({
          id: t.Target!.Id!,
          ...(t.Target?.Port !== undefined ? { port: t.Target.Port } : {}),
          ...(t.Target?.AvailabilityZone ? { availabilityZone: t.Target.AvailabilityZone } : {}),
          ...(t.TargetHealth?.State ? { state: t.TargetHealth.State } : {}),
        })),
    });
  }

  return model;
}

/**
 * Classic Load Balancers. Each one becomes a load balancer of type "classic" so the same analysis
 * applies: the front leg is the node interfaces (description "ELB <name>") and their security
 * groups; behind it, every listener forwards from the nodes to the registered instances on the
 * listener's instance port, like an Application Load Balancer (the client's address is not kept).
 * Load balancers outside a VPC (EC2-Classic, retired in 2022) are left out.
 */
function normalizeClassicLoadBalancers(snap: Snapshot, model: NetworkModel): void {
  const elb = snap.elb ?? {};
  const account = snap.accountId ?? '';
  const region = snap.region ?? '';
  for (const lb of elb.LoadBalancerDescriptions ?? []) {
    if (!lb.VPCId) continue;
    const arn = `arn:aws:elasticloadbalancing:${region}:${account}:loadbalancer/${lb.LoadBalancerName}`;
    const nodeEnis = [...model.enis.values()].filter((e) => e.description === `ELB ${lb.LoadBalancerName}`);
    model.loadBalancers.set(arn, {
      arn,
      name: lb.LoadBalancerName,
      type: 'classic',
      scheme: lb.Scheme === 'internal' ? 'internal' : 'internet-facing',
      vpcId: lb.VPCId,
      subnetIds: lb.Subnets ?? [],
      securityGroupIds: lb.SecurityGroups ?? [],
      nodeIps: nodeEnis.flatMap((e) => e.privateIps.slice(0, 1)),
      nodeEniIds: nodeEnis.map((e) => e.id),
      ipAddressType: 'ipv4', // Classic Load Balancers in a VPC take IPv4 clients only
    });
    const health = new Map<string, string>();
    const states = elb.InstanceHealth && Object.hasOwn(elb.InstanceHealth, lb.LoadBalancerName) ? elb.InstanceHealth[lb.LoadBalancerName] : undefined;
    for (const h of states ?? []) if (h.InstanceId && h.State) health.set(h.InstanceId, h.State === 'InService' ? 'healthy' : h.State === 'OutOfService' ? 'unhealthy' : 'unavailable');
    const check = /^[A-Za-z]+:(\d+)/.exec(lb.HealthCheck?.Target ?? '')?.[1];
    for (const d of lb.ListenerDescriptions ?? []) {
      const l = d.Listener;
      if (!l?.LoadBalancerPort) continue;
      const instancePort = l.InstancePort ?? l.LoadBalancerPort;
      const tgArn = `${arn}/instances/${instancePort}`;
      if (!model.targetGroups.has(tgArn)) {
        model.targetGroups.set(tgArn, {
          arn: tgArn,
          name: `${lb.LoadBalancerName} instances on ${instancePort}`,
          protocol: (l.InstanceProtocol ?? l.Protocol ?? 'TCP').toUpperCase(),
          port: instancePort,
          targetType: 'instance',
          vpcId: lb.VPCId,
          ...(check ? { healthCheckPort: Number(check) === instancePort ? 'traffic-port' : check } : {}),
          targets: (lb.Instances ?? [])
            .filter((i) => i.InstanceId)
            .map((i) => ({ id: i.InstanceId!, ...(health.has(i.InstanceId!) ? { state: health.get(i.InstanceId!)! } : {}) })),
        });
      }
      model.listeners.push({ arn: `${arn}/listener/${l.LoadBalancerPort}`, loadBalancerArn: arn, port: l.LoadBalancerPort, protocol: (l.Protocol ?? 'TCP').toUpperCase(), targetGroupArns: [tgArn] });
    }
  }
}

// ---------------------------------------------------------------- API Gateway and Lambda function URLs

const AUTH: Record<string, EndpointAuth> = { NONE: 'none', AWS_IAM: 'iam', COGNITO_USER_POOLS: 'cognito', JWT: 'jwt', CUSTOM: 'custom' };
const auth = (t: string | undefined): EndpointAuth => AUTH[(t ?? 'NONE').toUpperCase()] ?? 'custom';
const list = (v: unknown): unknown[] => (v === undefined || v === null ? [] : Array.isArray(v) ? v : [v]);
const texts = (v: unknown): string[] => list(v).filter((x): x is string => typeof x === 'string');

/** A resource policy reduced to who may call; null when it cannot be read. */
export function readPolicy(text: string | undefined): PolicyStatement[] | null | undefined {
  if (text === undefined || text === '') return undefined;
  let doc: unknown;
  for (const t of [text, text.replace(/\\"/g, '"')]) {
    try { doc = JSON.parse(t); break; } catch { /* try the unescaped form */ }
  }
  if (typeof doc === 'string') { try { doc = JSON.parse(doc); } catch { doc = undefined; } }
  if (!doc || typeof doc !== 'object') return null;
  const out: PolicyStatement[] = [];
  for (const raw of list((doc as { Statement?: unknown }).Statement)) {
    if (!raw || typeof raw !== 'object') continue;
    const st = raw as Record<string, unknown>;
    const p = st.Principal;
    const anyone = p === '*' || (!!p && typeof p === 'object' && texts((p as Record<string, unknown>).AWS).includes('*'));
    const actions = texts(st.Action).map((a) => a.toLowerCase());
    const invoke = actions.some((a) => a === '*' || /^execute-api:(invoke|\*)$/.test(a) || /^lambda:(invokefunctionurl|invokefunction|invoke\*|\*)$/.test(a));
    const sourceIps: string[] = [], notSourceIps: string[] = [], sourceVpces: string[] = [], otherConditions: string[] = [];
    for (const [op, block] of Object.entries((st.Condition ?? {}) as Record<string, Record<string, unknown>>)) {
      for (const [key, val] of Object.entries(block ?? {})) {
        const k = key.toLowerCase();
        if (k === 'aws:sourceip' && op === 'IpAddress') sourceIps.push(...texts(val));
        else if (k === 'aws:sourceip' && op === 'NotIpAddress') notSourceIps.push(...texts(val));
        else if ((k === 'aws:sourcevpce' || k === 'aws:sourcevpc') && /^String(Equals|Like)$/.test(op)) sourceVpces.push(...texts(val));
        else if (k === 'lambda:functionurlauthtype' || k === 'lambda:invokedviafunctionurl') { /* says the statement is for calls through the URL; not a restriction on who */ }
        else otherConditions.push(`${op} ${key}`);
      }
    }
    out.push({ effect: st.Effect === 'Deny' ? 'Deny' : 'Allow', anyone, invoke, actions, sourceIps, notSourceIps, sourceVpces, otherConditions });
  }
  return out;
}

function portOf(uri: string | undefined): number | undefined {
  const m = /^(https?):\/\/[^/:]+(?::(\d{1,5}))?/i.exec(uri ?? '');
  if (!m) return undefined;
  return m[2] ? Number(m[2]) : m[1]!.toLowerCase() === 'https' ? 443 : 80;
}

function normalizeEndpoints(snap: Snapshot, model: NetworkModel): void {
  const v1 = snap.apigateway ?? {}, v2 = snap.apigatewayv2 ?? {}, fn = snap.lambda ?? {};
  const region = snap.region ?? 'us-east-1';
  const endpoints: ManagedEndpoint[] = [];
  const links = new Map<string, VpcLink>();
  for (const l of v1.VpcLinks ?? []) links.set(l.id, { id: l.id, name: l.name ?? l.id, version: 1, targetArns: l.targetArns ?? [], subnetIds: [], securityGroupIds: [] });
  for (const l of v2.VpcLinks ?? []) links.set(l.VpcLinkId, { id: l.VpcLinkId, name: l.Name ?? l.VpcLinkId, version: 2, targetArns: [], subnetIds: l.SubnetIds ?? [], securityGroupIds: l.SecurityGroupIds ?? [] });

  for (const a of v1.RestApis ?? []) {
    const routes: EndpointRoute[] = [];
    for (const r of a.Resources ?? []) {
      for (const [verb, m] of Object.entries(r.resourceMethods ?? {})) {
        if (verb.toUpperCase() === 'OPTIONS' && auth(m.authorizationType) === 'none' && m.methodIntegration?.type === 'MOCK') continue;   // CORS preflight
        const mi = m.methodIntegration;
        const integration: EndpointIntegration | undefined = !mi ? undefined
          : mi.connectionType === 'VPC_LINK' ? { kind: 'vpc-link', ...(mi.connectionId ? { vpcLinkId: mi.connectionId } : {}), ...(mi.uri ? { target: mi.uri } : {}), ...(portOf(mi.uri) ? { port: portOf(mi.uri)! } : {}) }
          : /:lambda:path\/.*functions\//.test(mi.uri ?? '') ? { kind: 'lambda', target: /functions\/([^/]+)\/invocations/.exec(mi.uri!)?.[1] ?? mi.uri! }
          : /^HTTP/.test(mi.type ?? '') ? { kind: 'http', ...(mi.uri ? { target: mi.uri } : {}) } : { kind: 'other' };
        routes.push({ key: `${(m.httpMethod ?? verb).toUpperCase()} ${r.path ?? '/'}`, auth: auth(m.authorizationType), apiKey: !!m.apiKeyRequired, ...(integration ? { integration } : {}) });
      }
    }
    const stages = (a.Stages ?? []).map((x) => x.stageName ?? '').filter(Boolean);
    const policy = readPolicy(a.policy);
    endpoints.push({
      kind: 'rest-api', id: a.id, name: a.name ?? a.id,
      urls: stages.length ? stages.map((st) => `https://${a.id}.execute-api.${region}.amazonaws.com/${st}`) : [`https://${a.id}.execute-api.${region}.amazonaws.com`],
      endpointTypes: a.endpointConfiguration?.types ?? ['EDGE'], defaultEndpointDisabled: !!a.disableExecuteApiEndpoint, routes,
      ...(policy !== undefined ? { policy } : {}), stages,
    });
  }

  for (const a of v2.Apis ?? []) {
    const ints = new Map((a.Integrations ?? []).map((i) => [i.IntegrationId ?? '', i]));
    const routes: EndpointRoute[] = (a.Routes ?? []).map((r) => {
      const i = ints.get((r.Target ?? '').replace(/^integrations\//, ''));
      const integration: EndpointIntegration | undefined = !i ? undefined
        : i.ConnectionType === 'VPC_LINK' ? { kind: 'vpc-link', ...(i.ConnectionId ? { vpcLinkId: i.ConnectionId } : {}), ...(i.IntegrationUri ? { target: i.IntegrationUri } : {}) }
        : /:lambda:|:function:/.test(i.IntegrationUri ?? '') ? { kind: 'lambda', target: i.IntegrationUri! }
        : /^HTTP/.test(i.IntegrationType ?? '') ? { kind: 'http', ...(i.IntegrationUri ? { target: i.IntegrationUri } : {}) } : { kind: 'other' };
      return { key: r.RouteKey ?? '$default', auth: auth(r.AuthorizationType), apiKey: !!r.ApiKeyRequired, ...(integration ? { integration } : {}) };
    });
    endpoints.push({
      kind: (a.ProtocolType ?? 'HTTP').toUpperCase() === 'WEBSOCKET' ? 'websocket-api' : 'http-api', id: a.ApiId, name: a.Name ?? a.ApiId,
      urls: [a.ApiEndpoint ?? `https://${a.ApiId}.execute-api.${region}.amazonaws.com`], endpointTypes: ['REGIONAL'], defaultEndpointDisabled: !!a.DisableExecuteApiEndpoint,
      routes, stages: (a.Stages ?? []).map((x) => x.StageName ?? '').filter(Boolean),
    });
  }

  const fns = new Map((fn.Functions ?? []).map((f) => [f.FunctionArn, f]));
  for (const u of fn.FunctionUrlConfigs ?? []) {
    const f = fns.get(u.FunctionArn) ?? fns.get(u.FunctionArn.replace(/:[^:]+$/, ''));
    const vpc = f?.VpcConfig && (f.VpcConfig.SubnetIds ?? []).length ? f.VpcConfig : undefined;
    const pol = fn.Policies && Object.hasOwn(fn.Policies, u.FunctionArn) ? readPolicy(fn.Policies[u.FunctionArn]) : fn.Policies ? undefined : null;
    endpoints.push({
      kind: 'function-url', id: u.FunctionArn, name: f?.FunctionName ?? u.FunctionArn.split(':')[6] ?? u.FunctionArn, urls: [u.FunctionUrl], endpointTypes: [], defaultEndpointDisabled: false,
      routes: [{ key: 'ANY /*', auth: (u.AuthType ?? 'NONE').toUpperCase() === 'AWS_IAM' ? 'iam' : 'none', apiKey: false }],
      ...(pol !== undefined ? { policy: pol } : {}), stages: [], functionArn: u.FunctionArn,
      ...(vpc ? { functionVpc: { ...(vpc.VpcId ? { vpcId: vpc.VpcId } : {}), subnetIds: vpc.SubnetIds ?? [], securityGroupIds: vpc.SecurityGroupIds ?? [] } } : {}),
      ...(u.Cors?.AllowOrigins?.length ? { corsOrigins: u.Cors.AllowOrigins } : {}),
    });
  }
  if (endpoints.length) model.endpoints = endpoints;
  if (links.size) model.vpcLinks = links;
}
