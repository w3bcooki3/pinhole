/**
 * Normalised network model used by the evaluator.
 *
 * The raw snapshot (see snapshot.ts) keeps AWS API field names so that it can be
 * produced by the AWS CLI, the SDK, or a Terraform plan adapter without a
 * translation layer in each. `normalize()` turns it into these types once, so
 * the evaluation code never has to deal with optional AWS fields or string
 * protocol names.
 *
 * Addresses are IPv4 only in v1. IPv6 rules are kept as text so hygiene checks
 * and warnings can mention them, but they never take part in path evaluation.
 */

/** Inclusive IPv4 range; start and end are unsigned 32-bit integers. */
export interface IpRange {
  start: number;
  end: number;
}

export interface Cidr extends IpRange {
  text: string;
  prefixLength: number;
}

/**
 * IP protocol number as a string, the way the EC2 API reports NACL entries:
 * "-1" (all), "6" (TCP), "17" (UDP), "1" (ICMP), "58" (ICMPv6), or any other
 * number. Security group rules that use names ("tcp") are converted to numbers.
 */
export type ProtocolNumber = string;

export const PROTO_ALL = '-1';
export const PROTO_TCP = '6';
export const PROTO_UDP = '17';
export const PROTO_ICMP = '1';

/** A single packet as seen by a filter. */
export interface Packet {
  /** IP protocol number, never "-1". */
  protocol: ProtocolNumber;
  /** Destination port for TCP/UDP. */
  port?: number;
  /** ICMP type and code for ICMP. */
  icmpType?: number;
  icmpCode?: number;
}

export interface PortRange {
  from: number;
  to: number;
}

// ---------------------------------------------------------------- NACLs

export interface NaclEntry {
  ruleNumber: number;
  egress: boolean;
  action: 'allow' | 'deny';
  protocol: ProtocolNumber;
  /** IPv4 CIDR; undefined for IPv6 entries. */
  cidr?: Cidr;
  ipv6CidrText?: string;
  portRange?: PortRange;
  icmp?: { type: number; code: number };
}

export interface Nacl {
  id: string;
  vpcId: string;
  isDefault: boolean;
  /** Entries in ascending rule number order, including the `*` rule (32767). */
  entries: NaclEntry[];
  subnetIds: string[];
}

// ---------------------------------------------------------------- Security groups

export interface SgRule {
  /** `sgr-...`, from DescribeSecurityGroupRules. */
  id: string;
  groupId: string;
  egress: boolean;
  protocol: ProtocolNumber;
  /** For TCP/UDP: port range. For ICMP: from = type, to = code (-1 = any). */
  fromPort?: number;
  toPort?: number;
  cidr?: Cidr;
  ipv6CidrText?: string;
  prefixListId?: string;
  referencedGroupId?: string;
  /** VPC of the referenced group when it lives in another VPC. */
  referencedVpcId?: string;
  referencedPeeringConnectionId?: string;
  description?: string;
}

export interface SecurityGroup {
  id: string;
  tags?: Tags;
  name: string;
  vpcId: string;
  ingress: SgRule[];
  egress: SgRule[];
}

// ---------------------------------------------------------------- Routing

export type RouteTargetType =
  | 'local'
  | 'igw'
  | 'nat'
  | 'pcx'
  | 'tgw'
  | 'vpce'
  | 'eni'
  | 'instance'
  | 'vgw'
  | 'eigw'
  | 'other';

export interface Route {
  /** IPv4 destination; undefined when the route uses a prefix list. */
  destination?: Cidr;
  destinationPrefixListId?: string;
  target: { type: RouteTargetType; id: string };
  state: 'active' | 'blackhole';
  /** CreateRouteTable (local), CreateRoute (static) or EnableVgwRoutePropagation. */
  origin: 'static' | 'propagated' | 'local';
}

/** An IPv6 route. Kept apart from IPv4 routes, which the IPv4 path walk uses. */
export interface Route6 {
  /** Destination CIDR text, e.g. "::/0". */
  destination: string;
  target: { type: RouteTargetType; id: string };
  state: 'active' | 'blackhole';
}

export interface RouteTable {
  id: string;
  vpcId: string;
  isMain: boolean;
  subnetIds: string[];
  /** Gateways (igw-/vgw-) this table is edge-associated with. */
  gatewayIds: string[];
  routes: Route[];
  /** IPv6 routes (DestinationIpv6CidrBlock). */
  routes6?: Route6[];
}

// ---------------------------------------------------------------- Topology

/** Resource tags (Key -> Value), when the snapshot has them. */
export type Tags = Record<string, string>;

export interface Vpc {
  id: string;
  tags?: Tags;
  cidrs: Cidr[];
  ipv6CidrTexts: string[];
  ownerId?: string;
}

export interface Subnet {
  id: string;
  tags?: Tags;
  vpcId: string;
  cidr: Cidr;
  availabilityZone: string;
  availabilityZoneId?: string;
}

export interface InternetGateway {
  id: string;
  /** VPC it is attached to, if any (state "available" or "attached"). */
  vpcId?: string;
}

export interface NatGateway {
  id: string;
  vpcId: string;
  subnetId: string;
  state: string;
  connectivity: 'public' | 'private';
  /** NatGatewayAddresses: the gateway's private addresses and, for a public gateway, its Elastic IPs. */
  privateIps: string[];
  publicIps: string[];
}

/** An Elastic IP allocated to the account (DescribeAddresses). Billed by the hour whether or not it is attached. */
export interface ElasticIp {
  /** Allocation ID, or the address itself when the snapshot has none. */
  id: string;
  publicIp: string;
  name?: string;
  /** Set when the address is attached to something. */
  associationId?: string;
  eniId?: string;
  instanceId?: string;
}

/** A virtual private gateway: the AWS end of Site-to-Site VPN and Direct Connect (private VIF or DX gateway) into one VPC. */
export interface VpnGateway {
  id: string;
  state: string;
  /** VPCs it is attached to (state "attached"). */
  vpcIds: string[];
}

/** A Site-to-Site VPN connection, on a virtual private gateway or a transit gateway. */
export interface VpnConnection {
  id: string;
  state: string;
  vgwId?: string;
  tgwId?: string;
  /** Static routes (on-premises networks) for connections that do not use BGP. */
  staticRoutes: Cidr[];
  /** Tunnels, and how many were UP when the snapshot was taken. */
  tunnels: number;
  tunnelsUp: number;
}

export interface PeeringConnection {
  id: string;
  status: string;
  requesterVpcId: string;
  requesterCidrs: Cidr[];
  requesterRegion?: string;
  accepterVpcId: string;
  accepterCidrs: Cidr[];
  accepterRegion?: string;
}

export interface TransitGateway {
  id: string;
  /** Options.SecurityGroupReferencingSupport === 'enable'. */
  sgReferencing: boolean;
}

export interface TgwAttachment {
  id: string;
  tgwId: string;
  resourceType: string;
  resourceId: string;
  state: string;
  associatedRouteTableId?: string;
  /** Only for VPC attachments. */
  subnetIds: string[];
  sgReferencing: boolean;
}

export interface TgwRoute {
  destination?: Cidr;
  prefixListId?: string;
  attachmentIds: string[];
  type: 'static' | 'propagated';
  state: 'active' | 'blackhole';
}

export interface TgwRouteTable {
  id: string;
  tgwId: string;
  routes: TgwRoute[];
  /** False when the collector could not read routes (e.g. a shared TGW). */
  routesKnown: boolean;
}

export interface PublicAddress {
  publicIp: string;
  privateIp: string;
  /** True for Elastic IPs (owner is not "amazon"). */
  elastic: boolean;
}

export interface Eni {
  id: string;
  subnetId: string;
  vpcId: string;
  interfaceType: string;
  description: string;
  requesterManaged: boolean;
  /** Primary private IP first. */
  privateIps: string[];
  publicAddresses: PublicAddress[];
  groupIds: string[];
  instanceId?: string;
  hasIpv6: boolean;
  /** IPv6 addresses. In a subnet routed to an internet gateway these are reachable from the internet without a public IP. */
  ipv6Addresses?: string[];
}

export interface Instance {
  id: string;
  tags?: Tags;
  name?: string;
  state: string;
  primaryEniId?: string;
  eniIds: string[];
}

export interface PrefixList {
  id: string;
  name: string;
  /** IPv4 entries only. */
  entries: Cidr[];
  /** False when the entries could not be read. */
  entriesKnown: boolean;
  hasIpv6Entries: boolean;
}

// ---------------------------------------------------------------- Load balancers

export interface LoadBalancer {
  arn: string;
  name: string;
  /** classic: a Classic Load Balancer (v1); its listeners are modelled as listeners with one instance target group each. */
  type: 'application' | 'network' | 'gateway' | 'classic';
  scheme: 'internet-facing' | 'internal';
  vpcId: string;
  subnetIds: string[];
  /** Empty for NLBs created without security groups. */
  securityGroupIds: string[];
  /** Private IPs of the load balancer nodes, from its ENIs. */
  nodeIps: string[];
  nodeEniIds: string[];
  /** ipv4, dualstack, or dualstack-without-public-ipv4; undefined when the snapshot does not say. Dual-stack listeners also take IPv6 clients. */
  ipAddressType?: 'ipv4' | 'dualstack' | 'dualstack-without-public-ipv4';
  /** Network Load Balancers: false when inbound rules are not applied to PrivateLink traffic ("off"). On by default. */
  privateLinkRules?: boolean;
  /** Its public DNS name, lower case. */
  dnsName?: string;
}

/** A CloudFront distribution and the load balancers it fetches from. */
export interface Distribution {
  id: string;
  domain: string;
  enabled: boolean;
  /** A web ACL (AWS WAF) filters requests that come through CloudFront. */
  waf: boolean;
  /** Load balancer ARNs that are origins of this distribution (by DNS name). */
  lbOrigins: string[];
  /** For each of those load balancers, the names of the headers CloudFront adds to its requests (lower case). */
  originHeaders: Record<string, string[]>;
}

export interface Listener {
  arn: string;
  loadBalancerArn: string;
  port: number;
  protocol: string;
  targetGroupArns: string[];
  /**
   * Application Load Balancers: the listener signs visitors in (authenticate-oidc or authenticate-cognito) before it
   * forwards. `skipped` counts the ways in that forward without signing in (rules without the action); 0 means every
   * request that reaches a target has signed in first.
   */
  signIn?: { kind: 'OIDC' | 'Cognito'; by: string; skipped: number };
  /** The listener forwards to no target at all: it only redirects (HTTP to HTTPS) or answers itself. */
  forwardsNothing?: 'redirect' | 'fixed-response';
  /** Header names that every way in to a target requires (rules with an http-header condition; the default does not forward). */
  requiredHeaders?: string[];
}

export interface TargetGroup {
  arn: string;
  name: string;
  protocol?: string;
  port?: number;
  targetType: 'instance' | 'ip' | 'lambda' | 'alb';
  vpcId?: string;
  healthCheckPort?: string;
  /** preserve_client_ip.enabled; undefined when attributes were not collected. */
  preserveClientIp?: boolean;
  targets: { id: string; port?: number; availabilityZone?: string; state?: string }[];
}

export interface VpcEndpoint {
  id: string;
  type: 'Interface' | 'Gateway' | 'GatewayLoadBalancer' | string;
  serviceName: string;
  vpcId: string;
  /** Subnets the endpoint has an interface in (Interface and Gateway Load Balancer endpoints). */
  subnetIds?: string[];
  /** Interface endpoints: their network interfaces and security groups. */
  eniIds?: string[];
  groupIds?: string[];
  /** The endpoint policy, as a JSON string; undefined when the snapshot does not have it. */
  policy?: string;
  state?: string;
}

/**
 * An endpoint service this account provides through AWS PrivateLink, in front
 * of a Network Load Balancer or a Gateway Load Balancer
 * (https://docs.aws.amazon.com/vpc/latest/privatelink/privatelink-share-your-services.html).
 */
export interface EndpointService {
  id: string;
  name: string;
  state: string;
  acceptanceRequired: boolean;
  nlbArns: string[];
  gwlbArns: string[];
  /** Allowed principals (ARNs, or "*"); undefined when the snapshot does not have them. */
  principals?: { principal: string; type: string }[];
  /** Endpoints connected to the service, from any account. */
  connections: { endpointId: string; owner: string; state: string; region?: string }[];
  /** Other Regions consumers may connect from (cross-Region PrivateLink). */
  remoteRegions: string[];
}

/**
 * AWS Network Firewall. Traffic reaches it through its endpoints, one Gateway
 * Load Balancer endpoint (vpce-) per Availability Zone, when a route sends it
 * there.
 */
export interface Firewall {
  arn: string;
  name: string;
  vpcId: string;
  policyArn: string;
  endpoints: { az: string; endpointId: string; subnetId: string; status?: string }[];
}

export type StatelessAction = 'pass' | 'drop' | 'forward';

export interface StatelessRule {
  priority: number;
  /** The standard action; custom actions only publish metrics and are kept for display. */
  action: StatelessAction;
  customActions: string[];
  /** Empty means any. */
  sources: Cidr[];
  destinations: Cidr[];
  sourcePorts: PortRange[];
  destinationPorts: PortRange[];
  /** IP protocol numbers; empty means any. */
  protocols: number[];
  /** The rule matches on TCP flags, so it decides some packets of a connection and not others. */
  tcpFlags: boolean;
}

export type StatefulAction = 'pass' | 'drop' | 'reject' | 'alert';

/** One stateful rule, from a 5-tuple rule or a line of Suricata. Addresses and ports are kept as written and resolved against variables when evaluated. */
export interface StatefulRule {
  action: StatefulAction;
  /** Lower case: tcp, udp, icmp, ip, or an application protocol (http, tls, dns, ssh, ...). */
  protocol: string;
  src: string;
  srcPort: string;
  dst: string;
  dstPort: string;
  /** <> in Suricata, ANY direction in a 5-tuple rule. */
  bidirectional: boolean;
  /** Set when the rule also matches on something the snapshot cannot decide (content, host name, flow state): the reason. */
  conditional?: string;
  sid?: string;
  text: string;
}

export interface FirewallRuleGroup {
  arn: string;
  name: string;
  type: 'stateless' | 'stateful';
  /** False when the rules could not be read (AWS managed groups, or DescribeRuleGroup failed). */
  known: boolean;
  /** AWS managed (threat signatures, domain lists): drop known-bad traffic only. */
  managed: boolean;
  stateless: StatelessRule[];
  stateful: StatefulRule[];
  /** STRICT_ORDER or DEFAULT_ACTION_ORDER, for stateful groups. */
  ruleOrder?: string;
  /** A domain list group: which hosts, for which protocols, allowed or denied. */
  domainList?: { targets: string[]; types: string[]; allow: boolean };
  ipSets: Record<string, string[]>;
  portSets: Record<string, string[]>;
  /** Rules that could not be parsed, with the reason. */
  unparsed: { text: string; reason: string }[];
}

export interface FirewallPolicy {
  arn: string;
  name: string;
  statelessGroups: { arn: string; priority: number }[];
  statelessDefault: string[];
  statelessFragmentDefault: string[];
  statefulGroups: { arn: string; priority?: number; override?: string }[];
  statefulDefault: string[];
  ruleOrder: 'DEFAULT_ACTION_ORDER' | 'STRICT_ORDER';
  /** Policy variables (HOME_NET), which override the rule groups' own. */
  ipSets: Record<string, string[]>;
}

/** Everything the evaluator knows about one account and region. */
// ---------------------------------------------------------------- Managed endpoints

/** How a route is protected: none, AWS IAM (SigV4), a Cognito user pool, a JWT authorizer, a Lambda (custom) authorizer. */
export type EndpointAuth = 'none' | 'iam' | 'cognito' | 'jwt' | 'custom';

export interface EndpointIntegration {
  /** vpc-link: a private integration into a VPC; lambda: a function; http: a public URL; other: AWS service, mock, Cloud Map. */
  kind: 'vpc-link' | 'lambda' | 'http' | 'other';
  vpcLinkId?: string;
  /** Listener ARN (HTTP APIs), load balancer address (REST APIs), function ARN, or URL. */
  target?: string;
  /** Port from the integration address, when it names one. */
  port?: number;
}

export interface EndpointRoute {
  /** "GET /orders", "ANY /{proxy+}", "$default", "$connect". */
  key: string;
  auth: EndpointAuth;
  /** REST APIs: the method also needs an API key (a usage-plan key, not a credential). */
  apiKey: boolean;
  integration?: EndpointIntegration;
}

/** One statement of a resource policy, reduced to what decides who can call. */
export interface PolicyStatement {
  effect: 'Allow' | 'Deny';
  /** Principal "*" or {"AWS": "*"}. */
  anyone: boolean;
  /** Actions that apply to calling it (execute-api:Invoke, lambda:InvokeFunctionUrl, lambda:InvokeFunction or a wildcard). */
  invoke: boolean;
  /** The actions, in lower case. */
  actions: string[];
  sourceIps: string[];
  notSourceIps: string[];
  sourceVpces: string[];
  /** Conditions other than the ones above; the statement is then not decided here. */
  otherConditions: string[];
}

/** An API Gateway API or a Lambda function URL: a door into the account that no security group guards. */
export interface ManagedEndpoint {
  kind: 'rest-api' | 'http-api' | 'websocket-api' | 'function-url';
  id: string;
  name: string;
  urls: string[];
  /** REST APIs: EDGE, REGIONAL or PRIVATE. */
  endpointTypes: string[];
  /** The execute-api address is turned off: the API answers only on custom domain names. */
  defaultEndpointDisabled: boolean;
  routes: EndpointRoute[];
  /** Undefined when there is no resource policy; null when the snapshot does not say. */
  policy?: PolicyStatement[] | null;
  stages: string[];
  /** Lambda function URLs: the function, and the VPC it runs in. */
  functionArn?: string;
  functionVpc?: { vpcId?: string; subnetIds: string[]; securityGroupIds: string[] };
  /** Lambda function URLs: CORS origins allowed. */
  corsOrigins?: string[];
}

/** An API Gateway VPC link. Version 1 (REST APIs) targets Network Load Balancers; version 2 (HTTP APIs) has interfaces in subnets. */
export interface VpcLink {
  id: string;
  name: string;
  version: 1 | 2;
  targetArns: string[];
  subnetIds: string[];
  securityGroupIds: string[];
}

export interface NetworkModel {
  accountId?: string;
  region?: string;
  vpcs: Map<string, Vpc>;
  subnets: Map<string, Subnet>;
  routeTables: Map<string, RouteTable>;
  nacls: Map<string, Nacl>;
  securityGroups: Map<string, SecurityGroup>;
  prefixLists: Map<string, PrefixList>;
  internetGateways: Map<string, InternetGateway>;
  natGateways: Map<string, NatGateway>;
  /** Elastic IPs; empty when the snapshot has no DescribeAddresses output (see elasticIpsKnown). */
  elasticIps: Map<string, ElasticIp>;
  /** Whether the snapshot listed Elastic IPs at all (older snapshots did not). */
  elasticIpsKnown?: boolean;
  vpnGateways: Map<string, VpnGateway>;
  vpnConnections: Map<string, VpnConnection>;
  peerings: Map<string, PeeringConnection>;
  transitGateways: Map<string, TransitGateway>;
  tgwAttachments: Map<string, TgwAttachment>;
  tgwRouteTables: Map<string, TgwRouteTable>;
  enis: Map<string, Eni>;
  instances: Map<string, Instance>;
  loadBalancers: Map<string, LoadBalancer>;
  listeners: Listener[];
  targetGroups: Map<string, TargetGroup>;
  vpcEndpoints: Map<string, VpcEndpoint>;
  endpointServices: Map<string, EndpointService>;
  firewalls: Map<string, Firewall>;
  firewallPolicies: Map<string, FirewallPolicy>;
  firewallRuleGroups: Map<string, FirewallRuleGroup>;
  /** API Gateway APIs and Lambda function URLs; absent when the snapshot has none of them. */
  endpoints?: ManagedEndpoint[];
  /** CloudFront distributions with a load balancer of this snapshot as an origin. */
  distributions?: Distribution[];
  vpcLinks?: Map<string, VpcLink>;
  /** Raw route-table entries the normaliser could not interpret, etc. */
  warnings: Warning[];
}

export interface Warning {
  code: string;
  message: string;
  resourceIds: string[];
  /** AWS documentation link explaining the behaviour that is not modelled. */
  docUrl?: string;
}
