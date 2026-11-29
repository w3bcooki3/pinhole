/**
 * Snapshot file format (schemaVersion 1).
 *
 * A snapshot is the raw output of read-only AWS describe calls for ONE account
 * and ONE region, stored under the API's own field names (PascalCase, exactly
 * as `aws ec2 describe-*` prints them). Keeping the raw shape means:
 *  - the CloudShell script can build a snapshot with nothing but the AWS CLI
 *    and jq;
 *  - a reviewer can compare any value against the AWS API reference;
 *  - new engine features can use fields we already collect without a new
 *    collector release.
 *
 * Only fields the engine reads are typed here; anything else is preserved but
 * ignored. Every list is optional so that partial snapshots (for example from a
 * principal without permission for one API) still load; `errors` records which
 * calls failed so results can be marked incomplete.
 */

export const SNAPSHOT_SCHEMA_VERSION = 1;

/* eslint-disable @typescript-eslint/no-explicit-any */
type Tag = { Key?: string; Value?: string };

export interface RawVpc {
  VpcId: string;
  CidrBlock?: string;
  CidrBlockAssociationSet?: { CidrBlock?: string; CidrBlockState?: { State?: string } }[];
  Ipv6CidrBlockAssociationSet?: { Ipv6CidrBlock?: string }[];
  OwnerId?: string;
  Tags?: Tag[];
}

export interface RawSubnet {
  SubnetId: string;
  VpcId: string;
  CidrBlock: string;
  AvailabilityZone?: string;
  AvailabilityZoneId?: string;
  Tags?: Tag[];
}

export interface RawRoute {
  DestinationCidrBlock?: string;
  DestinationIpv6CidrBlock?: string;
  DestinationPrefixListId?: string;
  GatewayId?: string;
  NatGatewayId?: string;
  VpcPeeringConnectionId?: string;
  TransitGatewayId?: string;
  NetworkInterfaceId?: string;
  InstanceId?: string;
  EgressOnlyInternetGatewayId?: string;
  CarrierGatewayId?: string;
  LocalGatewayId?: string;
  CoreNetworkArn?: string;
  State?: string;
  Origin?: string;
}

export interface RawRouteTable {
  RouteTableId: string;
  VpcId: string;
  Routes?: RawRoute[];
  Associations?: { Main?: boolean; SubnetId?: string; GatewayId?: string; AssociationState?: { State?: string } }[];
  Tags?: Tag[];
}

export interface RawInternetGateway {
  InternetGatewayId: string;
  Attachments?: { VpcId?: string; State?: string }[];
}

export interface RawEgressOnlyInternetGateway {
  EgressOnlyInternetGatewayId: string;
  Attachments?: { VpcId?: string; State?: string }[];
}

export interface RawNatGateway {
  NatGatewayId: string;
  VpcId: string;
  SubnetId: string;
  State?: string;
  ConnectivityType?: string;
  NatGatewayAddresses?: { PrivateIp?: string; PublicIp?: string; AllocationId?: string; IsPrimary?: boolean }[];
}

/** DescribeAddresses: Elastic IPs allocated to the account, attached or not. */
export interface RawAddress {
  AllocationId?: string;
  PublicIp?: string;
  AssociationId?: string;
  NetworkInterfaceId?: string;
  InstanceId?: string;
  PrivateIpAddress?: string;
  Domain?: string;
  Tags?: { Key?: string; Value?: string }[];
}

export interface RawVpnGateway {
  VpnGatewayId: string;
  State?: string;
  Type?: string;
  VpcAttachments?: { VpcId?: string; State?: string }[];
}

export interface RawVpnConnection {
  VpnConnectionId: string;
  State?: string;
  VpnGatewayId?: string;
  TransitGatewayId?: string;
  Options?: { StaticRoutesOnly?: boolean };
  Routes?: { DestinationCidrBlock?: string; State?: string }[];
  VgwTelemetry?: { Status?: string; OutsideIpAddress?: string }[];
}

export interface RawPeeringVpcInfo {
  VpcId?: string;
  CidrBlock?: string;
  CidrBlockSet?: { CidrBlock?: string }[];
  OwnerId?: string;
  Region?: string;
}

export interface RawPeering {
  VpcPeeringConnectionId: string;
  Status?: { Code?: string };
  RequesterVpcInfo?: RawPeeringVpcInfo;
  AccepterVpcInfo?: RawPeeringVpcInfo;
}

export interface RawTransitGateway {
  TransitGatewayId: string;
  OwnerId?: string;
  State?: string;
  Options?: { SecurityGroupReferencingSupport?: string; [k: string]: any };
}

export interface RawTgwAttachment {
  TransitGatewayAttachmentId: string;
  TransitGatewayId: string;
  ResourceType?: string;
  ResourceId?: string;
  State?: string;
  Association?: { TransitGatewayRouteTableId?: string; State?: string };
}

export interface RawTgwVpcAttachment {
  TransitGatewayAttachmentId: string;
  TransitGatewayId?: string;
  VpcId?: string;
  SubnetIds?: string[];
  State?: string;
  Options?: { SecurityGroupReferencingSupport?: string; [k: string]: any };
}

export interface RawTgwRouteTable {
  TransitGatewayRouteTableId: string;
  TransitGatewayId: string;
  State?: string;
}

export interface RawTgwRoute {
  DestinationCidrBlock?: string;
  PrefixListId?: string;
  TransitGatewayAttachments?: { TransitGatewayAttachmentId?: string; ResourceId?: string; ResourceType?: string }[];
  Type?: string;
  State?: string;
}

export interface RawNaclEntry {
  RuleNumber: number;
  Protocol: string;
  RuleAction: string;
  Egress: boolean;
  CidrBlock?: string;
  Ipv6CidrBlock?: string;
  PortRange?: { From?: number; To?: number };
  IcmpTypeCode?: { Type?: number; Code?: number };
}

export interface RawNacl {
  NetworkAclId: string;
  VpcId: string;
  IsDefault?: boolean;
  Entries?: RawNaclEntry[];
  Associations?: { SubnetId?: string }[];
}

export interface RawIpPermission {
  IpProtocol: string;
  FromPort?: number;
  ToPort?: number;
  IpRanges?: { CidrIp?: string; Description?: string }[];
  Ipv6Ranges?: { CidrIpv6?: string; Description?: string }[];
  PrefixListIds?: { PrefixListId?: string; Description?: string }[];
  UserIdGroupPairs?: { GroupId?: string; VpcId?: string; VpcPeeringConnectionId?: string; Description?: string }[];
}

export interface RawSecurityGroup {
  GroupId: string;
  GroupName?: string;
  VpcId?: string;
  IpPermissions?: RawIpPermission[];
  IpPermissionsEgress?: RawIpPermission[];
  Tags?: Tag[];
}

export interface RawSecurityGroupRule {
  SecurityGroupRuleId: string;
  GroupId: string;
  IsEgress: boolean;
  IpProtocol: string;
  FromPort?: number;
  ToPort?: number;
  CidrIpv4?: string;
  CidrIpv6?: string;
  PrefixListId?: string;
  ReferencedGroupInfo?: { GroupId?: string; VpcId?: string; VpcPeeringConnectionId?: string; PeeringStatus?: string };
  Description?: string;
}

export interface RawPrefixList {
  PrefixListId: string;
  PrefixListName?: string;
  AddressFamily?: string;
}

export interface RawNetworkInterface {
  NetworkInterfaceId: string;
  SubnetId: string;
  VpcId: string;
  InterfaceType?: string;
  Description?: string;
  RequesterManaged?: boolean;
  PrivateIpAddress?: string;
  PrivateIpAddresses?: { PrivateIpAddress?: string; Primary?: boolean; Association?: { PublicIp?: string; IpOwnerId?: string } }[];
  Association?: { PublicIp?: string; IpOwnerId?: string };
  Groups?: { GroupId?: string; GroupName?: string }[];
  Attachment?: { InstanceId?: string; DeviceIndex?: number };
  Ipv6Addresses?: { Ipv6Address?: string }[];
  Status?: string;
}

export interface RawInstance {
  InstanceId: string;
  State?: { Name?: string };
  NetworkInterfaces?: { NetworkInterfaceId?: string; Attachment?: { DeviceIndex?: number } }[];
  Tags?: Tag[];
}

export interface RawVpcEndpoint {
  VpcEndpointId: string;
  VpcEndpointType?: string;
  ServiceName?: string;
  VpcId?: string;
  SubnetIds?: string[];
  NetworkInterfaceIds?: string[];
  Groups?: { GroupId?: string; GroupName?: string }[];
  PolicyDocument?: string;
  State?: string;
}

/** DescribeVpcEndpointServiceConfigurations: endpoint services this account provides. */
export interface RawServiceConfiguration {
  ServiceId: string;
  ServiceName?: string;
  ServiceState?: string;
  AcceptanceRequired?: boolean;
  NetworkLoadBalancerArns?: string[];
  GatewayLoadBalancerArns?: string[];
  SupportedRegions?: { Region?: string; ServiceState?: string }[];
}

/* eslint-disable @typescript-eslint/no-explicit-any */
/** DescribeFirewall output (Firewall and FirewallStatus). */
export interface RawFirewallDescription {
  Firewall?: { FirewallName?: string; FirewallArn?: string; FirewallPolicyArn?: string; VpcId?: string; SubnetMappings?: { SubnetId?: string }[] };
  FirewallStatus?: { Status?: string; SyncStates?: Record<string, { Attachment?: { SubnetId?: string; EndpointId?: string; Status?: string } }> };
}
/** DescribeFirewallPolicy output. */
export interface RawFirewallPolicyDescription {
  FirewallPolicyResponse?: { FirewallPolicyName?: string; FirewallPolicyArn?: string };
  FirewallPolicy?: {
    StatelessRuleGroupReferences?: { ResourceArn?: string; Priority?: number }[];
    StatelessDefaultActions?: string[];
    StatelessFragmentDefaultActions?: string[];
    StatefulRuleGroupReferences?: { ResourceArn?: string; Priority?: number; Override?: { Action?: string } }[];
    StatefulDefaultActions?: string[];
    StatefulEngineOptions?: { RuleOrder?: string };
    PolicyVariables?: { RuleVariables?: Record<string, { Definition?: string[] }> };
  };
}
/** DescribeRuleGroup output. */
export interface RawRuleGroupDescription {
  RuleGroupResponse?: { RuleGroupName?: string; RuleGroupArn?: string; Type?: string };
  RuleGroup?: {
    RuleVariables?: { IPSets?: Record<string, { Definition?: string[] }>; PortSets?: Record<string, { Definition?: string[] }> };
    RulesSource?: {
      RulesString?: string;
      RulesSourceList?: { Targets?: string[]; TargetTypes?: string[]; GeneratedRulesType?: string };
      StatefulRules?: { Action?: string; Header?: { Protocol?: string; Source?: string; SourcePort?: string; Direction?: string; Destination?: string; DestinationPort?: string }; RuleOptions?: { Keyword?: string; Settings?: string[] }[] }[];
      StatelessRulesAndCustomActions?: {
        StatelessRules?: { Priority?: number; RuleDefinition?: { Actions?: string[]; MatchAttributes?: any } }[];
        CustomActions?: { ActionName?: string }[];
      };
    };
    StatefulRuleOptions?: { RuleOrder?: string };
  };
}
/* eslint-enable @typescript-eslint/no-explicit-any */

/** DescribeLoadBalancers (Elastic Load Balancing v1) output. Only load balancers in a VPC are analysed. */
export interface RawClassicLoadBalancer {
  LoadBalancerName: string;
  Scheme?: string;
  VPCId?: string;
  Subnets?: string[];
  SecurityGroups?: string[];
  Instances?: { InstanceId?: string }[];
  ListenerDescriptions?: { Listener?: { Protocol?: string; LoadBalancerPort?: number; InstanceProtocol?: string; InstancePort?: number } }[];
  /** For example "HTTP:80/health" or "TCP:8080". */
  HealthCheck?: { Target?: string };
}

export interface RawLoadBalancer {
  LoadBalancerArn: string;
  LoadBalancerName?: string;
  Type?: string;
  Scheme?: string;
  VpcId?: string;
  AvailabilityZones?: { SubnetId?: string; ZoneName?: string }[];
  SecurityGroups?: string[];
  /** ipv4, dualstack, or dualstack-without-public-ipv4. */
  IpAddressType?: string;
  /** "on" or "off". */
  EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic?: string;
  /** The load balancer's public name, which a CloudFront origin names it by. */
  DNSName?: string;
}

export interface RawAction {
  Type?: string;
  TargetGroupArn?: string;
  ForwardConfig?: { TargetGroups?: { TargetGroupArn?: string }[] };
  /** Application Load Balancers: sign in through an OpenID Connect provider or a Cognito user pool before the next action. */
  AuthenticateOidcConfig?: { Issuer?: string };
  AuthenticateCognitoConfig?: { UserPoolArn?: string };
}

export interface RawListener {
  ListenerArn: string;
  LoadBalancerArn: string;
  Port?: number;
  Protocol?: string;
  DefaultActions?: RawAction[];
}

export interface RawListenerRule {
  RuleArn?: string;
  ListenerArn?: string;
  /** The listener's default actions, repeated by DescribeRules. */
  IsDefault?: boolean;
  Actions?: RawAction[];
  /** Only the header a rule requires is read (a secret header CloudFront adds); its values are not. */
  Conditions?: { Field?: string; HttpHeaderConfig?: { HttpHeaderName?: string } }[];
}

export interface RawTargetGroup {
  TargetGroupArn: string;
  TargetGroupName?: string;
  Protocol?: string;
  Port?: number;
  TargetType?: string;
  VpcId?: string;
  HealthCheckPort?: string;
  LoadBalancerArns?: string[];
}

export interface RawTargetHealth {
  Target?: { Id?: string; Port?: number; AvailabilityZone?: string };
  TargetHealth?: { State?: string };
}

/** API Gateway (REST APIs): GetRestApis, with GetResources (embed=methods) and GetStages for each API. */
export interface RawRestApi {
  id: string;
  name?: string;
  endpointConfiguration?: { types?: string[]; vpcEndpointIds?: string[] };
  disableExecuteApiEndpoint?: boolean;
  /** The resource policy: JSON text, sometimes with its quotes escaped the way the API returns it. */
  policy?: string;
  Resources?: {
    id?: string;
    path?: string;
    resourceMethods?: Record<string, { httpMethod?: string; authorizationType?: string; apiKeyRequired?: boolean; methodIntegration?: { type?: string; connectionType?: string; connectionId?: string; uri?: string } }>;
  }[];
  Stages?: { stageName?: string; webAclArn?: string }[];
}

/** API Gateway v2 (HTTP and WebSocket APIs): GetApis, with GetRoutes, GetIntegrations and GetStages for each API. */
export interface RawHttpApi {
  ApiId: string;
  Name?: string;
  ProtocolType?: string;
  ApiEndpoint?: string;
  DisableExecuteApiEndpoint?: boolean;
  Routes?: { RouteId?: string; RouteKey?: string; AuthorizationType?: string; ApiKeyRequired?: boolean; Target?: string }[];
  Integrations?: { IntegrationId?: string; IntegrationType?: string; ConnectionType?: string; ConnectionId?: string; IntegrationUri?: string }[];
  Stages?: { StageName?: string }[];
}

export interface Snapshot {
  schemaVersion: number;
  source?: 'aws-sdk' | 'aws-cli' | 'terraform-plan' | 'fixture' | string;
  tool?: { name?: string; version?: string };
  collectedAt?: string;
  accountId?: string;
  region?: string;
  ec2?: {
    Vpcs?: RawVpc[];
    Subnets?: RawSubnet[];
    RouteTables?: RawRouteTable[];
    InternetGateways?: RawInternetGateway[];
    EgressOnlyInternetGateways?: RawEgressOnlyInternetGateway[];
    NatGateways?: RawNatGateway[];
    /** DescribeAddresses: Elastic IPs, including those attached to nothing. */
    Addresses?: RawAddress[];
    VpnGateways?: RawVpnGateway[];
    /** DescribeVpnConnections, without the customer gateway configuration (it holds the tunnel keys). */
    VpnConnections?: RawVpnConnection[];
    VpcPeeringConnections?: RawPeering[];
    TransitGateways?: RawTransitGateway[];
    TransitGatewayAttachments?: RawTgwAttachment[];
    TransitGatewayVpcAttachments?: RawTgwVpcAttachment[];
    TransitGatewayRouteTables?: RawTgwRouteTable[];
    /** SearchTransitGatewayRoutes output, keyed by route table ID. */
    TransitGatewayRoutes?: Record<string, RawTgwRoute[]>;
    NetworkAcls?: RawNacl[];
    SecurityGroups?: RawSecurityGroup[];
    SecurityGroupRules?: RawSecurityGroupRule[];
    ManagedPrefixLists?: RawPrefixList[];
    /** GetManagedPrefixListEntries output, keyed by prefix list ID. */
    PrefixListEntries?: Record<string, { Cidr?: string; Description?: string }[]>;
    NetworkInterfaces?: RawNetworkInterface[];
    /** Flattened from DescribeInstances reservations. */
    Instances?: RawInstance[];
    VpcEndpoints?: RawVpcEndpoint[];
    VpcEndpointServiceConfigurations?: RawServiceConfiguration[];
    /** DescribeVpcEndpointServicePermissions output, keyed by service ID. */
    VpcEndpointServicePermissions?: Record<string, { Principal?: string; PrincipalType?: string }[]>;
    /** DescribeVpcEndpointConnections: endpoints connected to this account's services. */
    VpcEndpointConnections?: { ServiceId?: string; VpcEndpointId?: string; VpcEndpointOwner?: string; VpcEndpointState?: string; VpcEndpointRegion?: string }[];
  };
  elbv2?: {
    LoadBalancers?: RawLoadBalancer[];
    Listeners?: RawListener[];
    Rules?: RawListenerRule[];
    TargetGroups?: RawTargetGroup[];
    /** DescribeTargetHealth output, keyed by target group ARN. */
    TargetHealth?: Record<string, RawTargetHealth[]>;
    /** DescribeTargetGroupAttributes output, keyed by target group ARN. */
    TargetGroupAttributes?: Record<string, { Key?: string; Value?: string }[]>;
  };
  /** Classic Load Balancers (Elastic Load Balancing v1). */
  elb?: {
    LoadBalancerDescriptions?: RawClassicLoadBalancer[];
    /** DescribeInstanceHealth output, keyed by load balancer name. */
    InstanceHealth?: Record<string, { InstanceId?: string; State?: string }[]>;
  };
  /** AWS Network Firewall: firewalls, and the policies and rule groups they use, keyed by ARN. */
  networkFirewall?: {
    Firewalls?: RawFirewallDescription[];
    FirewallPolicies?: Record<string, RawFirewallPolicyDescription>;
    RuleGroups?: Record<string, RawRuleGroupDescription>;
  };
  /** API Gateway REST APIs and their VPC links (GetVpcLinks). */
  apigateway?: {
    RestApis?: RawRestApi[];
    VpcLinks?: { id: string; name?: string; targetArns?: string[]; status?: string }[];
  };
  /** API Gateway HTTP and WebSocket APIs and their VPC links (GetVpcLinks). */
  apigatewayv2?: {
    Apis?: RawHttpApi[];
    VpcLinks?: { VpcLinkId: string; Name?: string; SubnetIds?: string[]; SecurityGroupIds?: string[]; VpcLinkStatus?: string }[];
  };
  /** Lambda: functions (ListFunctions), their URLs (ListFunctionUrlConfigs) and, for functions with a URL, their resource policies (GetPolicy). */
  lambda?: {
    Functions?: { FunctionName: string; FunctionArn: string; VpcConfig?: { VpcId?: string; SubnetIds?: string[]; SecurityGroupIds?: string[] } }[];
    FunctionUrlConfigs?: { FunctionArn: string; FunctionUrl: string; AuthType?: string; Cors?: { AllowOrigins?: string[] } }[];
    /** GetPolicy output (the policy JSON text), keyed by function ARN. A function with a URL and no entry here has no policy. */
    Policies?: Record<string, string>;
  };
  /** CloudFront distributions (ListDistributions; CloudFront is global, so every distribution of the account). */
  cloudfront?: { Distributions?: RawDistribution[] };
  /** API calls that failed during collection. */
  errors?: { api: string; message: string }[];
}

/** A CloudFront distribution as ListDistributions gives it: what matters here is where it fetches from. */
export interface RawDistribution {
  Id: string;
  ARN?: string;
  DomainName?: string;
  Enabled?: boolean;
  /** The web ACL (AWS WAF) in front of the distribution, if any. */
  WebACLId?: string;
  Aliases?: { Items?: string[] };
  Origins?: {
    Items?: {
      Id?: string;
      DomainName?: string;
      CustomOriginConfig?: { OriginProtocolPolicy?: string; HTTPPort?: number; HTTPSPort?: number };
      VpcOriginConfig?: { VpcOriginId?: string };
      /** The headers CloudFront adds to origin requests: names only; the values are often a shared secret and are not collected. */
      CustomHeaders?: { Items?: { HeaderName?: string }[] };
    }[];
  };
}

export class SnapshotError extends Error {}

/**
 * Structural checks that catch the wrong file being passed in. This is not a
 * full schema validation: missing optional lists are fine.
 */
export function assertSnapshot(value: unknown): asserts value is Snapshot {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new SnapshotError('Snapshot must be a JSON object.');
  }
  const v = value as Record<string, unknown>;
  if (v.schemaVersion !== SNAPSHOT_SCHEMA_VERSION) {
    throw new SnapshotError(
      `Unsupported snapshot schemaVersion ${JSON.stringify(v.schemaVersion)}; this build reads version ${SNAPSHOT_SCHEMA_VERSION}.`,
    );
  }
  for (const key of ['ec2', 'elbv2', 'elb', 'networkFirewall', 'apigateway', 'apigatewayv2', 'lambda', 'cloudfront'] as const) {
    if (v[key] !== undefined && (typeof v[key] !== 'object' || v[key] === null || Array.isArray(v[key]))) {
      throw new SnapshotError(`Snapshot field "${key}" must be an object.`);
    }
  }
  const ec2 = (v.ec2 ?? {}) as Record<string, unknown>;
  for (const [k, list] of Object.entries(ec2)) {
    const keyed = k === 'TransitGatewayRoutes' || k === 'PrefixListEntries' || k === 'VpcEndpointServicePermissions';
    if (keyed ? typeof list !== 'object' || list === null || Array.isArray(list) : !Array.isArray(list)) {
      throw new SnapshotError(`Snapshot field "ec2.${k}" has the wrong type.`);
    }
  }
  validate(v, SNAPSHOT, '');
}

// ------------------------------------------------------------------ deep validation
// Snapshots are files people pass around, so every field the engine reads is
// checked for type, range and characters before analysis. A wrong type would
// otherwise give a silently wrong answer; a control character could end up in a
// terminal or a copied command. Unknown fields are ignored for forward
// compatibility.

type Spec =
  | 'str' | 'text' | 'msg' | 'rules' | 'policy' | 'bool' | 'port' | 'portAny' | 'int' | 'ruleNo'
  | { arr: Spec; max?: number }
  | { obj: Record<string, Spec>; req?: string[] }
  | { map: Spec }
  | { re: RegExp; what: string };

const MAX_ITEMS = 500_000;
const MAX_STR = 4096;
// No control characters (newlines, escapes) in anything that may reach a terminal or a command line.
// Control characters, and bidirectional overrides that make text display in a different order than it reads ("Trojan Source").
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/;
const CONTROL_ALL = /[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g;
const RESERVED = new Set(['__proto__', 'constructor', 'prototype']);

const arr = (of: Spec, max = MAX_ITEMS): Spec => ({ arr: of, max });
const obj = (o: Record<string, Spec>, req: string[] = []): Spec => ({ obj: o, req });
const id = (prefix: string): Spec => ({ re: new RegExp(`^${prefix}-[0-9a-zA-Z][0-9a-zA-Z-]{0,79}$`), what: `an ID starting with "${prefix}-"` });
// AWS managed resources (Network Firewall managed rule groups) put "aws-managed" where the account goes.
const ARN: Spec = { re: /^arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:(\d{0,12}|aws-managed):[\x21-\x7e]{1,1900}$/, what: 'an ARN' };
const TAGS = arr(obj({ Key: 'text', Value: 'text' }));
const PERM = obj({
  IpProtocol: 'str', FromPort: 'portAny', ToPort: 'portAny',
  IpRanges: arr(obj({ CidrIp: 'str', Description: 'text' })),
  Ipv6Ranges: arr(obj({ CidrIpv6: 'str', Description: 'text' })),
  PrefixListIds: arr(obj({ PrefixListId: 'str', Description: 'text' })),
  UserIdGroupPairs: arr(obj({ GroupId: 'str', VpcId: 'str', VpcPeeringConnectionId: 'str', Description: 'text' })),
}, ['IpProtocol']);
const ACTION = obj({
  Type: 'str', TargetGroupArn: ARN, ForwardConfig: obj({ TargetGroups: arr(obj({ TargetGroupArn: ARN })) }),
  AuthenticateOidcConfig: obj({ Issuer: 'str' }), AuthenticateCognitoConfig: obj({ UserPoolArn: ARN }),
});
const ROUTE = obj({
  DestinationCidrBlock: 'str', DestinationIpv6CidrBlock: 'str', DestinationPrefixListId: 'str', GatewayId: 'str', NatGatewayId: 'str',
  VpcPeeringConnectionId: 'str', TransitGatewayId: 'str', NetworkInterfaceId: 'str', InstanceId: 'str', EgressOnlyInternetGatewayId: 'str',
  CarrierGatewayId: 'str', LocalGatewayId: 'str', CoreNetworkArn: 'str', State: 'str', Origin: 'str',
});
// API Gateway IDs (APIs, VPC links): ten lower-case letters and digits.
const API_ID: Spec = { re: /^[a-z0-9]{1,32}$/, what: 'an API Gateway ID' };
const PEER_INFO = obj({ VpcId: 'str', CidrBlock: 'str', CidrBlockSet: arr(obj({ CidrBlock: 'str' })), OwnerId: 'str', Region: 'str' });

const SNAPSHOT: Spec = obj({
  schemaVersion: 'int', source: 'text', tool: obj({ name: 'text', version: 'text' }),
  collectedAt: { re: /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,9})?)?(Z|[+-]\d{2}:?\d{2})$/, what: 'an ISO 8601 time' },
  accountId: { re: /^\d{12}$/, what: 'a 12-digit AWS account ID' },
  region: { re: /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/, what: 'an AWS Region name' },
  ec2: obj({
    Vpcs: arr(obj({ VpcId: id('vpc'), CidrBlock: 'str', CidrBlockAssociationSet: arr(obj({ CidrBlock: 'str', CidrBlockState: obj({ State: 'str' }) })), Ipv6CidrBlockAssociationSet: arr(obj({ Ipv6CidrBlock: 'str' })), OwnerId: 'str', Tags: TAGS }, ['VpcId'])),
    Subnets: arr(obj({ SubnetId: id('subnet'), VpcId: id('vpc'), CidrBlock: 'str', AvailabilityZone: 'str', AvailabilityZoneId: 'str', Tags: TAGS }, ['SubnetId', 'VpcId', 'CidrBlock'])),
    RouteTables: arr(obj({ RouteTableId: id('rtb'), VpcId: id('vpc'), Routes: arr(ROUTE), Associations: arr(obj({ Main: 'bool', SubnetId: 'str', GatewayId: 'str', AssociationState: obj({ State: 'str' }) })), Tags: TAGS }, ['RouteTableId', 'VpcId'])),
    InternetGateways: arr(obj({ InternetGatewayId: id('igw'), Attachments: arr(obj({ VpcId: 'str', State: 'str' })) }, ['InternetGatewayId'])),
    EgressOnlyInternetGateways: arr(obj({ EgressOnlyInternetGatewayId: id('eigw'), Attachments: arr(obj({ VpcId: 'str', State: 'str' })) }, ['EgressOnlyInternetGatewayId'])),
    NatGateways: arr(obj({ NatGatewayId: id('nat'), VpcId: 'str', SubnetId: 'str', State: 'str', ConnectivityType: 'str', NatGatewayAddresses: arr(obj({ PrivateIp: 'str', PublicIp: 'str', AllocationId: 'str', IsPrimary: 'bool' })) }, ['NatGatewayId'])),
    Addresses: arr(obj({ AllocationId: 'str', PublicIp: 'str', AssociationId: 'str', NetworkInterfaceId: 'str', InstanceId: 'str', PrivateIpAddress: 'str', Domain: 'str', Tags: TAGS }, ['PublicIp'])),
    VpnGateways: arr(obj({ VpnGatewayId: id('vgw'), State: 'str', Type: 'str', VpcAttachments: arr(obj({ VpcId: 'str', State: 'str' })) }, ['VpnGatewayId'])),
    VpnConnections: arr(obj({ VpnConnectionId: id('vpn'), State: 'str', VpnGatewayId: 'str', TransitGatewayId: 'str', Options: obj({ StaticRoutesOnly: 'bool' }), Routes: arr(obj({ DestinationCidrBlock: 'str', State: 'str' })), VgwTelemetry: arr(obj({ Status: 'str', OutsideIpAddress: 'str' })) }, ['VpnConnectionId'])),
    VpcPeeringConnections: arr(obj({ VpcPeeringConnectionId: id('pcx'), Status: obj({ Code: 'str' }), RequesterVpcInfo: PEER_INFO, AccepterVpcInfo: PEER_INFO }, ['VpcPeeringConnectionId'])),
    TransitGateways: arr(obj({ TransitGatewayId: id('tgw'), OwnerId: 'str', State: 'str', Options: obj({ SecurityGroupReferencingSupport: 'str' }) }, ['TransitGatewayId'])),
    TransitGatewayAttachments: arr(obj({ TransitGatewayAttachmentId: id('tgw-attach'), TransitGatewayId: id('tgw'), ResourceType: 'str', ResourceId: 'str', State: 'str', Association: obj({ TransitGatewayRouteTableId: 'str', State: 'str' }) }, ['TransitGatewayAttachmentId', 'TransitGatewayId'])),
    TransitGatewayVpcAttachments: arr(obj({ TransitGatewayAttachmentId: id('tgw-attach'), TransitGatewayId: 'str', VpcId: 'str', SubnetIds: arr('str'), State: 'str', Options: obj({ SecurityGroupReferencingSupport: 'str' }) }, ['TransitGatewayAttachmentId'])),
    TransitGatewayRouteTables: arr(obj({ TransitGatewayRouteTableId: id('tgw-rtb'), TransitGatewayId: id('tgw'), State: 'str' }, ['TransitGatewayRouteTableId', 'TransitGatewayId'])),
    TransitGatewayRoutes: { map: arr(obj({ DestinationCidrBlock: 'str', PrefixListId: 'str', TransitGatewayAttachments: arr(obj({ TransitGatewayAttachmentId: 'str', ResourceId: 'str', ResourceType: 'str' })), Type: 'str', State: 'str' })) },
    NetworkAcls: arr(obj({ NetworkAclId: id('acl'), VpcId: id('vpc'), IsDefault: 'bool', Entries: arr(obj({ RuleNumber: 'ruleNo', Protocol: 'str', RuleAction: { re: /^(allow|deny)$/, what: '"allow" or "deny"' }, Egress: 'bool', CidrBlock: 'str', Ipv6CidrBlock: 'str', PortRange: obj({ From: 'port', To: 'port' }), IcmpTypeCode: obj({ Type: 'int', Code: 'int' }) }, ['RuleNumber', 'Protocol', 'RuleAction', 'Egress'])), Associations: arr(obj({ SubnetId: 'str' })) }, ['NetworkAclId', 'VpcId'])),
    SecurityGroups: arr(obj({ GroupId: id('sg'), GroupName: 'text', VpcId: 'str', IpPermissions: arr(PERM), IpPermissionsEgress: arr(PERM), Tags: TAGS }, ['GroupId'])),
    SecurityGroupRules: arr(obj({ SecurityGroupRuleId: id('sgr'), GroupId: id('sg'), IsEgress: 'bool', IpProtocol: 'str', FromPort: 'portAny', ToPort: 'portAny', CidrIpv4: 'str', CidrIpv6: 'str', PrefixListId: 'str', ReferencedGroupInfo: obj({ GroupId: 'str', VpcId: 'str', VpcPeeringConnectionId: 'str', PeeringStatus: 'str' }), Description: 'text' }, ['SecurityGroupRuleId', 'GroupId', 'IsEgress', 'IpProtocol'])),
    ManagedPrefixLists: arr(obj({ PrefixListId: id('pl'), PrefixListName: 'text', AddressFamily: 'str' }, ['PrefixListId'])),
    PrefixListEntries: { map: arr(obj({ Cidr: 'str', Description: 'text' })) },
    NetworkInterfaces: arr(obj({
      NetworkInterfaceId: id('eni'), SubnetId: id('subnet'), VpcId: id('vpc'), InterfaceType: 'str', Description: 'text', RequesterManaged: 'bool', PrivateIpAddress: 'str',
      PrivateIpAddresses: arr(obj({ PrivateIpAddress: 'str', Primary: 'bool', Association: obj({ PublicIp: 'str', IpOwnerId: 'str' }) })),
      Association: obj({ PublicIp: 'str', IpOwnerId: 'str' }), Groups: arr(obj({ GroupId: 'str', GroupName: 'text' })), Attachment: obj({ InstanceId: 'str', DeviceIndex: 'int' }),
      Ipv6Addresses: arr(obj({ Ipv6Address: 'str' })), Status: 'str',
    }, ['NetworkInterfaceId', 'SubnetId', 'VpcId'])),
    Instances: arr(obj({ InstanceId: id('i'), State: obj({ Name: 'str' }), NetworkInterfaces: arr(obj({ NetworkInterfaceId: 'str', Attachment: obj({ DeviceIndex: 'int' }) })), Tags: TAGS }, ['InstanceId'])),
    VpcEndpoints: arr(obj({ VpcEndpointId: id('vpce'), VpcEndpointType: 'str', ServiceName: 'text', VpcId: 'str', SubnetIds: arr('str'), NetworkInterfaceIds: arr('str'), Groups: arr(obj({ GroupId: 'str', GroupName: 'text' })), PolicyDocument: 'text', State: 'str' }, ['VpcEndpointId'])),
    VpcEndpointServiceConfigurations: arr(obj({ ServiceId: id('vpce-svc'), ServiceName: 'text', ServiceState: 'str', AcceptanceRequired: 'bool', NetworkLoadBalancerArns: arr('str'), GatewayLoadBalancerArns: arr('str'), SupportedRegions: arr(obj({ Region: 'str', ServiceState: 'str' })) }, ['ServiceId'])),
    VpcEndpointServicePermissions: { map: arr(obj({ Principal: 'text', PrincipalType: 'str' })) },
    VpcEndpointConnections: arr(obj({ ServiceId: 'str', VpcEndpointId: 'str', VpcEndpointOwner: 'str', VpcEndpointState: 'str', VpcEndpointRegion: 'str' })),
  }),
  elbv2: obj({
    LoadBalancers: arr(obj({ LoadBalancerArn: ARN, LoadBalancerName: 'text', Type: 'str', Scheme: 'str', VpcId: 'str', AvailabilityZones: arr(obj({ SubnetId: 'str', ZoneName: 'str' })), SecurityGroups: arr('str'), IpAddressType: 'str', EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic: 'str', DNSName: 'str' }, ['LoadBalancerArn'])),
    Listeners: arr(obj({ ListenerArn: ARN, LoadBalancerArn: ARN, Port: 'port', Protocol: 'str', DefaultActions: arr(ACTION) }, ['ListenerArn', 'LoadBalancerArn'])),
    Rules: arr(obj({ RuleArn: ARN, ListenerArn: ARN, IsDefault: 'bool', Actions: arr(ACTION), Conditions: arr(obj({ Field: 'str', HttpHeaderConfig: obj({ HttpHeaderName: 'str' }) })) })),
    TargetGroups: arr(obj({ TargetGroupArn: ARN, TargetGroupName: 'text', Protocol: 'str', Port: 'port', TargetType: 'str', VpcId: 'str', HealthCheckPort: 'str', LoadBalancerArns: arr(ARN) }, ['TargetGroupArn'])),
    TargetHealth: { map: arr(obj({ Target: obj({ Id: 'str', Port: 'port', AvailabilityZone: 'str' }), TargetHealth: obj({ State: 'str' }) })) },
    TargetGroupAttributes: { map: arr(obj({ Key: 'str', Value: 'text' })) },
  }),
  elb: obj({
    LoadBalancerDescriptions: arr(obj({
      LoadBalancerName: { re: /^[A-Za-z0-9-]{1,32}$/, what: 'a Classic Load Balancer name' }, Scheme: 'str', VPCId: 'str', Subnets: arr('str'), SecurityGroups: arr('str'),
      Instances: arr(obj({ InstanceId: 'str' })),
      ListenerDescriptions: arr(obj({ Listener: obj({ Protocol: 'str', LoadBalancerPort: 'port', InstanceProtocol: 'str', InstancePort: 'port' }) })),
      HealthCheck: obj({ Target: 'text' }),
    }, ['LoadBalancerName'])),
    InstanceHealth: { map: arr(obj({ InstanceId: 'str', State: 'str' })) },
  }),
  networkFirewall: obj({
    Firewalls: arr(obj({
      Firewall: obj({ FirewallName: 'text', FirewallArn: ARN, FirewallPolicyArn: ARN, VpcId: 'str', SubnetMappings: arr(obj({ SubnetId: 'str' })) }),
      FirewallStatus: obj({ Status: 'str', SyncStates: { map: obj({ Attachment: obj({ SubnetId: 'str', EndpointId: 'str', Status: 'str' }) }) } }),
    })),
    FirewallPolicies: { map: obj({
      FirewallPolicyResponse: obj({ FirewallPolicyName: 'text', FirewallPolicyArn: ARN }),
      FirewallPolicy: obj({
        StatelessRuleGroupReferences: arr(obj({ ResourceArn: ARN, Priority: 'int' })),
        StatelessDefaultActions: arr('str'), StatelessFragmentDefaultActions: arr('str'),
        StatefulRuleGroupReferences: arr(obj({ ResourceArn: ARN, Priority: 'int', Override: obj({ Action: 'str' }) })),
        StatefulDefaultActions: arr('str'), StatefulEngineOptions: obj({ RuleOrder: 'str' }),
        PolicyVariables: obj({ RuleVariables: { map: obj({ Definition: arr('str') }) } }),
      }),
    }) },
    RuleGroups: { map: obj({
      RuleGroupResponse: obj({ RuleGroupName: 'text', RuleGroupArn: ARN, Type: 'str' }),
      RuleGroup: obj({
        RuleVariables: obj({ IPSets: { map: obj({ Definition: arr('str') }) }, PortSets: { map: obj({ Definition: arr('str') }) } }),
        RulesSource: obj({
          RulesString: 'rules',
          RulesSourceList: obj({ Targets: arr('str'), TargetTypes: arr('str'), GeneratedRulesType: 'str' }),
          StatefulRules: arr(obj({
            Action: 'str',
            Header: obj({ Protocol: 'str', Source: 'str', SourcePort: 'str', Direction: 'str', Destination: 'str', DestinationPort: 'str' }),
            RuleOptions: arr(obj({ Keyword: 'str', Settings: arr('text') })),
          })),
          StatelessRulesAndCustomActions: obj({
            StatelessRules: arr(obj({
              Priority: 'int',
              RuleDefinition: obj({
                Actions: arr('str'),
                MatchAttributes: obj({
                  Sources: arr(obj({ AddressDefinition: 'str' })), Destinations: arr(obj({ AddressDefinition: 'str' })),
                  SourcePorts: arr(obj({ FromPort: 'portAny', ToPort: 'portAny' })), DestinationPorts: arr(obj({ FromPort: 'portAny', ToPort: 'portAny' })),
                  Protocols: arr('int'), TCPFlags: arr(obj({ Flags: arr('str'), Masks: arr('str') })),
                }),
              }),
            })),
            CustomActions: arr(obj({ ActionName: 'str' })),
          }),
        }),
        StatefulRuleOptions: obj({ RuleOrder: 'str' }),
      }),
    }) },
  }),
  apigateway: obj({
    RestApis: arr(obj({
      id: API_ID, name: 'text', endpointConfiguration: obj({ types: arr('str'), vpcEndpointIds: arr('str') }), disableExecuteApiEndpoint: 'bool', policy: 'policy',
      Resources: arr(obj({ id: 'str', path: 'text', resourceMethods: { map: obj({ httpMethod: 'str', authorizationType: 'str', apiKeyRequired: 'bool',
        methodIntegration: obj({ type: 'str', connectionType: 'str', connectionId: 'str', uri: 'text' }) }) } })),
      Stages: arr(obj({ stageName: 'text', webAclArn: ARN })),
    }, ['id'])),
    VpcLinks: arr(obj({ id: API_ID, name: 'text', targetArns: arr(ARN), status: 'str' }, ['id'])),
  }),
  apigatewayv2: obj({
    Apis: arr(obj({
      ApiId: API_ID, Name: 'text', ProtocolType: 'str', ApiEndpoint: 'text', DisableExecuteApiEndpoint: 'bool',
      Routes: arr(obj({ RouteId: 'str', RouteKey: 'text', AuthorizationType: 'str', ApiKeyRequired: 'bool', Target: 'str' })),
      Integrations: arr(obj({ IntegrationId: 'str', IntegrationType: 'str', ConnectionType: 'str', ConnectionId: 'str', IntegrationUri: 'text' })),
      Stages: arr(obj({ StageName: 'text' })),
    }, ['ApiId'])),
    VpcLinks: arr(obj({ VpcLinkId: API_ID, Name: 'text', SubnetIds: arr('str'), SecurityGroupIds: arr('str'), VpcLinkStatus: 'str' }, ['VpcLinkId'])),
  }),
  lambda: obj({
    Functions: arr(obj({ FunctionName: 'text', FunctionArn: ARN, VpcConfig: obj({ VpcId: 'str', SubnetIds: arr('str'), SecurityGroupIds: arr('str') }) }, ['FunctionName', 'FunctionArn'])),
    FunctionUrlConfigs: arr(obj({ FunctionArn: ARN, FunctionUrl: 'text', AuthType: 'str', Cors: obj({ AllowOrigins: arr('text') }) }, ['FunctionArn', 'FunctionUrl'])),
    Policies: { map: 'policy' },
  }),
  cloudfront: obj({
    Distributions: arr(obj({
      Id: 'str', ARN: ARN, DomainName: 'str', Enabled: 'bool', WebACLId: 'str', Aliases: obj({ Items: arr('str') }),
      Origins: obj({ Items: arr(obj({
        Id: 'text', DomainName: 'str',
        CustomOriginConfig: obj({ OriginProtocolPolicy: 'str', HTTPPort: 'port', HTTPSPort: 'port' }),
        VpcOriginConfig: obj({ VpcOriginId: 'str' }),
        CustomHeaders: obj({ Items: arr(obj({ HeaderName: 'str' })) }),
      })) }),
    }, ['Id'])),
  }),
  // Error text comes from AWS and may hold any character; it is only ever shown as text.
  errors: arr(obj({ api: 'text', message: 'msg' }), 10_000),
});

function fail(path: string, what: string): never {
  throw new SnapshotError(`Snapshot field "${path || '(top level)'}" ${what}. Collect the snapshot again with the Pinhole collector; edited or truncated files are refused.`);
}

/** Checks `value` against `spec`; returns it, with control characters in free text replaced. */
function validate(value: unknown, spec: Spec, path: string): unknown {
  if (value === undefined || value === null) return value;
  if (typeof spec === 'string') {
    switch (spec) {
      case 'str':
        if (typeof value !== 'string') fail(path, 'must be text');
        if (value.length > 512) fail(path, 'is too long');
        if (CONTROL.test(value)) fail(path, 'contains control characters');
        if (RESERVED.has(value)) fail(path, 'has a reserved value');
        return value;
      case 'text':
        // Names, tags and descriptions are free text that AWS allows wide character sets in:
        // one odd tag must not make a whole account unreadable, so control characters are
        // replaced rather than refused.
        if (typeof value !== 'string') fail(path, 'must be text');
        if (value.length > MAX_STR) fail(path, 'is too long');
        return CONTROL.test(value) ? value.replace(CONTROL_ALL, '\ufffd') : value;
      case 'msg':
        if (typeof value !== 'string' || value.length > 16_384) fail(path, 'must be text of reasonable length');
        return CONTROL.test(value) ? value.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, '\ufffd') : value;
      case 'rules':
        // Suricata rules: lines of text (Network Firewall allows up to 2 MB).
        if (typeof value !== 'string' || value.length > 2_000_000) fail(path, 'must be rule text of at most 2 MB');
        if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(value)) fail(path, 'contains control characters');
        return value;
      case 'policy':
        // A resource policy as JSON text (IAM allows 20 KB for these); read as data, never shown raw.
        if (typeof value !== 'string' || value.length > 65_536) fail(path, 'must be policy text of at most 64 KB');
        if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(value)) fail(path, 'contains control characters');
        return value;
      case 'bool':
        if (typeof value !== 'boolean') fail(path, 'must be true or false');
        return value;
      case 'int':
        if (!Number.isSafeInteger(value)) fail(path, 'must be a whole number');
        return value;
      case 'port':
        if (!Number.isInteger(value) || (value as number) < 0 || (value as number) > 65535) fail(path, 'must be a port number from 0 to 65535');
        return value;
      case 'portAny':
        if (!Number.isInteger(value) || (value as number) < -1 || (value as number) > 65535) fail(path, 'must be a port number from -1 to 65535');
        return value;
      case 'ruleNo':
        // 32767 is the IPv4 "*" rule, 32768 the IPv6 one.
        if (!Number.isInteger(value) || (value as number) < 1 || (value as number) > 32768) fail(path, 'must be a rule number from 1 to 32768');
        return value;
    }
  }
  if ('re' in spec) {
    if (typeof value !== 'string' || value.length > 2048 || !spec.re.test(value)) fail(path, `must be ${spec.what}`);
    return value;
  }
  if ('arr' in spec) {
    if (!Array.isArray(value)) fail(path, 'must be a list');
    if (value.length > (spec.max ?? MAX_ITEMS)) fail(path, 'has too many entries');
    value.forEach((x, i) => { value[i] = validate(x, spec.arr, `${path}[${i}]`); });
    return value;
  }
  if (typeof value !== 'object' || Array.isArray(value)) fail(path, 'must be an object');
  const o = value as Record<string, unknown>;
  if ('map' in spec) {
    const keys = Object.keys(o);
    if (keys.length > MAX_ITEMS) fail(path, 'has too many entries');
    for (const k of keys) {
      if (RESERVED.has(k) || k.length > 2048 || CONTROL.test(k)) fail(`${path}.${k.slice(0, 40)}`, 'has an invalid key');
      o[k] = validate(o[k], spec.map, `${path}.${k}`);
    }
    return o;
  }
  for (const k of spec.req ?? []) if (o[k] === undefined || o[k] === null) fail(path ? `${path}.${k}` : k, 'is missing');
  for (const [k, sub] of Object.entries(spec.obj)) if (Object.hasOwn(o, k)) o[k] = validate(o[k], sub, path ? `${path}.${k}` : k);
  return o;
}
