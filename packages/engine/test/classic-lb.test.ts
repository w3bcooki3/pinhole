/**
 * Classic Load Balancers (Elastic Load Balancing v1). They are old, often
 * forgotten and often internet-facing, so they are analysed like the v2 kinds:
 * the listener from the internet through the node interfaces, then the
 * registered instances from the nodes (a Classic Load Balancer does not keep
 * the client's address).
 */
import { describe, expect, it } from 'vitest';
import { analyzeExposure, assertSnapshot, detectOutOfScope, normalize, SnapshotError } from '../src/index.js';
import type { Snapshot } from '../src/index.js';

const ARN = 'arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/legacy-web';
const allowAll = (egress: boolean) => [
  { RuleNumber: 100, Protocol: '-1', RuleAction: 'allow', Egress: egress, CidrBlock: '0.0.0.0/0' },
  { RuleNumber: 32767, Protocol: '-1', RuleAction: 'deny', Egress: egress, CidrBlock: '0.0.0.0/0' },
];
const sgr = (id: string, group: string, egress: boolean, from: number, to: number, src: { CidrIpv4?: string; ReferencedGroupInfo?: { GroupId: string } }) => ({
  SecurityGroupRuleId: id, GroupId: group, IsEgress: egress, IpProtocol: from === -1 ? '-1' : 'tcp', FromPort: from, ToPort: to, ...src,
});

/** A public subnet with a Classic Load Balancer on port 80 in front of one instance on 8080. */
function snapshot(): Snapshot & { ec2: NonNullable<Snapshot['ec2']>; elb: NonNullable<Snapshot['elb']> } {
  return {
    schemaVersion: 1,
    accountId: '111122223333',
    region: 'us-east-1',
    ec2: {
      Vpcs: [{ VpcId: 'vpc-1', CidrBlock: '10.0.0.0/16' }],
      Subnets: [{ SubnetId: 'subnet-1', VpcId: 'vpc-1', CidrBlock: '10.0.1.0/24', AvailabilityZone: 'us-east-1a' }],
      InternetGateways: [{ InternetGatewayId: 'igw-1', Attachments: [{ VpcId: 'vpc-1', State: 'available' }] }],
      RouteTables: [{
        RouteTableId: 'rtb-1', VpcId: 'vpc-1', Associations: [{ Main: true }],
        Routes: [
          { DestinationCidrBlock: '10.0.0.0/16', GatewayId: 'local', State: 'active', Origin: 'CreateRouteTable' },
          { DestinationCidrBlock: '0.0.0.0/0', GatewayId: 'igw-1', State: 'active', Origin: 'CreateRoute' },
        ],
      }],
      NetworkAcls: [{ NetworkAclId: 'acl-1', VpcId: 'vpc-1', IsDefault: true, Associations: [{ SubnetId: 'subnet-1' }], Entries: [...allowAll(false), ...allowAll(true)] }],
      SecurityGroups: [{ GroupId: 'sg-elb', GroupName: 'elb', VpcId: 'vpc-1' }, { GroupId: 'sg-app', GroupName: 'app', VpcId: 'vpc-1' }],
      SecurityGroupRules: [
        sgr('sgr-elb-80', 'sg-elb', false, 80, 80, { CidrIpv4: '0.0.0.0/0' }),
        sgr('sgr-elb-out', 'sg-elb', true, -1, -1, { CidrIpv4: '0.0.0.0/0' }),
        sgr('sgr-app-8080', 'sg-app', false, 8080, 8080, { ReferencedGroupInfo: { GroupId: 'sg-elb' } }),
        sgr('sgr-app-out', 'sg-app', true, -1, -1, { CidrIpv4: '0.0.0.0/0' }),
      ],
      NetworkInterfaces: [
        {
          NetworkInterfaceId: 'eni-elb', SubnetId: 'subnet-1', VpcId: 'vpc-1', InterfaceType: 'interface', Description: 'ELB legacy-web', RequesterManaged: true,
          PrivateIpAddresses: [{ PrivateIpAddress: '10.0.1.5', Primary: true, Association: { PublicIp: '54.0.0.5', IpOwnerId: 'amazon-elb' } }],
          Groups: [{ GroupId: 'sg-elb' }],
        },
        {
          NetworkInterfaceId: 'eni-app', SubnetId: 'subnet-1', VpcId: 'vpc-1', InterfaceType: 'interface',
          PrivateIpAddresses: [{ PrivateIpAddress: '10.0.1.20', Primary: true }], Groups: [{ GroupId: 'sg-app' }], Attachment: { InstanceId: 'i-app', DeviceIndex: 0 },
        },
      ],
      Instances: [{ InstanceId: 'i-app', State: { Name: 'running' }, NetworkInterfaces: [{ NetworkInterfaceId: 'eni-app', Attachment: { DeviceIndex: 0 } }] }],
    },
    elb: {
      LoadBalancerDescriptions: [{
        LoadBalancerName: 'legacy-web', Scheme: 'internet-facing', VPCId: 'vpc-1', Subnets: ['subnet-1'], SecurityGroups: ['sg-elb'],
        Instances: [{ InstanceId: 'i-app' }],
        ListenerDescriptions: [{ Listener: { Protocol: 'HTTP', LoadBalancerPort: 80, InstanceProtocol: 'HTTP', InstancePort: 8080 } }],
        HealthCheck: { Target: 'HTTP:8080/health' },
      }],
      InstanceHealth: { 'legacy-web': [{ InstanceId: 'i-app', State: 'InService' }] },
    },
  };
}
const lbFindings = (s: unknown) => analyzeExposure(normalize(s)).findings.filter((f) => f.kind === 'load-balancer');

describe('Classic Load Balancers', () => {
  it('reports the listener open to the internet, and the instance behind it reachable from the nodes', () => {
    const [f, ...rest] = lbFindings(snapshot());
    expect(rest).toHaveLength(0);
    expect(f).toMatchObject({ resourceId: ARN, resourceName: 'CLB legacy-web', protocol: 'tcp', ports: { from: 80, to: 80 }, publicIps: ['54.0.0.5'] });
    expect(f!.listener).toMatchObject({ port: 80, protocol: 'HTTP' });
    expect(f!.trace[0]!.detail).toMatch(/internet-facing classic load balancer legacy-web, listener HTTP:80 \(Classic Load Balancer/);
    expect(f!.targets).toEqual([expect.objectContaining({ targetId: 'i-app', port: 8080, verdict: 'reachable', clientIpPreserved: false, nodesReachable: 1, nodesTotal: 1 })]);
  });

  it('says so when the instance does not accept traffic from the load balancer', () => {
    const s = snapshot();
    s.ec2.SecurityGroupRules = s.ec2.SecurityGroupRules!.filter((r) => r.SecurityGroupRuleId !== 'sgr-app-8080');
    expect(lbFindings(s)[0]!.targets![0]!.verdict).toBe('blocked');
  });

  it('reports nothing when the load balancer security group does not allow the listener port', () => {
    const s = snapshot();
    s.ec2.SecurityGroupRules = s.ec2.SecurityGroupRules!.filter((r) => r.SecurityGroupRuleId !== 'sgr-elb-80');
    expect(lbFindings(s)).toHaveLength(0);
  });

  it('does not analyse internal ones from the internet', () => {
    const s = snapshot();
    s.elb.LoadBalancerDescriptions![0]!.Scheme = 'internal';
    expect(lbFindings(s)).toHaveLength(0);
  });

  it('keeps the instance health and a health check on another port', () => {
    const s = snapshot();
    s.elb.LoadBalancerDescriptions![0]!.HealthCheck = { Target: 'TCP:9000' };
    s.elb.InstanceHealth = { 'legacy-web': [{ InstanceId: 'i-app', State: 'OutOfService' }] };
    const tg = normalize(s).targetGroups.get(`${ARN}/instances/8080`)!;
    expect(tg).toMatchObject({ targetType: 'instance', port: 8080, healthCheckPort: '9000', targets: [{ id: 'i-app', state: 'unhealthy' }] });
  });

  it('no longer warns that it was not analysed once it is in the snapshot', () => {
    const s = snapshot();
    expect(detectOutOfScope(normalize(s)).map((w) => w.code)).not.toContain('classic-load-balancer');
    delete (s as Partial<typeof s>).elb;
    expect(detectOutOfScope(normalize(s)).find((w) => w.code === 'classic-load-balancer')?.message).toMatch(/legacy-web.*Collect the snapshot again/);
  });

  it('leaves out EC2-Classic load balancers (no VPC)', () => {
    const s = snapshot();
    delete s.elb.LoadBalancerDescriptions![0]!.VPCId;
    expect(normalize(s).loadBalancers.size).toBe(0);
  });

  it('refuses a snapshot whose load balancer name is not a valid name', () => {
    const s = snapshot();
    s.elb.LoadBalancerDescriptions![0]!.LoadBalancerName = 'bad name\u0007';
    expect(() => assertSnapshot(s)).toThrow(SnapshotError);
  });
});
