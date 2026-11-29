/**
 * A load balancer behind CloudFront should take connections from CloudFront only. When its security group lets other
 * internet addresses in, CloudFront and its web ACL (WAF) can be skipped by going to the load balancer directly.
 * Fixture 07 (an internet-facing ALB on 443, open to 0.0.0.0/0) with a distribution in front of it.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { analyzeExposure, normalize, SnapshotError } from '../src/index.js';
import type { Snapshot } from '../src/index.js';

type S = Snapshot & { ec2: NonNullable<Snapshot['ec2']>; elbv2: NonNullable<Snapshot['elbv2']> };
const FIX = JSON.parse(readFileSync(new URL('../../../fixtures/07-alb-private-targets/snapshot.json', import.meta.url), 'utf8')) as S;
const LB = 'arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/web/0123456789abcdef';
const DNS = 'web-1234567890.us-east-1.elb.amazonaws.com';
const CF_PL = 'pl-3b927c52';

function fixture(origin = DNS, extra: Record<string, unknown> = {}): S {
  const s = structuredClone(FIX);
  s.elbv2.LoadBalancers![0]!.DNSName = DNS;
  s.cloudfront = { Distributions: [{ Id: 'E1SHOP', ARN: 'arn:aws:cloudfront::111122223333:distribution/E1SHOP', DomainName: 'd111abcdef8.cloudfront.net', Enabled: true,
    WebACLId: 'arn:aws:wafv2:us-east-1:111122223333:global/webacl/shop/abc', Origins: { Items: [{ Id: 'alb', DomainName: origin, CustomOriginConfig: { OriginProtocolPolicy: 'https-only', HTTPSPort: 443 } }] }, ...extra }] };
  return s;
}
/** The load balancer's group takes 443 from CloudFront's origin-facing prefix list only. */
function cloudFrontOnly(s: S): S {
  s.ec2.ManagedPrefixLists = [{ PrefixListId: CF_PL, PrefixListName: 'com.amazonaws.global.cloudfront.origin-facing' }];
  s.ec2.PrefixListEntries = { [CF_PL]: [{ Cidr: '13.32.0.0/15' }, { Cidr: '52.84.0.0/15' }, { Cidr: '130.176.0.0/17' }] };
  const r = s.ec2.SecurityGroupRules!.find((x) => x.SecurityGroupRuleId === 'sgr-alb-https')!;
  delete r.CidrIpv4;
  r.PrefixListId = CF_PL;
  return s;
}
const finding = (s: Snapshot) => analyzeExposure(normalize(s)).findings.find((f) => f.resourceId === LB && f.listener?.port === 443);

describe('a load balancer behind CloudFront', () => {
  it('open to every address: CloudFront and its WAF can be skipped, at least medium', () => {
    const plain = finding(FIX)!;
    const f = finding(fixture())!;
    expect(plain.severity).toBe('low');
    expect(f.severity).toBe('medium');
    expect(f.reasons[0]).toBe('a CloudFront origin (d111abcdef8.cloudfront.net) that other internet addresses can reach directly: CloudFront and its web ACL (WAF) can be skipped');
    expect(f.cloudFront).toEqual({ distributions: ['E1SHOP'], bypass: true, waf: true });
  });

  it('open to CloudFront only: said so, severity unchanged', () => {
    const f = finding(cloudFrontOnly(fixture()))!;
    expect(f.severity).toBe('low');
    expect(f.cloudFront!.bypass).toBe(false);
    expect(f.reasons).toContain('only CloudFront can connect (its origin-facing prefix list); visitors come through d111abcdef8.cloudfront.net');
    expect(f.sourceRanges).toEqual(['13.32.0.0/15', '52.84.0.0/15', '130.176.0.0/17']);
  });

  it('CloudFront only plus an office range: the office can skip CloudFront', () => {
    const s = cloudFrontOnly(fixture());
    s.ec2.SecurityGroupRules!.push({ SecurityGroupRuleId: 'sgr-alb-office', GroupId: 'sg-alb', IsEgress: false, IpProtocol: 'tcp', FromPort: 443, ToPort: 443, CidrIpv4: '198.51.100.0/24' } as never);
    const F = analyzeExposure(normalize(s)).findings.filter((f) => f.resourceId === LB);
    expect(F.some((f) => f.cloudFront?.bypass && f.sourceRanges.includes('198.51.100.0/24'))).toBe(true);
  });

  it('the prefix list whose entries could not be read is not taken as CloudFront', () => {
    const s = cloudFrontOnly(fixture());
    delete s.ec2.PrefixListEntries;
    expect(finding(s)?.cloudFront?.bypass ?? true).toBe(true);
  });

  it('matches the dual-stack name, ignores a disabled distribution, a VPC origin and other origins', () => {
    expect(finding(fixture('dualstack.' + DNS.toUpperCase() + '.'))!.cloudFront!.bypass).toBe(true);
    expect(finding(fixture(DNS, { Enabled: false }))!.cloudFront).toBeUndefined();
    expect(finding(fixture('shop-assets.s3.amazonaws.com'))!.cloudFront).toBeUndefined();
    const vpc = fixture();
    vpc.cloudfront!.Distributions![0]!.Origins!.Items![0]!.VpcOriginConfig = { VpcOriginId: 'vo_123' };
    expect(finding(vpc)!.cloudFront).toBeUndefined();
    // without a WAF, only CloudFront is named
    expect(finding(fixture(DNS, { WebACLId: '' }))!.reasons[0]).toMatch(/: CloudFront can be skipped$/);
  });

  it('a secret header CloudFront adds, required by every rule that forwards: reachable, but no target is reached directly', () => {
    const L443 = 'arn:aws:elasticloadbalancing:us-east-1:111122223333:listener/app/web/0123456789abcdef/aaaa';
    const TG = 'arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/app/1111';
    const s = fixture();
    s.cloudfront!.Distributions![0]!.Origins!.Items![0]!.CustomHeaders = { Items: [{ HeaderName: 'X-Origin-Verify' }] };
    s.elbv2.Listeners![0]!.DefaultActions = [{ Type: 'fixed-response', FixedResponseConfig: { StatusCode: '403' } }] as never;
    s.elbv2.Rules = [{ RuleArn: L443.replace('listener', 'listener-rule') + '/r1', ListenerArn: L443, Actions: [{ Type: 'forward', TargetGroupArn: TG }],
      Conditions: [{ Field: 'http-header', HttpHeaderConfig: { HttpHeaderName: 'x-origin-verify', Values: ['the secret'] } }] }] as never;
    const f = finding(s)!;
    expect(f.cloudFront!.bypass).toBe(false);
    expect(f.severity).toBe('low');
    expect(f.reasons).toContain('a CloudFront origin (d111abcdef8.cloudfront.net): other internet addresses can connect, but every rule that forwards requires the x-origin-verify header CloudFront adds, so a direct request reaches no target');
    // a second forwarding rule without the header check opens the way again
    (s.elbv2.Rules as unknown[]).push({ RuleArn: L443.replace('listener', 'listener-rule') + '/r2', ListenerArn: L443, Actions: [{ Type: 'forward', TargetGroupArn: TG }] } as never);
    expect(finding(s)!.cloudFront!.bypass).toBe(true);
    // and the header's value is never read into the model
    expect(JSON.stringify([...normalize(s).listeners])).not.toContain('the secret');
  });

  it('refuses malformed distribution data', () => {
    const s = fixture() as unknown as { cloudfront: { Distributions: unknown } };
    s.cloudfront.Distributions = [{ Id: 'E1', Origins: { Items: [{ DomainName: 'x', CustomOriginConfig: { HTTPSPort: 99999 } }] } }];
    expect(() => normalize(s as never)).toThrow(SnapshotError);
  });
});
