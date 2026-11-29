import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync, chmodSync, symlinkSync, existsSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { analyzeExposure, analyzeOnPrem, analyzePrivateLink, normalize, analyzeSavings } from '@pinhole/engine';
import type { Snapshot } from '@pinhole/engine';
import { collectSnapshot, READ_ONLY_OPERATION } from '../src/collect.js';
import type { Send } from '../src/collect.js';
import { COLLECTOR_OPERATIONS } from '../src/sdk.js';
// @ts-expect-error plain JS test helper
import { respond, AccessDenied } from './fake-aws.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, '../../..');
const fixture = (name: string) => JSON.parse(readFileSync(join(repo, 'fixtures', name, 'snapshot.json'), 'utf8')) as Snapshot;

function fakeSend(snap: Snapshot, fail: string[] = []): { send: Send; calls: string[] } {
  const calls: string[] = [];
  const send: Send = async (service, op, input) => {
    calls.push(`${service}:${op}`);
    if (fail.includes(op)) throw new AccessDenied(op);
    return respond(snap, service, op, input, 1);
  };
  return { send, calls };
}

const findingKeys = (s: unknown) =>
  analyzeExposure(normalize(s))
    .findings.map((f) => `${f.resourceId} ${f.protocol}/${f.ports.from}-${f.ports.to} ${f.returnPath} ${(f.targets ?? []).map((t) => `${t.targetId}:${t.verdict}`).join(',')}`)
    .sort();

describe('collectSnapshot', () => {
  for (const name of ['04-blackhole-routes', '07-alb-private-targets', '08-nlb-client-ip-preservation', '12-network-firewall', '13-inspection-vpc', '15-hybrid', '16-privatelink', '17-savings', '18-classic-load-balancer', '19-api-gateway-and-function-urls', '20-cloudfront-origin']) {
    it(`reproduces fixture ${name} through paginated API calls`, async () => {
      const original = fixture(name);
      const { send, calls } = fakeSend(original);
      const snap = await collectSnapshot(send, { region: 'us-east-1' });
      expect(snap.errors).toBeUndefined();
      expect(snap.accountId).toBe('111122223333');
      expect(snap.source).toBe('aws-sdk');
      expect(findingKeys(snap)).toEqual(findingKeys(original));
      expect(calls.every((c) => READ_ONLY_OPERATION.test(c.split(':')[1]!))).toBe(true);
      // The normalised models agree on the things paths depend on.
      const a = normalize(snap);
      const b = normalize(original);
      expect([...a.enis.keys()].sort()).toEqual([...b.enis.keys()].sort());
      expect([...a.tgwRouteTables.values()].map((t) => t.routes.length)).toEqual([...b.tgwRouteTables.values()].map((t) => t.routes.length));
    });
  }

  it('reads CloudFront distributions (one global call, paginated): origins and header names, never header values', async () => {
    const original = fixture('20-cloudfront-origin');
    const { send, calls } = fakeSend(original);
    const snap = await collectSnapshot(send, { region: 'eu-west-1' });
    const cf = (x: unknown) => analyzeExposure(normalize(x)).findings.filter((f) => f.cloudFront).map((f) => `${f.ports.from} ${f.severity} ${f.cloudFront!.bypass}`).sort();
    expect(cf(snap)).toEqual(['443 low false', '8443 high true']);
    expect(cf(snap)).toEqual(cf(original));
    expect(calls).toContain('cloudfront:ListDistributions');
    expect(JSON.stringify(snap)).not.toMatch(/origin-secret-value|HeaderValue/);
  });

  it('reads APIs and function URLs: who may call, where the routes lead; never environment variables or stage variables', async () => {
    const original = fixture('19-api-gateway-and-function-urls');
    const { send, calls } = fakeSend(original);
    const snap = await collectSnapshot(send, { region: 'us-east-1' });
    const ep = (s: unknown) => JSON.stringify(analyzeExposure(normalize(s)).endpoints);
    expect(ep(snap)).toEqual(ep(original));
    expect(calls.filter((c) => c === 'lambda:GetPolicy')).toHaveLength(4);   // one per function with a URL
    expect(JSON.stringify(snap)).not.toMatch(/secret-env-value|stage-variable-value|DB_PASSWORD/);
    // a policy that cannot be read leaves the whole map out, so a URL is never taken to have no policy
    const denied = await collectSnapshot(fakeSend(original, ['GetPolicy']).send, { region: 'us-east-1' });
    expect(denied.lambda?.Policies).toBeUndefined();
    expect(denied.errors?.some((e) => e.api === 'lambda:GetPolicy')).toBe(true);
  });

  it('reads PrivateLink services, who may connect and who has', async () => {
    const { send, calls } = fakeSend(fixture('16-privatelink'));
    const snap = await collectSnapshot(send, { region: 'us-east-1' });
    // One call per service, plus one per extra page (the fake returns one item per page).
    expect(calls.filter((c) => c === 'ec2:DescribeVpcEndpointServicePermissions')).toHaveLength(3);
    const pl = (s: unknown) => JSON.stringify(analyzePrivateLink(normalize(s)));
    expect(pl(snap)).toEqual(pl(fixture('16-privatelink')));
  });

  it('reads Classic Load Balancers and the health of their instances', async () => {
    const { send, calls } = fakeSend(fixture('18-classic-load-balancer'));
    const snap = await collectSnapshot(send, { region: 'us-east-1' });
    expect(calls.filter((c) => c === 'elb:DescribeInstanceHealth')).toHaveLength(2);
    expect(snap.elb?.LoadBalancerDescriptions?.map((l) => l.LoadBalancerName).sort()).toEqual(['legacy-web', 'reports']);
    // Only the fields Pinhole uses are kept.
    expect(snap.elb?.InstanceHealth?.['legacy-web']).toEqual([{ InstanceId: 'i-app1', State: 'InService' }, { InstanceId: 'i-app2', State: 'OutOfService' }]);
    expect(findingKeys(snap).some((k) => k.includes('loadbalancer/legacy-web tcp/22-22'))).toBe(true);
  });

  it('leaves the Classic section out when the account has none', async () => {
    const { send } = fakeSend(fixture('07-alb-private-targets'));
    expect((await collectSnapshot(send, { region: 'us-east-1' })).elb).toBeUndefined();
  });

  it('reads Elastic IPs, including those attached to nothing', async () => {
    const { send, calls } = fakeSend(fixture('17-savings'));
    const snap = await collectSnapshot(send, { region: 'us-east-1' });
    expect(calls).toContain('ec2:DescribeAddresses');
    const sv = (s: unknown) => analyzeSavings(normalize(s)).findings.map((f) => `${f.code} ${f.resourceId}`).sort();
    expect(sv(snap)).toEqual(sv(fixture('17-savings')));
    expect(normalize(snap).elasticIpsKnown).toBe(true);
  });

  it('keeps VPN tunnel keys out of the snapshot', async () => {
    const { send } = fakeSend(fixture('15-hybrid'));
    const snap = await collectSnapshot(send, { region: 'us-east-1' });
    expect(JSON.stringify(snap)).not.toMatch(/secret-psk|PreSharedKey|CustomerGatewayConfiguration/);
    const onprem = (s: unknown) => analyzeOnPrem(normalize(s)).findings.map((f) => `${f.resourceId} ${f.protocol}/${f.ports.from} ${f.sources.join(',')} ${f.via}`).sort();
    expect(onprem(snap)).toEqual(onprem(fixture('15-hybrid')));
  });

  it('leaves out a transit gateway route table with more routes than one call returns', async () => {
    const snap = fixture('04-blackhole-routes');
    const [rtb, routes] = Object.entries(snap.ec2!.TransitGatewayRoutes!)[0]!;
    const many = Array.from({ length: 1001 }, (_, i) => ({ ...(routes as object[])[0], DestinationCidrBlock: `10.${i >> 8}.${i & 255}.0/24` }));
    snap.ec2!.TransitGatewayRoutes![rtb] = many as never;
    const { send } = fakeSend(snap);
    const out = await collectSnapshot(send, { region: 'us-east-1' });
    expect(out.ec2?.TransitGatewayRoutes?.[rtb]).toBeUndefined();
    expect(out.errors).toEqual([{ api: 'ec2:SearchTransitGatewayRoutes', message: expect.stringContaining('more than 1000 routes') }]);
    expect(analyzeExposure(normalize(out)).warnings.some((w) => w.code === 'tgw-routes-missing')).toBe(true);
  });

  it('records a failed API call and keeps going', async () => {
    const { send } = fakeSend(fixture('07-alb-private-targets'), ['DescribeNetworkAcls']);
    const snap = await collectSnapshot(send, { region: 'us-east-1' });
    expect(snap.errors).toEqual([{ api: 'ec2:DescribeNetworkAcls', message: expect.stringContaining('not authorized') }]);
    expect(snap.ec2?.NetworkAcls).toBeUndefined();
    expect(snap.ec2?.SecurityGroups?.length).toBeGreaterThan(0);
    const model = normalize(snap);
    expect(model.warnings.some((w) => w.code === 'collection-error')).toBe(true);
  });

  it('refuses operations that are not read-only', async () => {
    const send: Send = async () => ({});
    // Only Describe/Get/Search names pass the guard.
    expect(READ_ONLY_OPERATION.test('DescribeVpcs')).toBe(true);
    expect(READ_ONLY_OPERATION.test('SearchTransitGatewayRoutes')).toBe(true);
    expect(READ_ONLY_OPERATION.test('CreateVpc')).toBe(false);
    expect(READ_ONLY_OPERATION.test('AuthorizeSecurityGroupIngress')).toBe(false);
    expect(READ_ONLY_OPERATION.test('Describe')).toBe(false);
    await expect(collectSnapshot(send, { region: 'us-east-1' })).resolves.toBeDefined();
  });
});

describe('IAM policy', () => {
  const policy = JSON.parse(readFileSync(join(repo, 'docs/iam-policy.json'), 'utf8'));
  const actions: string[] = policy.Statement.flatMap((s: { Action: string[] }) => s.Action);
  const prefix = { ec2: 'ec2', elbv2: 'elasticloadbalancing', elb: 'elasticloadbalancing', 'network-firewall': 'network-firewall', apigateway: 'apigateway', apigatewayv2: 'apigateway', lambda: 'lambda', cloudfront: 'cloudfront', sts: 'sts' } as const;
  // API Gateway has one IAM action per HTTP verb: every read is apigateway:GET, limited by resource to the paths the collector reads.
  const actionOf = (o: { service: keyof typeof prefix; operation: string }) => (o.service === 'apigateway' || o.service === 'apigatewayv2' ? 'apigateway:GET' : `${prefix[o.service]}:${o.operation}`);

  it('grants every operation the collector can call (sts:GetCallerIdentity needs no permission)', () => {
    for (const { service, operation } of COLLECTOR_OPERATIONS) {
      if (service === 'sts') continue;
      expect(actions, `${service}:${operation}`).toContain(actionOf({ service, operation }));
    }
  });

  it('grants nothing else, and nothing that is not read-only', () => {
    // Classic and v2 load balancers share IAM action names (elasticloadbalancing:DescribeLoadBalancers).
    const expected = [...new Set(COLLECTOR_OPERATIONS.filter((o) => o.service !== 'sts').map(actionOf))];
    expect([...actions].sort()).toEqual([...expected].sort());
    for (const a of actions) expect(a === 'apigateway:GET' || READ_ONLY_OPERATION.test(a.split(':')[1]!), a).toBe(true);
  });

  it('reads API Gateway only on the paths it needs: never API keys, authorizers or exports', () => {
    const st = policy.Statement.find((s: { Action: string[] }) => s.Action.includes('apigateway:GET'));
    expect(st.Action).toEqual(['apigateway:GET']);
    expect(st.Resource).not.toContain('*');
    for (const r of st.Resource as string[]) expect(r).toMatch(/^arn:aws:apigateway:\*::\/(restapis|apis|vpclinks)(\/\*\/(resources|stages|routes|integrations))?$/);
    expect((st.Resource as string[]).some((r) => /apikeys|authorizers|exports|domainnames/.test(r))).toBe(false);
  });
});

describe('scripts/cloudshell-collect.sh', () => {
  const hasJq = (() => {
    try {
      execFileSync('jq', ['--version']);
      return true;
    } catch {
      return false;
    }
  })();

  function runScript(name: string, fail = '') {
    const bin = mkdtempSync(join(tmpdir(), 'pinhole-fakeaws-'));
    const aws = join(bin, 'aws');
    if (!existsSync(aws)) symlinkSync(join(here, 'fake-aws.mjs'), aws);
    chmodSync(join(here, 'fake-aws.mjs'), 0o755);
    const out = join(bin, 'snapshot.json');
    const log = join(bin, 'calls.log');
    writeFileSync(log, '');
    execFileSync('bash', [join(repo, 'scripts/cloudshell-collect.sh'), 'us-east-1', out], {
      env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, FAKE_AWS_SNAPSHOT: join(repo, 'fixtures', name, 'snapshot.json'), FAKE_AWS_FAIL: fail, FAKE_AWS_LOG: log },
      stdio: ['ignore', 'ignore', 'pipe'],
    });
    return { snap: JSON.parse(readFileSync(out, 'utf8')) as Snapshot, calls: readFileSync(log, 'utf8').trim().split('\n') };
  }

  for (const name of ['04-blackhole-routes', '07-alb-private-targets', '08-nlb-client-ip-preservation', '12-network-firewall', '13-inspection-vpc', '16-privatelink', '17-savings', '18-classic-load-balancer', '19-api-gateway-and-function-urls', '20-cloudfront-origin']) {
    it.skipIf(!hasJq)(`builds an equivalent snapshot for ${name}`, () => {
      const { snap, calls } = runScript(name);
      expect(snap.source).toBe('aws-cli');
      expect(snap.region).toBe('us-east-1');
      expect(findingKeys(snap)).toEqual(findingKeys(fixture(name)));
      for (const c of calls) expect(c.split(':')[1]).toMatch(READ_ONLY_OPERATION);
    });
  }

  it.skipIf(!hasJq)('reads CloudFront with the script, keeping origin header names and never their values', () => {
    const { snap, calls } = runScript('20-cloudfront-origin');
    expect(calls).toContain('cloudfront:ListDistributions');
    expect(snap.cloudfront?.Distributions?.[0]?.Id).toBe('E1SHOP');
    expect(JSON.stringify(snap)).not.toMatch(/origin-secret-value|HeaderValue/);
  });

  it.skipIf(!hasJq)('reads APIs and function URLs with the script, keeping environment and stage variables out', () => {
    const { snap, calls } = runScript('19-api-gateway-and-function-urls');
    const ep = (s: unknown) => JSON.stringify(analyzeExposure(normalize(s)).endpoints);
    expect(ep(snap)).toEqual(ep(fixture('19-api-gateway-and-function-urls')));
    expect(calls.filter((c) => c === 'lambda:GetPolicy')).toHaveLength(4);
    expect(JSON.stringify(snap)).not.toMatch(/secret-env-value|stage-variable-value|DB_PASSWORD|null/);
    // a refused GetPolicy leaves every policy out, and is recorded
    const denied = runScript('19-api-gateway-and-function-urls', 'GetPolicy').snap;
    expect(denied.lambda?.Policies).toBeUndefined();
    expect(denied.errors?.some((e) => e.api === 'lambda:GetPolicy')).toBe(true);
  }, 30_000);

  it.skipIf(!hasJq)('keeps VPN tunnel keys out of the snapshot and still sees the on-premises links', () => {
    const { snap, calls } = runScript('15-hybrid');
    expect(calls).toContain('ec2:DescribeVpnConnections');
    expect(JSON.stringify(snap)).not.toMatch(/secret-psk|PreSharedKey|CustomerGatewayConfiguration|null/);
    const onprem = (s: unknown) => analyzeOnPrem(normalize(s)).findings.map((f) => `${f.resourceId} ${f.protocol}/${f.ports.from} ${f.sources.join(',')} ${f.via}`).sort();
    expect(onprem(snap)).toEqual(onprem(fixture('15-hybrid')));
  });

  it.skipIf(!hasJq)('reads Elastic IPs with the script, so idle ones are found', () => {
    const { snap, calls } = runScript('17-savings');
    expect(calls).toContain('ec2:DescribeAddresses');
    const sv = (s: unknown) => analyzeSavings(normalize(s)).findings.map((f) => `${f.code} ${f.resourceId}`).sort();
    expect(sv(snap)).toEqual(sv(fixture('17-savings')));
    expect(sv(snap)).toContain('idle-elastic-ip eipalloc-idle');
  });

  it.skipIf(!hasJq)('reads PrivateLink services with the script too', () => {
    const { snap } = runScript('16-privatelink');
    const pl = (s: unknown) => JSON.stringify(analyzePrivateLink(normalize(s)));
    expect(pl(snap)).toEqual(pl(fixture('16-privatelink')));
  });

  it.skipIf(!hasJq)('writes the snapshot readable only by its owner', () => {
    const bin = mkdtempSync(join(tmpdir(), 'pinhole-mode-'));
    symlinkSync(join(here, 'fake-aws.mjs'), join(bin, 'aws'));
    const out = join(bin, 'snap.json');
    execFileSync('bash', [join(repo, 'scripts/cloudshell-collect.sh'), 'us-east-1', out], {
      env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, FAKE_AWS_SNAPSHOT: join(repo, 'fixtures/07-alb-private-targets/snapshot.json'), FAKE_AWS_FAIL: '', FAKE_AWS_LOG: join(bin, 'log') },
      stdio: ['ignore', 'ignore', 'pipe'],
    });
    expect(statSync(out).mode & 0o777).toBe(0o600);
  });

  it.skipIf(!hasJq)('rejects a region that is not a region name', () => {
    const bin = mkdtempSync(join(tmpdir(), 'pinhole-region-'));
    symlinkSync(join(here, 'fake-aws.mjs'), join(bin, 'aws'));
    expect(() =>
      execFileSync('bash', [join(repo, 'scripts/cloudshell-collect.sh'), '../../tmp/x'], { env: { ...process.env, PATH: `${bin}:${process.env.PATH}` }, stdio: ['ignore', 'ignore', 'pipe'] }),
    ).toThrow(/not a region name/);
  });

  it.skipIf(!hasJq)('records failures in "errors" and still writes a snapshot', () => {
    const { snap } = runScript('07-alb-private-targets', 'DescribeNetworkAcls');
    expect(snap.errors?.[0]?.api).toBe('ec2:describe-network-acls');
    expect(snap.ec2?.NetworkAcls).toEqual([]);
  });
});
