/**
 * Managed endpoints: API Gateway APIs and Lambda function URLs. The routes'
 * authorization, the resource policy and the execute-api switch decide who
 * gets in; a VPC link or a function in a VPC decides where they get to.
 * The fixture (19) covers the main cases; these pin down the edges.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { analyzeEndpoints, analyzeExposure, diffSnapshots, normalize, readPolicy, SnapshotError } from '../src/index.js';
import type { Snapshot } from '../src/index.js';

const FIX = JSON.parse(readFileSync(new URL('../../../fixtures/19-api-gateway-and-function-urls/snapshot.json', import.meta.url), 'utf8')) as Snapshot;
const fixture = () => structuredClone(FIX);
const one = (s: Snapshot, id: string) => analyzeEndpoints(normalize(s)).findings.find((f) => f.resourceId === id);
const rest = (s: Snapshot, id: string) => s.apigateway!.RestApis!.find((a) => a.id === id)!;
const pol = (...Statement: unknown[]) => JSON.stringify({ Version: '2012-10-17', Statement });

describe('resource policies', () => {
  it('reads plain and escaped policy text, and gives null for text that is not a policy', () => {
    const p = pol({ Effect: 'Allow', Principal: '*', Action: 'execute-api:Invoke', Resource: '*' });
    expect(readPolicy(p)).toEqual(readPolicy(p.replace(/"/g, '\\"')));
    expect(readPolicy(JSON.stringify(p))![0]).toMatchObject({ effect: 'Allow', anyone: true, invoke: true });
    expect(readPolicy('not json')).toBeNull();
    expect(readPolicy(undefined)).toBeUndefined();
  });

  it('a Deny for everyone with no condition closes the API; a VPC endpoint condition makes it private in effect', () => {
    const s = fixture();
    rest(s, 'ord3rs0001').policy = pol({ Effect: 'Allow', Principal: '*', Action: 'execute-api:Invoke', Resource: '*' }, { Effect: 'Deny', Principal: { AWS: '*' }, Action: 'execute-api:*', Resource: '*' });
    expect(one(s, 'ord3rs0001')).toMatchObject({ severity: 'info', callers: [] });
    rest(s, 'ord3rs0001').policy = pol({ Effect: 'Allow', Principal: '*', Action: 'execute-api:Invoke', Resource: '*', Condition: { StringEquals: { 'aws:SourceVpce': 'vpce-0123456789abcdef0' } } });
    const f = one(s, 'ord3rs0001')!;
    expect(f.severity).toBe('info'); expect(f.callers).toEqual(['through vpce-0123456789abcdef0']);
  });

  it('a policy that allows everyone only under a condition it cannot evaluate stays open, and says so', () => {
    const s = fixture();
    rest(s, 'ord3rs0001').policy = pol({ Effect: 'Allow', Principal: '*', Action: 'execute-api:Invoke', Resource: '*', Condition: { StringEquals: { 'aws:PrincipalOrgID': 'o-abc123' } } });
    const f = one(s, 'ord3rs0001')!;
    expect(f.severity).toBe('high'); expect(f.caveats.join(' ')).toMatch(/aws:PrincipalOrgID/);
  });

  it('a REST API with a policy that allows no one but IAM callers keeps its open routes shut', () => {
    const s = fixture();
    rest(s, 'ord3rs0001').policy = pol({ Effect: 'Allow', Principal: { AWS: 'arn:aws:iam::111122223333:root' }, Action: 'execute-api:Invoke', Resource: '*' });
    expect(one(s, 'ord3rs0001')!.severity).toBe('info');
  });

  it('a function URL whose policy was not collected is counted as open, with a caveat', () => {
    const s = fixture();
    delete s.lambda!.Policies;
    const f = one(s, 'arn:aws:lambda:us-east-1:111122223333:function:old-hook')!;
    expect(f.severity).toBe('medium'); expect(f.caveats.join(' ')).toMatch(/not in the snapshot/);
  });
});

describe('routes and links', () => {
  it('a WebSocket API is decided by $connect: a guarded $connect guards every route', () => {
    const s = fixture();
    s.apigatewayv2!.Apis!.push({ ApiId: 'ws0000001', Name: 'chat', ProtocolType: 'WEBSOCKET', ApiEndpoint: 'wss://ws0000001.execute-api.us-east-1.amazonaws.com',
      Routes: [{ RouteKey: '$connect', AuthorizationType: 'CUSTOM' }, { RouteKey: 'sendmessage', AuthorizationType: 'NONE' }] });
    expect(one(s, 'ws0000001')).toMatchObject({ severity: 'info', open: [] });
    s.apigatewayv2!.Apis!.at(-1)!.Routes![0]!.AuthorizationType = 'NONE';
    expect(one(s, 'ws0000001')!.open).toEqual(['$connect', 'sendmessage']);
  });

  it('an open route through a VPC link v2 is checked against the load balancer’s security groups', () => {
    const s = fixture();
    const api = s.apigatewayv2!.Apis!.find((a) => a.ApiId === 'adm1n00001')!;
    api.Routes![0]!.AuthorizationType = 'NONE';
    let f = one(s, 'adm1n00001')!;
    expect(f.severity).toBe('high');
    expect(f.reaches.map((r) => `${r.loadBalancerName}:${r.listenerPort} ${r.targets!.map((t) => t.targetId + ':' + t.verdict).join()}`)).toEqual(['admin-alb:443 i-admin:reachable']);
    expect(f.reaches[0]!.notes).toEqual([]);
    // the ALB's group stops admitting the link's group
    s.ec2!.SecurityGroupRules!.find((r) => r.SecurityGroupRuleId === 'sgr-alb-443')!.ReferencedGroupInfo = { GroupId: 'sg-orders' };
    f = one(s, 'adm1n00001')!;
    expect(f.reaches[0]!.notes.join(' ')).toMatch(/do not admit the VPC link/);
  });

  it('a VPC link named by a stage variable, or missing from the snapshot, is reported rather than guessed', () => {
    const s = fixture();
    const m = rest(s, 'ord3rs0001').Resources![0]!.resourceMethods!.GET!.methodIntegration!;
    m.connectionId = '${stageVariables.link}';
    expect(one(s, 'ord3rs0001')!.reaches[0]!.notes.join(' ')).toMatch(/stage variable/);
    m.connectionId = 'gone00001';
    expect(one(s, 'ord3rs0001')!.reaches[0]!.notes.join(' ')).toMatch(/not in the snapshot/);
  });

  it('the targets behind a VPC link are evaluated: a target its group refuses is blocked, and the route drops to medium', () => {
    const s = fixture();
    s.ec2!.SecurityGroupRules!.find((r) => r.SecurityGroupRuleId === 'sgr-orders-8080')!.CidrIpv4 = '10.1.200.0/24';
    const f = one(s, 'ord3rs0001')!;
    expect(f.reaches[0]!.targets!.map((t) => t.verdict)).toEqual(['blocked']);
    expect(f.severity).toBe('medium');
  });
});

describe('the report', () => {
  it('rides along in the exposure report, and only when the snapshot has managed endpoints', () => {
    const r = analyzeExposure(normalize(fixture()));
    expect(r.endpoints!.length).toBe(9); expect(r.stats.endpointsAnalysed).toBe(10);
    const plain = fixture(); delete plain.apigateway; delete plain.apigatewayv2; delete plain.lambda;
    const r2 = analyzeExposure(normalize(plain));
    expect(r2.endpoints).toBeUndefined(); expect(r2.stats.endpointsAnalysed).toBeUndefined();
  });

  it('refuses malformed managed-endpoint data', () => {
    const s = fixture() as unknown as { apigateway: { RestApis: { id: string }[] } };
    s.apigateway.RestApis[0]!.id = 'BAD ID';
    expect(() => normalize(s)).toThrow(SnapshotError);
    const t = fixture() as unknown as { lambda: { Policies: unknown } };
    t.lambda.Policies = { x: 5 };
    expect(() => normalize(t)).toThrow(SnapshotError);
  });

  it('drift names a route that lost its authorization and a policy that was dropped', () => {
    const a = fixture(), b = fixture();
    rest(b, 'ord3rs0001').Resources![0]!.resourceMethods!.POST!.authorizationType = 'NONE';
    delete rest(b, 'p4rtner001').policy;
    const c = diffSnapshots(normalize(a), normalize(b)).config.map((x) => `${x.kind} ${x.id}: ${x.before} => ${x.after}`);
    expect(c).toContain('API route orders-api POST /orders: iam → VPC link vl1ord => no authorization → VPC link vl1ord');
    expect(c.some((x) => /^API access partner-feed: .*policy: Allow everyone.* => .*no resource policy$/.test(x))).toBe(true);
  });
});
