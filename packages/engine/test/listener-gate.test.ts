/**
 * What stands between a visitor and the targets of an Application Load Balancer listener: a sign-in action
 * (authenticate-oidc, authenticate-cognito) before the forward, or no forward at all (a redirect to HTTPS, a fixed
 * response). Fixture 07 (an internet-facing ALB on 443 in front of two instances) with those actions added.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { analyzeExposure, diffSnapshots, normalize, SnapshotError } from '../src/index.js';
import type { Snapshot } from '../src/index.js';

const FIX = JSON.parse(readFileSync(new URL('../../../fixtures/07-alb-private-targets/snapshot.json', import.meta.url), 'utf8')) as Snapshot;
const LB = 'arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/web/0123456789abcdef';
const L443 = 'arn:aws:elasticloadbalancing:us-east-1:111122223333:listener/app/web/0123456789abcdef/aaaa';
const TG = 'arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/app/1111';
const OIDC = { Type: 'authenticate-oidc', Order: 1, AuthenticateOidcConfig: { Issuer: 'https://login.example.com/', ClientId: 'web' } };
const FORWARD = { Type: 'forward', Order: 2, TargetGroupArn: TG };
const fixture = () => structuredClone(FIX) as Snapshot & { elbv2: NonNullable<Snapshot['elbv2']> };
const listener443 = (s: Snapshot) => analyzeExposure(normalize(s)).findings.find((f) => f.resourceId === LB && f.listener?.port === 443)!;

describe('a listener that signs visitors in', () => {
  it('is one step less severe when every way in signs in first, and says where', () => {
    const plain = listener443(fixture());
    const s = fixture();
    s.elbv2.Listeners![0]!.DefaultActions = [OIDC, FORWARD] as never;
    const f = listener443(s);
    expect(plain.severity).toBe('low');
    expect(f.severity).toBe('info');
    expect(f.reasons).toContain('every request must pass OIDC sign-in at login.example.com before it reaches a target');
    expect(f.targets!.map((t) => t.targetId)).toEqual(plain.targets!.map((t) => t.targetId)); // the targets behind it are still checked
  });

  it('keeps its severity when a rule forwards without signing in, and counts those rules', () => {
    const s = fixture();
    s.elbv2.Listeners![0]!.DefaultActions = [OIDC, FORWARD] as never;
    s.elbv2.Rules = [
      { RuleArn: `${L443.replace('listener', 'listener-rule')}/r1`, ListenerArn: L443, Actions: [FORWARD] },
      { RuleArn: `${L443.replace('listener', 'listener-rule')}/r2`, ListenerArn: L443, Actions: [{ Type: 'authenticate-cognito', Order: 1, AuthenticateCognitoConfig: { UserPoolArn: 'arn:aws:cognito-idp:us-east-1:111122223333:userpool/us-east-1_Abc' } }, FORWARD] },
      // DescribeRules repeats the default actions as the default rule; it is not a second way in
      { RuleArn: `${L443.replace('listener', 'listener-rule')}/default`, ListenerArn: L443, IsDefault: true, Actions: [OIDC, FORWARD] },
    ] as never;
    const f = listener443(s);
    expect(f.severity).toBe('low');
    expect(f.reasons).toContain('OIDC sign-in at login.example.com on part of the listener, but 1 rule forwards without it');
  });

  it('a Cognito user pool is named by its ID', () => {
    const s = fixture();
    s.elbv2.Listeners![0]!.DefaultActions = [{ Type: 'authenticate-cognito', Order: 1, AuthenticateCognitoConfig: { UserPoolArn: 'arn:aws:cognito-idp:us-east-1:111122223333:userpool/us-east-1_Abc' } }, FORWARD] as never;
    expect(listener443(s).reasons).toContain('every request must pass Cognito sign-in at us-east-1_Abc before it reaches a target');
  });
});

describe('a listener that forwards nothing', () => {
  it('only redirecting (HTTP to HTTPS) is information: no target is reached', () => {
    const s = fixture();
    s.elbv2.Listeners![0]!.DefaultActions = [{ Type: 'redirect', RedirectConfig: { Protocol: 'HTTPS', Port: '443', StatusCode: 'HTTP_301' } }] as never;
    const f = listener443(s);
    expect(f.severity).toBe('info');
    expect(f.reasons).toContain('only redirects (to HTTPS, or elsewhere): no target is reached');
    expect(f.targets).toEqual([]);
  });

  it('a rule that forwards makes it a normal listener again', () => {
    const s = fixture();
    s.elbv2.Listeners![0]!.DefaultActions = [{ Type: 'fixed-response', FixedResponseConfig: { StatusCode: '404' } }] as never;
    s.elbv2.Rules = [{ RuleArn: `${L443.replace('listener', 'listener-rule')}/r1`, ListenerArn: L443, Actions: [FORWARD] }] as never;
    expect(listener443(s).severity).toBe('low');
  });
});

describe('the snapshot and drift', () => {
  it('drift names a listener that lost its sign-in', () => {
    const a = fixture(), b = fixture();
    a.elbv2.Listeners![0]!.DefaultActions = [OIDC, FORWARD] as never;
    const c = diffSnapshots(normalize(a), normalize(b)).config.map((x) => `${x.kind} ${x.id}: ${x.before} => ${x.after}`);
    expect(c).toContain('listener web :443: HTTPS:443, OIDC sign-in at login.example.com => HTTPS:443');
  });

  it('refuses a sign-in action with a malformed user pool ARN', () => {
    const s = fixture();
    s.elbv2.Listeners![0]!.DefaultActions = [{ Type: 'authenticate-cognito', AuthenticateCognitoConfig: { UserPoolArn: 'not an arn' } }, FORWARD] as never;
    expect(() => normalize(s)).toThrow(SnapshotError);
  });
});
