# 20: A load balancer behind CloudFront

The ALB from fixture 07 (`web`, in front of `i-app1` and `i-app2` on 8080) is the origin of CloudFront distribution
`E1SHOP` (`d111abcdef8.cloudfront.net`), which has an AWS WAF web ACL. The distribution names the ALB by its DNS name and adds an
`X-Origin-Verify` header to its requests; the ALB's listeners do not check it, so it protects nothing here. (Collectors keep
the header's name only, never its value.)

Security group `sg-alb`:
- 443 from `pl-3b927c52`, AWS's managed `com.amazonaws.global.cloudfront.origin-facing` prefix list. This is what AWS
  recommends: only CloudFront can connect, so every visitor passes through the distribution and its web ACL.
- 8443 from `0.0.0.0/0`, "left open for a partner test", with a second listener forwarding to the same targets. Anyone
  can reach the ALB here without going through CloudFront, skipping the web ACL.

Expected:
- 443 is reported with exactly the prefix list's ranges as sources, still low, and says only CloudFront can connect.
- 8443 stays high (pinhole rates 8443 high on its own) and says it is a CloudFront origin that other internet addresses
  can reach directly, so CloudFront and its web ACL (WAF) can be skipped. A port that would be low on its own is raised
  to medium.
- The targets behind both listeners are the same as in 07: `i-app1` reachable, `i-app2` blocked.

Docs:
- The CloudFront origin-facing managed prefix list: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/LocationsOfEdgeServers.html#managed-prefix-list
- Restricting access to an Application Load Balancer: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/restrict-access-to-load-balancer.html
