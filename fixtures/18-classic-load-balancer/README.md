# 18: Classic Load Balancer left over from an old deployment

`legacy-web` is an internet-facing Classic Load Balancer (Elastic Load Balancing v1) with nodes in `subnet-pub-a` and `subnet-pub-b`. It has two listeners:
- HTTP 80, forwarded to the registered instances on 8080.
- TCP 22, passing SSH straight through to the instances on 22. Listeners like this are often left behind on old load balancers.

Both instances are in `subnet-app`, which has no internet gateway route and no public IPs.

Security groups:
- `sg-elb` (on the load balancer): inbound 80 and 22 from `0.0.0.0/0`.
- `sg-app` (on `i-app1`): inbound 8080 and 22 from `sg-elb`.
- `sg-app-wrong` (on `i-app2`): inbound 8080 from 10.0.10.0/24, the instances' own subnet. That does not include the load balancer nodes (10.0.1.50 and 10.0.2.50).

`reports` is an internal Classic Load Balancer in the same VPC.

Expected:
- The exposure report lists `legacy-web` on TCP 80 and TCP 22, not its node interfaces separately, not the instances, and not `reports`.
- A Classic Load Balancer forwards from its own nodes and does not keep the client's address, so targets are evaluated from the nodes: `i-app1` is reachable on 8080 and 22, `i-app2` is blocked at its security group.

Docs:
- Security groups for Classic Load Balancers in a VPC: https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/elb-vpc-security-groups.html
- Listeners, front-end and back-end ports: https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/elb-listener-config.html
- Internal Classic Load Balancers: https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/elb-internal-load-balancers.html
