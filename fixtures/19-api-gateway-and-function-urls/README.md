# 19 — API Gateway and Lambda function URLs

Doors into the account that no security group or network ACL guards. The internet reaches them through AWS's own front end;
what decides who gets in is each route's authorization, the resource policy, and whether the execute-api address is on.

| Endpoint | What it is | Expected |
|---|---|---|
| `orders-api` (REST) | `GET /orders` has no authorization and goes through VPC link `vl1ord` to the internal NLB `orders-nlb` on 8080, then to `i-orders` | **high**: an open route into the VPC; the instance is reachable |
| `report-export` (function URL) | AuthType `NONE`, a policy that lets everyone call it (both actions), the function runs in `vpc-app` with all outbound traffic allowed, CORS `*` | **high** |
| `admin-api` (HTTP) | `GET /status` is open but goes to a function; the VPC link route needs a JWT | **medium** |
| `thumbs` (function URL) | the policy allows `lambda:InvokeFunctionUrl` to everyone but not `lambda:InvokeFunction` | **medium**, with a caveat: Lambda now requires both for public calls |
| `billing-api` (REST, edge) | `POST /invoice` needs only an API key | **low**: a key names a usage plan, not a caller |
| `partner-feed` (REST) | open, but the resource policy denies every address outside `198.51.100.0/24` (the policy text is escaped the way the API returns it) | **low**, callers `198.51.100.0/24` |
| `legacy-hooks` (HTTP) | open, but `DisableExecuteApiEndpoint` is on | info |
| `old-hook` (function URL) | AuthType `NONE`, no policy statement lets the public call it: it answers 403 | info |
| `ops-hook` (function URL) | AuthType `AWS_IAM` | info |
| `internal-api` (REST, private) | reached only through an interface endpoint | not reported |

No network interface has a public address, so the network exposure report is empty: every door here is a managed one.

Sources: [Control access to REST APIs](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-control-access-to-api.html),
[resource policies](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-resource-policies.html),
[private integrations](https://docs.aws.amazon.com/apigateway/latest/developerguide/set-up-private-integration.html),
[VPC links V2](https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-vpc-links.html),
[function URL access](https://docs.aws.amazon.com/lambda/latest/dg/urls-auth.html).
