<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<!-- The running example's check against a production Data Plane, with each SDK: the credential the
     environment names, the token got and renewed by the SDK for the Data Plane named, and the tenant
     beside the zone. Any failure is a deny. -->

::: code-group

```python [app.py]
from permguard import Action, Client, Credential, Entity, EvaluateRequest

request = EvaluateRequest(
    tenant="platform",
    zone="quickstart",
    ledger="policies",
    subject=Entity(type="User", id="alice"),
    action=Action(name="read"),
    resource=Entity(type="Document", id="budget"),
)
try:
    with Client(
        "grpcs://dp-01.billing.acme.internal:7443",
        resource="permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
        credential=Credential.from_env(),
    ) as pdp:
        permitted = pdp.evaluate(request).decision
except Exception:
    permitted = False  # no answer is a no: fail closed
```

```go [main.go]
import permguard "github.com/permguard/sdk-go"

permitted := false // no answer is a no: fail closed
if credential, err := permguard.CredentialFromEnv(); err == nil {
	pdp, err := permguard.NewClient("grpcs://dp-01.billing.acme.internal:7443",
		permguard.WithResource("permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01"),
		permguard.WithCredential(credential))
	if err == nil {
		defer pdp.Close()
		answer, err := pdp.Evaluate(ctx, &permguard.EvaluateRequest{
			Tenant:   "platform",
			Zone:     "quickstart",
			Ledger:   "policies",
			Subject:  &permguard.Entity{Type: "User", ID: "alice"},
			Action:   &permguard.Action{Name: "read"},
			Resource: &permguard.Entity{Type: "Document", ID: "budget"},
		})
		permitted = err == nil && answer.Decision
	}
}
```

```java [App.java]
import com.permguard.Client;
import com.permguard.Credential;
import com.permguard.Pdp;

var request = Pdp.EvaluateRequest.builder("quickstart", "policies")
        .tenant("platform")
        .subject(new Pdp.Entity("User", "alice"))
        .action(new Pdp.Action("read"))
        .resource(new Pdp.Entity("Document", "budget"))
        .build();
boolean permitted;
try {
    var options = Client.Options.builder()
            .resource("permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01")
            .credential(Credential.fromEnv())
            .build();
    try (var pdp = new Client("grpcs://dp-01.billing.acme.internal:7443", options)) {
        permitted = pdp.evaluate(request).decision();
    }
} catch (RuntimeException e) {
    permitted = false; // no answer is a no: fail closed
}
```

```csharp [Program.cs]
using Permguard;
using PdpAction = Permguard.Action;

bool permitted;
try
{
    await using var pdp = new Client("grpcs://dp-01.billing.acme.internal:7443", new ClientOptions
    {
        Resource = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
        Credential = Credential.FromEnv(),
    });
    var answer = await pdp.EvaluateAsync(new EvaluateRequest("quickstart", "policies")
    {
        Tenant = "platform",
        Subject = new Entity("User", "alice"),
        Action = new PdpAction("read"),
        Resource = new Entity("Document", "budget"),
    });
    permitted = answer.Decision;
}
catch (Exception)
{
    permitted = false; // no answer is a no: fail closed
}
```

```ts [app.ts]
import { Client, Credential } from "@permguard/permguard";

let pdp: Client | undefined;
let permitted: boolean;
try {
  pdp = new Client("grpcs://dp-01.billing.acme.internal:7443", {
    resource: "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
    credential: Credential.fromEnv(),
  });
  const answer = await pdp.evaluate({
    tenant: "platform",
    zone: "quickstart",
    ledger: "policies",
    subject: { type: "User", id: "alice" },
    action: { name: "read" },
    resource: { type: "Document", id: "budget" },
  });
  permitted = answer.decision;
} catch {
  permitted = false; // no answer is a no: fail closed
} finally {
  pdp?.close();
}
```

```rust [main.rs]
use permguard::{Action, Client, ClientOptions, Entity, EvaluateRequest, credential};

let mut request = EvaluateRequest::new("quickstart", "policies");
request.tenant = Some("platform".to_owned());
request.subject = Some(Entity::new("User", "alice"));
request.action = Some(Action::new("read"));
request.resource = Some(Entity::new("Document", "budget"));

// no answer is a no: fail closed
let pdp = credential::from_env().and_then(|credential| {
    Client::with_options(
        "grpcs://dp-01.billing.acme.internal:7443",
        ClientOptions::default()
            .with_resource("permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01")
            .with_credential(credential),
    )
});
let permitted = match pdp {
    Ok(pdp) => pdp.evaluate(&request).await.is_ok_and(|answer| answer.decision),
    Err(_) => false,
};
```

:::
