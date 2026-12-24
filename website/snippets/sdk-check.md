<!-- Copyright (c) 2022 Nitro Agility S.r.l. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<!-- The running example's check, asked of the PDP from application code with each SDK, over TLS under the
     development all-in-one's local authority: any failure is a deny. -->

::: code-group

```python [app.py]
from permguard import Action, Client, Entity, EvaluateRequest

request = EvaluateRequest(
    zone="quickstart",
    ledger="policies",
    subject=Entity(type="User", id="alice"),
    action=Action(name="read"),
    resource=Entity(type="Document", id="budget"),
)
try:
    with Client("grpcs://localhost:7443", ca_file="/tmp/permguard-tls/ca.pem") as pdp:
        permitted = pdp.evaluate(request).decision
except Exception:
    permitted = False  # no answer is a no: fail closed
```

```go [main.go]
import permguard "github.com/permguard/sdk-go"

permitted := false // no answer is a no: fail closed
pdp, err := permguard.NewClient("grpcs://localhost:7443",
	permguard.WithCAFile("/tmp/permguard-tls/ca.pem"))
if err == nil {
	defer pdp.Close()
	answer, err := pdp.Evaluate(ctx, &permguard.EvaluateRequest{
		Zone:     "quickstart",
		Ledger:   "policies",
		Subject:  &permguard.Entity{Type: "User", ID: "alice"},
		Action:   &permguard.Action{Name: "read"},
		Resource: &permguard.Entity{Type: "Document", ID: "budget"},
	})
	permitted = err == nil && answer.Decision
}
```

```java [App.java]
import com.permguard.Client;
import com.permguard.Pdp;
import java.nio.file.Path;

var request = Pdp.EvaluateRequest.builder("quickstart", "policies")
        .subject(new Pdp.Entity("User", "alice"))
        .action(new Pdp.Action("read"))
        .resource(new Pdp.Entity("Document", "budget"))
        .build();
boolean permitted;
var options = Client.Options.builder()
        .caFile(Path.of("/tmp/permguard-tls/ca.pem"))
        .build();
try (var pdp = new Client("grpcs://localhost:7443", options)) {
    permitted = pdp.evaluate(request).decision();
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
    await using var pdp = new Client("grpcs://localhost:7443", new ClientOptions
    {
        CaFile = "/tmp/permguard-tls/ca.pem",
    });
    var answer = await pdp.EvaluateAsync(new EvaluateRequest("quickstart", "policies")
    {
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
import { Client } from "@permguard/permguard";

const pdp = new Client("grpcs://localhost:7443", { caFile: "/tmp/permguard-tls/ca.pem" });
let permitted: boolean;
try {
  const answer = await pdp.evaluate({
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
  pdp.close();
}
```

```rust [main.rs]
use permguard::{Action, Client, ClientOptions, Entity, EvaluateRequest};

let mut request = EvaluateRequest::new("quickstart", "policies");
request.subject = Some(Entity::new("User", "alice"));
request.action = Some(Action::new("read"));
request.resource = Some(Entity::new("Document", "budget"));

// no answer is a no: fail closed
let pdp = Client::with_options(
    "grpcs://localhost:7443",
    ClientOptions::default().with_ca_file("/tmp/permguard-tls/ca.pem"),
);
let permitted = match pdp {
    Ok(pdp) => pdp.evaluate(&request).await.is_ok_and(|answer| answer.decision),
    Err(_) => false,
};
```

:::
