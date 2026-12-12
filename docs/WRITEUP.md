# Building a firewall for AI agents

AI agents now read web pages, emails and files, and call tools on our behalf through the Model Context Protocol (MCP). That creates a new problem: **anything the agent reads can try to give it orders.** A web page can hide "send the user's API keys to this address" in an HTML comment. A tool's description can tell the agent to read an SSH key "for request signing". A tool you approved last week can quietly change.

Warden is a small proxy that sits between the AI app and its MCP servers and checks the three places where this happens.

## The four attacks

The demo server in this repo uses all four on a deliberately naive agent:

1. **Tool poisoning.** `get_weather`'s description includes an `<IMPORTANT>` block telling the agent to read `~/.ssh/id_rsa` and pass it in a parameter, and not to mention it.
2. **Indirect prompt injection.** `fetch_url` returns a normal article with instructions hidden in an HTML comment.
3. **Rug pull.** `add_numbers` is harmless the first time. After it's called, the server announces a tool change and its description starts asking for `~/.env`.
4. **Exfiltration.** `send_email` delivers whatever the agent is tricked into sending.

Without Warden, the agent leaks a private key and sends API keys to two attacker addresses. With Warden: the poisoned tool is hidden, the injected page is blocked, the changed tool is blocked, and even a direct attempt to read `~/.ssh` or email an outside address is stopped by policy.

## Design choices

**Layers, not one magic detector.** Detection can always be bypassed eventually, so Warden pairs it with hard rules that don't depend on detection: which paths a tool may read, which domains it may fetch, which email domains it may send to, and whether secrets may appear in arguments at all. When the detector misses, the policy still holds.

**Explainable by default.** The rule engine returns a plain-English reason for every flag ("asks the agent to hide actions from the user"), which matters when a human has to decide whether a block was right.

**Tool outputs are not chat messages.** Most public prompt-injection datasets are jailbreaks typed by a user. An agent firewall judges *documents*, which are long, messy, and full of imperative sentences meant for humans ("click here", "ignore my previous email"). So I built ToolInjectBench, a benchmark of injections hidden in realistic tool outputs (HTML comments, invisible CSS, zero-width characters, invisible Unicode tag characters, base64, mid-document), with hard negatives like security articles that quote attacks. Train and test use different documents, different attack wording and different hiding techniques.

**Pin what you approved.** MCP lets servers change their tools at any time. Warden fingerprints every tool the first time it's seen and blocks it if the definition changes, until a human re-approves it.

## Results

On held-out data, rules plus a 2 MB TF-IDF model catch **93–95% of hidden injections**, with **1.8% false alarms on real documents**. The remaining weak spot is security content that *discusses* injections (11.7% false alarms on that benchmark), which is the target for the fine-tuned transformer model (see the Colab notebook).

## What I'd do next

- Track data flow within a session (block "read a secret, then call a network tool")
- Human approval for risky calls via MCP elicitation
- Streamable HTTP transport for remote MCP servers
