// What the Help dialog says. Plain, and as hedged as the rest of the lab (rule 2): what was measured, what is simulated, what is UNVERIFIED.
export const HELP_SECTIONS = [
  {
    heading: "What this lab is",
    body: "A simulation of Ping's MCP gateway release claims (deck slides 36 to 39, release 2026-11-02): an MCP Aggregate whose own policy caps its members, entitlement-aware discovery, OpenAPI to MCP, backend credential injection with token pass-through, an MCP Catalog, OAuth 2.1 with CIMD, and approval-gated creation. Nothing here calls a real gateway, MCP server, identity provider or network."
  },
  {
    heading: "What was measured, and what was not",
    body: [
      "Every field is tagged: deck claim, console swagger name (schema only), lab reading, lab-invented, or measured (AI-DEMO2 note). The measured notes are from October 2026 on an earlier gateway and are not about this release.",
      "Every product claim is a Ping release claim, UNVERIFIED on our tenant. The page shows the deck claim and the measured note side by side where both exist; the rest is labelled as the lab's own model."
    ]
  },
  {
    heading: "How to use the page",
    body: [
      "Nine tabs in the header: Aggregate, Discovery and policy, OpenAPI to MCP, Credentials and pass-through, Catalog, Authorization (OAuth/CIMD), Creation and hosting, Diagram, Talk track.",
      "In Live mode the page-head shows two selects: 'Call as' (the calling user) and 'Configure as' (the administrator for edits). Each Call or List under a tab ends with a 'What Privilege did' panel — the exact request, the exact answer and each decision the engine evaluated, all marked checked because this lab's own engine computed them.",
      "Under the last action (Live) or the scripted scenario (Mock), 'What each layer logged for this run' shows one run across six layers — every row is simulated; the lab reads no product log. Diagram: movable boxes; Reset in the header restores them."
    ]
  },
  {
    heading: "Mock and Live",
    body: "Mock (default): eight scripted scenarios per vertical generated into tables; read-only, write controls are off and the API answers 409. Live: the same engine acts on your own calls, one engine per workspace and vertical, loopback only with zero outbound network. Three vertical packs (finance, health, retail) change every name. Reset clears this workspace: applications, policies, aggregate, deployments, OAuth state, proposals, audit trail and clock."
  }
];
