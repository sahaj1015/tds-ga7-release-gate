const SHA40 = /^[0-9a-f]{40}$/;
const CODE_ORDER = [
  "EXCESS_PERMISSION","UNSAFE_PR_TRIGGER","TESTS_INCOMPLETE","MUTABLE_ACTION",
  "SINGLE_STAGE_IMAGE","ROOT_RUNTIME","SECRET_IN_LAYER","CRITICAL_CVE",
  "UNPINNED_IMAGE","INVALID_PRODUCTION_REF","APPROVAL_REQUIRED"
];

function normKey(k) {
  const s = String(k).toLowerCase().replace(/[_\s]/g, "-");
  if (s === "idtoken" || s === "id-token") return "id-token";
  return s;
}

export function evaluate(body) {
  const v = new Set();
  const b = (body && typeof body === "object") ? body : {};
  const wf = (b.workflow && typeof b.workflow === "object") ? b.workflow : {};
  const img = (b.image && typeof b.image === "object") ? b.image : {};

  const target = String(b.target ?? "").toLowerCase();
  const event = String(b.event ?? "").toLowerCase();
  const ref = String(b.ref ?? "");
  const trigger = String(wf.trigger ?? "").toLowerCase();

  const rawPerms = (wf.permissions && typeof wf.permissions === "object") ? wf.permissions : {};
  const perms = {};
  for (const [k, val] of Object.entries(rawPerms)) perms[normKey(k)] = String(val).toLowerCase();
  const REQUIRED = { "contents": "read", "packages": "write", "id-token": "none" };
  let permBad = false;
  for (const k of Object.keys(perms)) if (!(k in REQUIRED)) permBad = true;
  for (const [k, want] of Object.entries(REQUIRED)) {
    const got = (k in perms) ? perms[k] : "none";
    if (got !== want) permBad = true;
  }
  if (permBad) v.add("EXCESS_PERMISSION");

  if (trigger === "pull_request_target") v.add("UNSAFE_PR_TRIGGER");

  if (wf.testsPassed !== true || wf.matrixComplete !== true || wf.failFast !== false) {
    v.add("TESTS_INCOMPLETE");
  }

  const actions = Array.isArray(wf.actions) ? wf.actions : [];
  for (const a of actions) {
    const owner = String(a?.owner ?? "").toLowerCase();
    const aref = String(a?.ref ?? "");
    if (owner === "actions") continue;
    if (!SHA40.test(aref)) { v.add("MUTABLE_ACTION"); break; }
  }

  if (img.multiStage !== true) v.add("SINGLE_STAGE_IMAGE");
  if (img.runsAsRoot === true) v.add("ROOT_RUNTIME");
  const secretMode = String(img.secretMode ?? "none").toLowerCase();
  if (secretMode !== "none" && secretMode !== "buildkit") v.add("SECRET_IN_LAYER");
  if (Number(img.criticalVulnerabilities ?? 0) > 0) v.add("CRITICAL_CVE");
  if (img.digestPinned !== true) v.add("UNPINNED_IMAGE");

  if (target === "production") {
    if (event !== "push" || ref !== "refs/heads/main") v.add("INVALID_PRODUCTION_REF");
    if (wf.environmentApproval !== true) v.add("APPROVAL_REQUIRED");
  }

  const violations = CODE_ORDER.filter((c) => v.has(c));
  return { decision: violations.length === 0 ? "promote" : "block", violations };
}
