import assert from "node:assert/strict";
import { evaluate } from "./policy.mjs";

const SHA = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678";

const safePreview = () => ({
  target: "preview",
  event: "pull_request",
  ref: "refs/heads/feature/x",
  workflow: {
    trigger: "pull_request",
    permissions: { contents: "read", packages: "write", "id-token": "none" },
    testsPassed: true, matrixComplete: true, failFast: false,
    actions: [
      { owner: "actions", name: "checkout", ref: "v4" },
      { owner: "docker", name: "build-push-action", ref: SHA }
    ]
  },
  image: { multiStage: true, runsAsRoot: false, secretMode: "buildkit", criticalVulnerabilities: 0, digestPinned: true }
});

const safeProd = () => {
  const p = safePreview();
  p.target = "production";
  p.event = "push";
  p.ref = "refs/heads/main";
  p.workflow.trigger = "push";
  p.workflow.environmentApproval = true;
  return p;
};

let passed = 0;
function check(label, payload, expectedDecision, expectedCodes) {
  const out = evaluate(payload);
  assert.equal(out.decision, expectedDecision, `${label}: decision`);
  assert.deepEqual([...out.violations].sort(), [...expectedCodes].sort(), `${label}: violations`);
  passed++;
  console.log(`PASS  ${label} -> ${out.decision} [${out.violations.join(", ")}]`);
}

check("safe preview", safePreview(), "promote", []);
check("safe production", safeProd(), "promote", []);

let t = safePreview(); t.workflow.permissions = { contents: "write", packages: "write", "id-token": "none" };
check("elevated contents", t, "block", ["EXCESS_PERMISSION"]);

t = safePreview(); t.workflow.permissions = { contents: "read", packages: "write", "id-token": "none", issues: "write" };
check("extra scope", t, "block", ["EXCESS_PERMISSION"]);

t = safePreview(); t.workflow.trigger = "pull_request_target";
check("pull_request_target", t, "block", ["UNSAFE_PR_TRIGGER"]);

t = safePreview(); t.workflow.matrixComplete = false;
check("incomplete matrix", t, "block", ["TESTS_INCOMPLETE"]);

t = safePreview(); t.workflow.failFast = true;
check("failFast true", t, "block", ["TESTS_INCOMPLETE"]);

t = safePreview(); t.workflow.actions[1].ref = "v5";
check("third-party tag", t, "block", ["MUTABLE_ACTION"]);

t = safePreview(); t.workflow.actions[1].ref = SHA.toUpperCase();
check("uppercase sha", t, "block", ["MUTABLE_ACTION"]);

t = safePreview(); t.image.multiStage = false;
check("single stage", t, "block", ["SINGLE_STAGE_IMAGE"]);

t = safePreview(); t.image.runsAsRoot = true;
check("root runtime", t, "block", ["ROOT_RUNTIME"]);

t = safePreview(); t.image.secretMode = "arg";
check("secret arg", t, "block", ["SECRET_IN_LAYER"]);

t = safePreview(); t.image.secretMode = "copy";
check("secret copy", t, "block", ["SECRET_IN_LAYER"]);

t = safePreview(); t.image.secretMode = "none";
check("no secret ok", t, "promote", []);

t = safePreview(); t.image.criticalVulnerabilities = 3;
check("critical cve", t, "block", ["CRITICAL_CVE"]);

t = safePreview(); t.image.digestPinned = false;
check("unpinned image", t, "block", ["UNPINNED_IMAGE"]);

t = safeProd(); t.ref = "refs/heads/release";
check("bad prod ref", t, "block", ["INVALID_PRODUCTION_REF"]);

t = safeProd(); t.event = "pull_request"; t.workflow.trigger = "pull_request";
check("prod via PR", t, "block", ["INVALID_PRODUCTION_REF"]);

t = safeProd(); delete t.workflow.environmentApproval;
check("no approval", t, "block", ["APPROVAL_REQUIRED"]);

t = safeProd();
t.ref = "refs/heads/dev";
delete t.workflow.environmentApproval;
t.workflow.permissions = { contents: "read", packages: "write", "id-token": "write" };
t.workflow.testsPassed = false;
t.workflow.actions[1].ref = "main";
t.image = { multiStage: false, runsAsRoot: true, secretMode: "copy", criticalVulnerabilities: 2, digestPinned: false };
check("all failures", t, "block", [
  "EXCESS_PERMISSION","TESTS_INCOMPLETE","MUTABLE_ACTION","SINGLE_STAGE_IMAGE",
  "ROOT_RUNTIME","SECRET_IN_LAYER","CRITICAL_CVE","UNPINNED_IMAGE",
  "INVALID_PRODUCTION_REF","APPROVAL_REQUIRED"
]);

console.log(`\nAll ${passed} release-gate policy tests passed.`);
