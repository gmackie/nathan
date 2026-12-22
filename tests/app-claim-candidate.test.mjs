import test from "node:test";
import assert from "node:assert/strict";
import { candidateAccess, NO_SUBJECT } from "../src/shared/app-claim.mjs";
import { isSubjectId } from "../src/shared/policy.mjs";

// Review LOW 2 on the app re-import: an address with no account reads the same access as one whose
// account doesn't use the app, so the D1 work (and its timing) doesn't reveal which.
test("candidateAccess reads access once either way and is related only for a real candidate", async () => {
  const calls = [];

  const read = related => async subject => {
    calls.push(subject);

    return { related };
  };

  const unknown = await candidateAccess(null, read(true));
  const unrelated = await candidateAccess("someone", read(false));
  const relatedUser = await candidateAccess("member", read(true));

  assert.deepEqual(calls, [NO_SUBJECT, "someone", "member"], "one read per lookup, with or without an account");
  assert.equal(unknown.related, false, "the placeholder is never related, even for an app open to anyone");
  assert.equal(unrelated.related, false);
  assert.equal(relatedUser.related, true);
});

test("the placeholder subject can never be a real account", () => {
  assert.equal(isSubjectId(NO_SUBJECT), false);
});
