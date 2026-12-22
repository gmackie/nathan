import test from "node:test";
import assert from "node:assert/strict";
import { queryBatch } from "../src/auth/query-batch.ts";

test("a batch keeps empty result slots and rejects incomplete adapter responses", async () => {
  const statements = ["empty", "total"];
  const responses = [{ results: [] }, { results: [{ n: 2 }] }];

  const db = { batch: async batch => {
    assert.deepEqual(batch, statements);

    return responses;
  } };

  const [empty, total] = await queryBatch(db, statements);
  assert.deepEqual(empty.results, []);
  assert.equal(total.results[0].n, 2);
  responses.shift();
  await assert.rejects(queryBatch(db, statements), /Incomplete D1 batch/);
});
