/** Row projections follow the SELECT list at each call site, in statement order. */
export async function queryBatch<Rows extends object[]>(
  db: D1Database, statements: { [K in keyof Rows]: D1PreparedStatement }
) {
  const results = await db.batch(statements);

  if (results.length !== statements.length) throw Error("Incomplete D1 batch");

  // SAFETY: D1 returns one result per statement in order. The mapped tuple enforces
  // the projection count and the length check rejects incomplete adapter responses.
  return results as { [K in keyof Rows]: D1Result<Rows[K]> };
}
