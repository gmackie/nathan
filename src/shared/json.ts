/** Values exchanged over Nathan’s JSON APIs and stored in JSON columns. */
export type JsonValue = string | number | boolean | null | JsonValue[] | JsonObject;

export interface JsonObject {
  [field: string]: JsonValue;
}
