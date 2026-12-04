import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { D1DatabaseLike, D1PreparedStatementLike } from "../types.js";

/**
 * Real in-memory SQLite adapter matching Cloudflare D1's prepared statement API.
 * Executes the actual production SQL migrations in `migrations/` during tests.
 */
export function createTestD1Database(): D1DatabaseLike {
  const db = new DatabaseSync(":memory:");
  db.exec("PRAGMA foreign_keys = ON;");

  const m1 = readFileSync(resolve(process.cwd(), "migrations/0001_initial_auth_schema.sql"), "utf8");
  const m2 = readFileSync(resolve(process.cwd(), "migrations/0002_seed_courses_and_clients.sql"), "utf8");
  const m3 = readFileSync(resolve(process.cwd(), "migrations/0003_soc_tier_courses.sql"), "utf8");
  db.exec(m1);
  db.exec(m2);
  db.exec(m3);

  return {
    prepare(query: string): D1PreparedStatementLike {
      const bound: unknown[] = [];
      const stmt: D1PreparedStatementLike = {
        bind(...values: unknown[]) {
          bound.push(...values);
          return stmt;
        },
        async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
          const prepared = db.prepare(query);
          const row = prepared.get(...(bound as never[])) as Record<string, unknown> | undefined;
          if (!row) return null;
          if (colName) return (row[colName] as T) ?? null;
          return row as T;
        },
        async all<T = Record<string, unknown>>(): Promise<{ results: T[] }> {
          const prepared = db.prepare(query);
          const rows = prepared.all(...(bound as never[])) as T[];
          return { results: rows };
        },
        async run(): Promise<{ success: boolean; meta?: Record<string, unknown> }> {
          const prepared = db.prepare(query);
          const result = prepared.run(...(bound as never[]));
          return { success: true, meta: { changes: result.changes } };
        },
      };
      return stmt;
    },
  };
}
