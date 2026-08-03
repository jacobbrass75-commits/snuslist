import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

export function createMigratedD1() {
  const native = new DatabaseSync(":memory:");
  const directory = join(import.meta.dirname, "..", "..", "drizzle");
  const migrations = readdirSync(directory).filter((name) => /^\d{4}_.+\.sql$/.test(name)).sort();
  for (const migration of migrations) {
    const sql = readFileSync(join(directory, migration), "utf8").replaceAll("--> statement-breakpoint", "");
    native.exec(sql);
  }
  return { db: new D1Database(native), native, migrations };
}

class D1Database {
  constructor(native) {
    this.native = native;
  }

  prepare(sql) {
    return new D1PreparedStatement(this.native, sql);
  }

  async batch(statements) {
    this.native.exec("BEGIN IMMEDIATE");
    try {
      const results = statements.map((statement) => statement.executeRun());
      this.native.exec("COMMIT");
      return results;
    } catch (error) {
      this.native.exec("ROLLBACK");
      throw error;
    }
  }
}

class D1PreparedStatement {
  constructor(native, sql, values = []) {
    this.native = native;
    this.sql = sql;
    this.values = values;
  }

  bind(...values) {
    return new D1PreparedStatement(this.native, this.sql, values.map(normalizeValue));
  }

  async first(columnName) {
    const row = this.native.prepare(this.sql).get(...this.values);
    if (columnName) return row?.[columnName] ?? null;
    return row || null;
  }

  async all() {
    return { results: this.native.prepare(this.sql).all(...this.values), success: true };
  }

  async run() {
    return this.executeRun();
  }

  executeRun() {
    const result = this.native.prepare(this.sql).run(...this.values);
    return {
      success: true,
      meta: {
        changes: Number(result.changes || 0),
        last_row_id: Number(result.lastInsertRowid || 0)
      }
    };
  }
}

function normalizeValue(value) {
  if (value === undefined) return null;
  if (typeof value === "boolean") return value ? 1 : 0;
  if (typeof value === "bigint") return Number(value);
  return value;
}
