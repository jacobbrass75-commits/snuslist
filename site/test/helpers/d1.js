import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

export function createMigratedD1(options = {}) {
  const native = new DatabaseSync(":memory:");
  native.exec("PRAGMA foreign_keys=ON");
  const migrations = applyD1Migrations(native, options);
  return { db: new D1Database(native), native, migrations };
}

export function applyD1Migrations(native, { after = "", through = "\uffff" } = {}) {
  const directory = join(import.meta.dirname, "..", "..", "drizzle");
  const migrations = readdirSync(directory)
    .filter((name) => /^\d{4}_.+\.sql$/.test(name) && name > after && name <= through)
    .sort();
  for (const migration of migrations) {
    const sql = readFileSync(join(directory, migration), "utf8").replaceAll("--> statement-breakpoint", "");
    native.exec("BEGIN IMMEDIATE");
    try {
      native.exec(sql);
      native.exec("COMMIT");
    } catch (error) {
      native.exec("ROLLBACK");
      throw error;
    }
  }
  return migrations;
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
