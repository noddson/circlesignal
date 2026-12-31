import { cpSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

// A query on an entry script isn't inherited by its imports. Give each local
// dependency the same release key, including modules loaded with import().
export function versionAssets(filename, source, sha) {
  const references = filename.endsWith(".html")
    ? /\b(?:src|href)=["'][\w./-]+\.(?:m?js|css)(?=["'])/g
    : /\b(?:from\s+|import\s*(?:\(\s*)?)["']\.\.?\/[\w./-]+\.m?js(?=["'])/g;
  return source.replace(references, match => `${match}?v=${sha}`);
}

export function buildPages(directory, sha) {
  if (!/^[0-9a-f]{40}$/i.test(sha)) throw new Error("Expected a full commit SHA for the Pages build.");
  mkdirSync(directory, { recursive: true });

  for (const name of ["assets", "vendor", "_headers", "version.json", "README.md", "THIRD_PARTY_NOTICES.md"]) {
    cpSync(name, join(directory, name), { recursive: true });
  }
  for (const name of readdirSync(".")) {
    if (!/\.(html|css|js)$/.test(name) || name.endsWith(".test.js")) continue;
    const source = readFileSync(name, "utf8");
    const output = name.endsWith(".css") ? source : versionAssets(name, source, sha);
    writeFileSync(join(directory, name), output);
  }
}
