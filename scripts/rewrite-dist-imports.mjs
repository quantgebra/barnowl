import * as fs from "node:fs";
import * as path from "node:path";

// rewrites package-subpath and relative .ts specifiers inside compiled dist/*.js and dist/*.d.ts files to .js so Node
// and consuming TypeScript builds (even without allowImportingTsExtensions) resolve compiled dist entry points cleanly
function rewriteDirectory(directory) {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
        const fullPath = path.join(directory, entry.name);

        if (entry.isDirectory()) {
            rewriteDirectory(fullPath);
        }
        else if (entry.name.endsWith(".js") || entry.name.endsWith(".d.ts")) {
            const original = fs.readFileSync(fullPath, "utf8");
            const updated = original
                .replace(/(@quantgebra\/barnowl-[a-z-]+\/[^"'\s]+)\.ts(["'])/g, "$1.js$2")
                .replace(/((?:from|import)\s*\(?["']\.\.?\/[^"'\s]+)\.ts(["'])/g, "$1.js$2");

            if (updated !== original) {
                fs.writeFileSync(fullPath, updated, "utf8");
            }
        }
    }
}

const targetDirectory = path.resolve(process.argv[2] ?? "dist");
rewriteDirectory(targetDirectory);
