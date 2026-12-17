import * as childProcess from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";

const PACKRAT_ORIGIN = (process.env.PACKRAT_URL ?? "https://packrat.quantelligent.ai").replace(/\/+$/, "");
const REPO_ROOT = process.cwd();
const PACKAGE_DIRS = ["barnowl-auth", "barnowl-http", "barnowl-rbac"];

if (process.env.GITHUB_ACTIONS !== "true") {
    console.error("Refusing to publish locally: only official GitHub Actions builds may publish to PackRat.");
    process.exit(1);
}

const apiKey = (process.env.PACKRAT_API_KEY ?? "").trim();
if (apiKey === "") {
    console.error("::error::PACKRAT_API_KEY secret is required to publish to PackRat.");
    process.exit(1);
}

function gitOutput(args) {
    return childProcess.execFileSync("git", args, { cwd: REPO_ROOT, encoding: "utf8" }).trim();
}

function resolveReleaseVersion() {
    const basePkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "barnowl-auth", "package.json"), "utf8"));
    const baseVersion = basePkg.version;
    const refType = process.env.GITHUB_REF_TYPE ?? "";
    const refName = process.env.GITHUB_REF_NAME ?? "";

    if (refType === "tag" && refName.startsWith("v")) {
        return refName.slice(1);
    }

    const revCount = gitOutput(["rev-list", "--count", "HEAD"]);
    const shortSha = gitOutput(["rev-parse", "--short=7", "HEAD"]);

    return `${baseVersion}-${revCount}-${shortSha}`;
}

function stampWorkspaceVersions(version) {
    for (const dir of PACKAGE_DIRS) {
        const pkgPath = path.join(REPO_ROOT, dir, "package.json");
        const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
        pkg.version = version;
        fs.writeFileSync(pkgPath, `${JSON.stringify(pkg, null, 2)}\n`, "utf8");
    }
}

async function packratJson(method, urlPath, body) {
    const response = await fetch(`${PACKRAT_ORIGIN}${urlPath}`, {
        method,
        headers: {
            "Authorization": `Bearer ${apiKey}`,
            "Accept": "application/json",
            ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    const text = await response.text();
    const parsed = text !== "" ? JSON.parse(text) : null;

    if (!response.ok) {
        throw new Error(`PackRat ${method} ${urlPath} failed (HTTP ${response.status}): ${text}`);
    }

    return parsed;
}

async function main() {
    const releaseVersion = resolveReleaseVersion();
    const githubRepoSlug = (process.env.GITHUB_REPOSITORY ?? "").trim();
    const githubSha = (process.env.GITHUB_SHA ?? gitOutput(["rev-parse", "HEAD"])).trim();

    console.log(`Stamping BarnOwl packages as version ${releaseVersion} (commit ${githubSha})`);
    stampWorkspaceVersions(releaseVersion);

    const transaction = await packratJson("POST", "/transactions");
    const transactionId = transaction.id;
    const registryUrl = `${PACKRAT_ORIGIN}/transactions/${transactionId}/npm/main/`;
    const transactionHostPath = registryUrl.replace(/^https?:\/\//, "");
    const mainHostPath = `${PACKRAT_ORIGIN}/npm/main/`.replace(/^https?:\/\//, "");

    console.log(`Opened PackRat transaction ${transactionId}`);

    const projectNpmrcPath = path.join(REPO_ROOT, ".npmrc");
    const originalNpmrc = fs.existsSync(projectNpmrcPath) ? fs.readFileSync(projectNpmrcPath, "utf8") : "";

    try {
        if (githubRepoSlug !== "") {
            await packratJson("PATCH", `/transactions/${transactionId}/metadata`, {
                githubRepo: `https://github.com/${githubRepoSlug}`,
                githubCommit: githubSha,
            });
        }

        fs.writeFileSync(
            projectNpmrcPath,
            [
                `@quantgebra:registry=${registryUrl}`,
                `//${transactionHostPath}:_authToken=${apiKey}`,
                `//${mainHostPath}:_authToken=${apiKey}`,
                "",
            ].join("\n"),
            { mode: 0o600 },
        );

        for (const dir of PACKAGE_DIRS) {
            const pkgName = `@quantgebra/${dir}`;
            console.log(`Staging ${pkgName}@${releaseVersion} into transaction ${transactionId}`);
            childProcess.execFileSync(
                "pnpm",
                ["--filter", pkgName, "publish", "--no-git-checks", "--registry", registryUrl],
                {
                    cwd: REPO_ROOT,
                    stdio: "inherit",
                },
            );
        }

        await packratJson("POST", `/transactions/${transactionId}/commit`);
        console.log(`Committed PackRat transaction ${transactionId} (${releaseVersion})`);
    }
    catch (error) {
        console.error(`Publishing failed; cancelling PackRat transaction ${transactionId}`);
        await packratJson("POST", `/transactions/${transactionId}/cancel`).catch(() => undefined);
        throw error;
    }
    finally {
        fs.writeFileSync(projectNpmrcPath, originalNpmrc, "utf8");
    }
}

main().catch((error) => {
    console.error(`::error::${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
});
