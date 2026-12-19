// =====================================================================================================================
// the value of a claim of a token. The path is the name of the claim, which may be a long name that has dots in it,
// such as https://example.com/roles; when there is no claim by that name, it is names of claims inside claims,
// separated by dots.
export function lookupClaim(claims: Record<string, unknown>, claimPath: string): unknown {
    let result: unknown = claims[claimPath];

    if (result === undefined && claimPath.includes(".")) {
        let currentValue: unknown = claims;
        const pathParts: string[] = claimPath.split(".");

        for (const part of pathParts) {
            const isObjectWithPart: boolean = typeof currentValue === "object"
                && currentValue !== null
                && part in currentValue;

            if (isObjectWithPart) {
                currentValue = (currentValue as Record<string, unknown>)[part];
            }
            else {
                currentValue = undefined;
            }
        }

        result = currentValue;
    }

    return result;
}

// =====================================================================================================================
// a claim as text, undefined when it is not a piece of text that has something in it
export function claimText(claims: Record<string, unknown>, claimPath: string): string | undefined {
    let result: string | undefined = undefined;
    const value: unknown = lookupClaim(claims, claimPath);

    if (typeof value === "string" && value.trim() !== "") {
        result = value.trim();
    }

    return result;
}

// =====================================================================================================================
// a claim as a list of names, such as the groups of a person: a list of text, or a single piece of text, which is the
// one name, and nothing at all for anything else
export function claimList(claims: Record<string, unknown>, claimPath: string): string[] {
    let result: string[] = [];
    const value: unknown = lookupClaim(claims, claimPath);

    if (Array.isArray(value)) {
        result = value.filter((item): item is string => typeof item === "string");
    }
    else if (typeof value === "string" && value.trim() !== "") {
        result = [value.trim()];
    }

    return result;
}
