import { toUnicodeHost } from "./idna.mjs";
import suffixRules from "./vendor/public-suffix-list/rules.mjs";

const publicSuffixes = new Set(suffixRules.split("\n"));
const brands = {
    amazon: ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.fr", "amazon.ca", "amazon.in", "amazon.co.jp",
        "amazon.com.au", "amazonaws.com"],
    apple: ["apple.com", "icloud.com"],
    github: ["github.com", "githubusercontent.com"],
    google: ["google.com", "google.co.uk", "google.de", "google.fr", "google.ca", "google.co.in",
        "google.co.jp", "google.com.au", "googleapis.com", "googleusercontent.com", "gmail.com"],
    microsoft: ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "office365.com", "outlook.com"],
    paypal: ["paypal.com", "paypalobjects.com"],
};
const confusables = new Map([
    ["0", "o"], ["1", "l"], ["3", "e"], ["5", "s"],
    ["а", "a"], ["е", "e"], ["і", "i"], ["ӏ", "l"], ["о", "o"], ["р", "p"], ["с", "c"], ["ѕ", "s"],
    ["х", "x"], ["у", "y"], ["м", "m"], ["α", "a"], ["ε", "e"], ["ι", "i"], ["ο", "o"], ["ρ", "p"],
]);

export function registrableDomain(host) {
    const labels = host.split(".");
    let suffixLength = 1;
    for (let index = 0; index < labels.length; index++) {
        const suffix = labels.slice(index).join(".");
        const length = labels.length - index;
        if (publicSuffixes.has("!" + suffix)) return suffix;
        if (publicSuffixes.has(suffix) || (index > 0 && publicSuffixes.has("*." + suffix))) {
            suffixLength = Math.max(suffixLength, length + Number(index > 0 && publicSuffixes.has("*." + suffix)));
        }
    }
    return labels.length > suffixLength ? labels.slice(-suffixLength - 1).join(".") : null;
}

function oneEdit(candidate, brand) {
    if (candidate === brand || Math.abs(candidate.length - brand.length) > 1) return false;
    const index = [...candidate].findIndex((char, offset) => char !== brand[offset]);
    const first = index === -1 ? candidate.length : index;
    const left = candidate.slice(first);
    const right = brand.slice(first);
    if (candidate.length > brand.length) return left.slice(1) === right;
    if (candidate.length < brand.length) return left === right.slice(1);
    return left.slice(1) === right.slice(1) ||
        (left[0] === right[1] && left[1] === right[0] && left.slice(2) === right.slice(2));
}

export function brandFinding(host, domain, hasAuthWords) {
    if (!domain) return null;
    const labels = toUnicodeHost(host).toLowerCase().split(".");
    const subdomains = labels.slice(0, labels.length - domain.split(".").length);
    const registeredLabel = toUnicodeHost(domain).toLowerCase().split(".")[0];
    const tokens = [...subdomains, registeredLabel].flatMap(label => label.split("-"));
    const skeleton = [...registeredLabel].map(char => confusables.get(char) ?? char).join("");

    for (const [brand, knownDomains] of Object.entries(brands)) {
        if (knownDomains.includes(domain)) continue;
        if (knownDomains.some(known => (host + ".").includes("." + known + ".") || host.startsWith(known + "."))) {
            return { id: "brand_domain_mismatch", points: 32,
                description: "A known " + brand + " domain appears inside a different destination hostname." };
        }
        if (tokens.includes(brand) && hasAuthWords) {
            return { id: "brand_domain_mismatch", points: 24,
                description: "The hostname uses the " + brand + " name in an account-related URL on a different registrable domain." };
        }
        if ((skeleton === brand && registeredLabel !== brand) ||
            (hasAuthWords && /^[a-z]+$/.test(registeredLabel) && oneEdit(registeredLabel, brand))) {
            return { id: "brand_lookalike", points: 26,
                description: "The registrable domain resembles " + brand + " through a spelling change or lookalike characters." };
        }
    }
    return null;
}
