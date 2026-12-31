const SHA_PATTERN = /^[0-9a-f]{40}$/i;

export function parseBuildVersion(value) {
  if (!value || typeof value !== "object") return null;

  const { displayVersion, fullSha, githubCommitUrl } = value;
  if (typeof displayVersion !== "string" || !SHA_PATTERN.test(fullSha) || typeof githubCommitUrl !== "string") return null;
  if (!displayVersion.includes(fullSha.slice(0, 7))) return null;

  try {
    const url = new URL(githubCommitUrl);
    const pathParts = url.pathname.split("/").filter(Boolean);
    if (url.protocol !== "https:" || url.hostname !== "github.com") return null;
    if (pathParts.length !== 4 || pathParts[2] !== "commit" || pathParts[3].toLowerCase() !== fullSha.toLowerCase()) return null;
  } catch {
    return null;
  }

  return { displayVersion, fullSha, githubCommitUrl };
}

export async function loadBuildVersion(pageUrl, fetcher = fetch) {
  try {
    const response = await fetcher(new URL("./version.json", pageUrl), { cache: "no-store" });
    if (!response.ok) return null;
    return parseBuildVersion(await response.json());
  } catch {
    return null;
  }
}

// The generator's connect-src 'none' permits no fetches. Its build metadata
// ships as a local module so a missing version never blocks password generation.
export async function loadStaticBuildVersion() {
  try {
    const { default: version } = await import("./version-data.js");
    return parseBuildVersion(version);
  } catch {
    return null;
  }
}

function keepFooterOpenOnDesktop(footer) {
  const compact = window.matchMedia("(max-width: 900px)");
  const sync = () => { footer.open = !compact.matches; };
  sync();
  footer.querySelector("summary")?.addEventListener("click", (event) => {
    event.preventDefault();
    if (compact.matches) footer.open = !footer.open;
  });
  if (typeof compact.addEventListener === "function") compact.addEventListener("change", sync);
  else compact.addListener?.(sync);
}

export async function initializeVersionFooter(versionPromise) {
  const footer = document.querySelector("#app-footer-disclosure");
  if (!footer) return;
  if (!footer.closest("[data-collapsible]")) keepFooterOpenOnDesktop(footer);

  const versionElement = footer.querySelector("#app-version");
  const version = await versionPromise;
  if (!versionElement || !version) return;

  const label = document.createTextNode("Version: ");
  const link = document.createElement("a");
  link.href = version.githubCommitUrl;
  link.textContent = version.displayVersion;
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  link.title = version.fullSha;
  link.addEventListener("click", (event) => event.stopPropagation());
  versionElement.replaceChildren(label, link);
}
