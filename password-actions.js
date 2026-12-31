export function isAppleDevice({ userAgentData, platform, userAgent = "" }) {
  if (userAgentData?.platform) return /^(macOS|iOS|iPadOS)$/i.test(userAgentData.platform);
  // Desktop-mode iPads report a Mac platform. AppleWebKit alone also appears on Android.
  if (/\b(Android|Windows|Linux|CrOS)\b/i.test(userAgent)) return false;
  return /^(MacIntel|MacPPC|Mac68K|iPhone|iPad|iPod)$/i.test(platform)
    || /\b(Macintosh|iPhone|iPad|iPod)\b/i.test(userAgent);
}

export function bindPasswordActions(window, getPassword) {
  const $ = selector => window.document.querySelector(selector);
  const copy = $("#copy");
  const apple = $("#apple-passwords");
  const status = $("#status");
  const copyHelp = $("#copy-help");
  const shortcutHelp = $("#shortcut-help");
  let timer;
  let request = 0;

  function resetCopy() {
    request++;
    clearTimeout(timer);
    copy.disabled = !getPassword();
    apple.disabled = apple.hidden || copy.disabled;
    copy.querySelector("span").textContent = "Copy password";
    copyHelp.hidden = shortcutHelp.hidden = true;
    status.textContent = "";
  }

  async function copyPassword(event) {
    const value = getPassword();
    if (!value) return;
    const openPasswords = event.currentTarget === apple;
    resetCopy();
    const pending = request;
    try {
      await window.navigator.clipboard.writeText(value);
    } catch {
      if (pending !== request) return;
      copyHelp.hidden = false;
      status.textContent = copyHelp.textContent;
      return;
    }
    // A new password, another click or leaving the page invalidates a pending copy.
    if (pending !== request) return;
    if (!openPasswords) {
      copy.querySelector("span").textContent = "Copied!";
      status.textContent = "Password copied.";
      timer = setTimeout(resetCopy, 2000);
      return;
    }

    // The shortcut gets only its name. A direct tap can retry if navigation is blocked.
    shortcutHelp.hidden = false;
    status.textContent = shortcutHelp.textContent;
    try {
      window.location.assign($("#shortcut-retry").href);
    } catch { /* The retry link and manual instructions remain available. */ }
  }

  copy.addEventListener("click", copyPassword);
  if (isAppleDevice(window.navigator)) {
    apple.hidden = false;
    $(".result").classList.add("with-apple-passwords");
    apple.addEventListener("click", copyPassword);
  }
  return resetCopy;
}
