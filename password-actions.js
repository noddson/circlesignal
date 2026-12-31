const APPLE_PASSWORDS_KEY = "circle-signal-launch-apple-passwords";
const OPEN_PASSWORDS_URL = "shortcuts://run-shortcut?name=Open%20Passwords";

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
  let timer;
  let request = 0;

  function resetCopy() {
    request++;
    clearTimeout(timer);
    copy.disabled = !getPassword();
    apple.disabled = apple.hidden || copy.disabled;
    copy.querySelector("span").textContent = "Copy password";
    copyHelp.hidden = true;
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
    status.textContent = "Password copied.";
    if (!openPasswords) {
      copy.querySelector("span").textContent = "Copied!";
      timer = setTimeout(resetCopy, 2000);
      return;
    }

    try {
      window.location.assign(OPEN_PASSWORDS_URL);
    } catch { /* The same button can try again if navigation is blocked. */ }
  }

  copy.addEventListener("click", copyPassword);
  if (isAppleDevice(window.navigator)) {
    const toggle = $("#apple-setup");
    const dialog = $("#apple-setup-dialog");

    function showAppleAction(enabled) {
      toggle.checked = enabled;
      apple.hidden = !enabled;
      $(".result").classList.toggle("with-apple-passwords", enabled);
      resetCopy();
    }

    function savePreference(enabled) {
      showAppleAction(enabled);
      try {
        if (enabled) window.localStorage.setItem(APPLE_PASSWORDS_KEY, "true");
        else window.localStorage.removeItem(APPLE_PASSWORDS_KEY);
      } catch { /* Keep the choice in this tab if storage is blocked. */ }
    }

    let remembered = false;
    try { remembered = window.localStorage.getItem(APPLE_PASSWORDS_KEY) === "true"; }
    catch { /* Default to off. */ }
    showAppleAction(remembered);
    $("#apple-setup-row").hidden = false;
    toggle.addEventListener("change", () => {
      if (toggle.checked) dialog.showModal();
      else savePreference(false);
    });
    dialog.addEventListener("cancel", () => { toggle.checked = false; });
    $("#apple-setup-confirm").addEventListener("click", () => {
      dialog.close();
      savePreference(true);
    });
    apple.addEventListener("click", copyPassword);
  }
  return resetCopy;
}
