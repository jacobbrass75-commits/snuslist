const fragment = new URLSearchParams(window.location.hash.slice(1));
const queryHadCredential = new URLSearchParams(window.location.search).has("token");
const candidates = ["confirm", "unsubscribe"].filter((action) => fragment.has(action));
const action = candidates.length === 1 ? candidates[0] : "";
const token = action ? String(fragment.get(action) || "") : "";

// Replace the current history entry before rendering so capabilities never
// remain in copied URLs, screenshots of the address bar, or browser history.
window.history.replaceState(null, document.title, window.location.pathname);

const panel = document.getElementById("waitlist-action-panel");
const title = document.getElementById("waitlist-action-title");
const copy = document.getElementById("waitlist-action-copy");
const form = document.getElementById("waitlist-action-form");
const tokenInput = document.getElementById("waitlist-action-token");
const submit = document.getElementById("waitlist-action-submit");
const status = document.getElementById("waitlist-action-status");

if (!queryHadCredential && /^(?:[A-Za-z0-9_-]){32,100}$/.test(token)) {
  const confirming = action === "confirm";
  title.textContent = confirming ? "Confirm the Snus List" : "Leave the Snus List";
  copy.textContent = confirming
    ? "Confirm that you want private availability notes from Snus Supply. The club has a hard cap of 100 people, and no purchase is created."
    : "Confirm that you want to stop every Snus Supply marketing update. This takes effect immediately.";
  form.action = confirming ? "/api/v1/waitlist/confirm" : "/api/v1/waitlist/unsubscribe";
  tokenInput.value = token;
  submit.textContent = confirming ? "Confirm email updates" : "Unsubscribe me";
  form.hidden = false;
  panel.focus({ preventScroll: true });
} else {
  title.textContent = "This secure link is unavailable";
  copy.textContent = "Use the latest link from a Snus Supply email. The link may be invalid, expired, or already used.";
  status.textContent = "No list setting was changed.";
  status.hidden = false;
  panel.focus({ preventScroll: true });
}

form.addEventListener("submit", () => {
  submit.disabled = true;
  submit.textContent = action === "confirm" ? "Confirming..." : "Unsubscribing...";
  status.textContent = "Sending the requested list change securely.";
  status.hidden = false;
});

window.addEventListener("pagehide", () => {
  tokenInput.value = "";
});
