// Public client configuration only. Launch approvals, inventory, prices, and
// checkout availability are controlled by the server and cannot be enabled here.
window.SNUS_CONFIG = {
  apiBase: "/api/v1",
  // This is shipped to every browser: use only a public, monitored mailbox,
  // never a credential or private operator address. Match SUPPORT_EMAIL before
  // launch so help remains visible even when the storefront API is unavailable.
  supportEmail: ""
};
