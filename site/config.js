// Public client configuration only. Launch approvals, inventory, prices, and
// checkout availability are controlled by the server and cannot be enabled here.
window.SNUS_CONFIG = {
  apiBase: "/api/v1",
  // Set to the same public mailbox as SUPPORT_EMAIL before launch so billing
  // help remains visible even when the storefront API is unavailable.
  supportEmail: ""
};
