export const NOTIFICATION_TERMINAL_ACTION = "notification.delivery_terminal";
export const NOTIFICATION_RESOLVED_ACTION = "notification.delivery_resolved";

const QUEUE_TABLES = Object.freeze({
  commerce: "commerce_outbox",
  waitlist: "waitlist_outbox"
});

export function notificationObjectRef(queue, outboxId) {
  return `${queue}:${outboxId}`;
}

export function notificationIncidentId(queue, outboxId) {
  return `notification:terminal:${notificationObjectRef(queue, outboxId)}`;
}

export function notificationResolutionId(queue, outboxId) {
  return `notification:resolution:${notificationObjectRef(queue, outboxId)}`;
}

export function terminalNotificationIncidentStatement(db, {
  queue,
  outboxId,
  kind,
  attempts,
  errorCode,
  queuedAt,
  terminalAt
}) {
  const table = queueTable(queue);
  const objectRef = notificationObjectRef(queue, outboxId);
  return db.prepare(`
    INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
    SELECT ?, 'system:notification-delivery', ?, 'notification', ?, ?, ?
    WHERE EXISTS (SELECT 1 FROM ${table} WHERE id = ? AND status = 'failed')
    ON CONFLICT(id) DO NOTHING
  `).bind(
    notificationIncidentId(queue, outboxId),
    NOTIFICATION_TERMINAL_ACTION,
    objectRef,
    JSON.stringify({
      queue,
      kind: String(kind || "unknown").slice(0, 100),
      outboxRef: outboxId,
      errorCode: String(errorCode || "notification_delivery_error").slice(0, 100),
      attempts: Math.max(0, Number(attempts || 0)),
      queuedAt: Number(queuedAt || terminalAt),
      terminalAt: Number(terminalAt)
    }),
    terminalAt,
    outboxId
  );
}

export function providerAcceptedResolutionStatement(db, { queue, outboxId, kind, resolvedAt }) {
  const table = queueTable(queue);
  const objectRef = notificationObjectRef(queue, outboxId);
  return db.prepare(`
    INSERT INTO audit_events (id, actor_ref, action, object_type, object_ref, metadata_json, occurred_at)
    SELECT ?, 'system:notification-delivery', ?, 'notification', ?, ?, ?
    WHERE EXISTS (SELECT 1 FROM ${table} WHERE id = ? AND status = 'sent')
      AND EXISTS (SELECT 1 FROM audit_events WHERE id = ? AND action = ?)
    ON CONFLICT(id) DO NOTHING
  `).bind(
    notificationResolutionId(queue, outboxId),
    NOTIFICATION_RESOLVED_ACTION,
    objectRef,
    JSON.stringify({
      incidentId: notificationIncidentId(queue, outboxId),
      queue,
      kind: String(kind || "unknown").slice(0, 100),
      outboxRef: outboxId,
      resolution: "provider_accepted",
      resolvedAt: Number(resolvedAt)
    }),
    resolvedAt,
    outboxId,
    notificationIncidentId(queue, outboxId),
    NOTIFICATION_TERMINAL_ACTION
  );
}

function queueTable(queue) {
  const table = QUEUE_TABLES[queue];
  if (!table) throw new Error("invalid_notification_queue");
  return table;
}
