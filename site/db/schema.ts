import { sql } from "drizzle-orm";
import { check, index, integer, primaryKey, sqliteTable, text, uniqueIndex, type AnySQLiteColumn } from "drizzle-orm/sqlite-core";

const timestamps = {
  createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
  updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull()
};

export const siteSettings = sqliteTable(
  "site_settings",
  {
    id: integer("id").primaryKey(),
    waitlistCapacity: integer("waitlist_capacity").notNull().default(100),
    waitlistOpen: integer("waitlist_open", { mode: "boolean" }).notNull().default(true),
    commercePaused: integer("commerce_paused", { mode: "boolean" }).notNull().default(true),
    marketingConsentVersion: text("marketing_consent_version").notNull(),
    privacyPolicyVersion: text("privacy_policy_version").notNull(),
    termsVersion: text("terms_version").notNull(),
    subscriptionTermsVersion: text("subscription_terms_version").notNull().default("preview-subscriptions-2026-08-03"),
    ...timestamps
  },
  (table) => [
    check("ck_site_settings_singleton", sql`${table.id} = 1`),
    check("ck_site_settings_capacity", sql`${table.waitlistCapacity} BETWEEN 1 AND 100`)
  ]
);

export const waitlistMembers = sqliteTable(
  "waitlist_members",
  {
    id: text("id").primaryKey(),
    emailLookupHmac: text("email_lookup_hmac").notNull(),
    lookupKeyVersion: integer("lookup_key_version").notNull().default(1),
    piiAadVersion: integer("pii_aad_version").notNull().default(0),
    piiKeyVersion: integer("pii_key_version").notNull(),
    emailCipher: text("email_cipher").notNull(),
    emailIv: text("email_iv").notNull(),
    firstNameCipher: text("first_name_cipher"),
    firstNameIv: text("first_name_iv"),
    postalCode: text("postal_code").notNull(),
    lanesJson: text("lanes_json").notNull().default("[]"),
    cadence: text("cadence").notNull().default("drops"),
    inviteCodeHmac: text("invite_code_hmac"),
    inviteCampaignId: text("invite_campaign_id"),
    inviteIssuedAt: integer("invite_issued_at", { mode: "timestamp_ms" }),
    inviteExpiresAt: integer("invite_expires_at", { mode: "timestamp_ms" }),
    ageAttestedAt: integer("age_attested_at", { mode: "timestamp_ms" }).notNull(),
    consentVersion: text("consent_version").notNull(),
    consentAt: integer("consent_at", { mode: "timestamp_ms" }).notNull(),
    pendingConsentVersion: text("pending_consent_version"),
    pendingConsentAt: integer("pending_consent_at", { mode: "timestamp_ms" }),
    confirmationTokenHash: text("confirmation_token_hash"),
    confirmationExpiresAt: integer("confirmation_expires_at", { mode: "timestamp_ms" }),
    unsubscribeTokenHash: text("unsubscribe_token_hash").notNull(),
    unsubscribeTokenCipher: text("unsubscribe_token_cipher"),
    unsubscribeTokenIv: text("unsubscribe_token_iv"),
    confirmedAt: integer("confirmed_at", { mode: "timestamp_ms" }),
    status: text("status").notNull().default("pending"),
    ...timestamps,
    unsubscribedAt: integer("unsubscribed_at", { mode: "timestamp_ms" }),
    retentionDeleteAt: integer("retention_delete_at", { mode: "timestamp_ms" })
  },
  (table) => [
    uniqueIndex("uq_waitlist_email_hmac").on(table.emailLookupHmac),
    uniqueIndex("uq_waitlist_unsubscribe_token").on(table.unsubscribeTokenHash),
    uniqueIndex("uq_waitlist_invite_code_hmac").on(table.inviteCodeHmac),
    index("idx_waitlist_status_created").on(table.status, table.createdAt),
    index("idx_waitlist_postal_code").on(table.postalCode),
    check("ck_waitlist_postal_code", sql`${table.postalCode} GLOB '803[0-9][0-9]'`),
    check("ck_waitlist_cadence", sql`${table.cadence} IN ('drops', 'monthly')`),
    check("ck_waitlist_status", sql`${table.status} IN ('pending', 'active', 'unsubscribed', 'deleted')`),
    check("ck_waitlist_lanes_json", sql`json_valid(${table.lanesJson})`)
  ]
);

export const waitlistEvents = sqliteTable(
  "waitlist_events",
  {
    id: text("id").primaryKey(),
    memberId: text("member_id").notNull().references(() => waitlistMembers.id, { onDelete: "cascade" }),
    kind: text("kind").notNull(),
    consentVersion: text("consent_version"),
    occurredAt: integer("occurred_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    index("idx_waitlist_events_member").on(table.memberId, table.occurredAt),
    check("ck_waitlist_event_kind", sql`${table.kind} IN ('joined', 'confirmed', 'reconsented', 'unsubscribed', 'deleted')`)
  ]
);

export const waitlistOutbox = sqliteTable(
  "waitlist_outbox",
  {
    id: text("id").primaryKey(),
    memberId: text("member_id").notNull().references(() => waitlistMembers.id, { onDelete: "cascade" }),
    kind: text("kind").notNull(),
    campaignId: text("campaign_id"),
    payloadCipher: text("payload_cipher").notNull(),
    payloadIv: text("payload_iv").notNull(),
    piiKeyVersion: integer("pii_key_version").notNull(),
    status: text("status").notNull().default("pending"),
    attempts: integer("attempts").notNull().default(0),
    nextAttemptAt: integer("next_attempt_at", { mode: "timestamp_ms" }).notNull(),
    lastErrorCode: text("last_error_code"),
    createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
    sentAt: integer("sent_at", { mode: "timestamp_ms" })
  },
  (table) => [
    index("idx_waitlist_outbox_status_attempt").on(table.status, table.nextAttemptAt),
    uniqueIndex("uq_waitlist_outbox_campaign_member").on(table.campaignId, table.memberId),
    check("ck_waitlist_outbox_kind", sql`${table.kind} IN ('confirmation', 'drop_invite')`),
    check("ck_waitlist_outbox_status", sql`${table.status} IN ('pending', 'sending', 'sent', 'failed')`),
    check("ck_waitlist_outbox_attempts", sql`${table.attempts} BETWEEN 0 AND 12`)
  ]
);

export const retailLocations = sqliteTable(
  "retail_locations",
  {
    id: text("id").primaryKey(),
    displayName: text("display_name").notNull(),
    status: text("status").notNull().default("disabled"),
    licenseRef: text("license_ref").notNull(),
    licenseExpiresAt: integer("license_expires_at", { mode: "timestamp_ms" }).notNull(),
    deliveryPermitRef: text("delivery_permit_ref").notNull(),
    deliveryPermitExpiresAt: integer("delivery_permit_expires_at", { mode: "timestamp_ms" }).notNull(),
    ...timestamps
  },
  (table) => [
    index("idx_retail_locations_status_expiry").on(table.status, table.licenseExpiresAt, table.deliveryPermitExpiresAt),
    check("ck_retail_location_status", sql`${table.status} IN ('active', 'disabled')`)
  ]
);

export const retailLocationAuthorityReviews = sqliteTable(
  "retail_location_authority_reviews",
  {
    id: text("id").primaryKey(),
    retailLocationId: text("retail_location_id").notNull().references(() => retailLocations.id, { onDelete: "restrict" }),
    authorityKind: text("authority_kind").notNull(),
    authorityRef: text("authority_ref").notNull(),
    evidenceRef: text("evidence_ref").notNull(),
    reviewerRef: text("reviewer_ref").notNull(),
    reviewedAt: integer("reviewed_at", { mode: "timestamp_ms" }).notNull(),
    validFrom: integer("valid_from", { mode: "timestamp_ms" }).notNull(),
    validThrough: integer("valid_through", { mode: "timestamp_ms" }).notNull(),
    recordedAt: integer("recorded_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    index("idx_location_authority_validity").on(table.retailLocationId, table.authorityKind, table.validFrom, table.validThrough),
    check("ck_location_authority_kind", sql`${table.authorityKind} IN ('retail_license', 'delivery_permit')`),
    check("ck_location_authority_ref", sql`length(trim(${table.authorityRef})) BETWEEN 4 AND 200`),
    check("ck_location_authority_evidence", sql`length(trim(${table.evidenceRef})) BETWEEN 8 AND 200`),
    check("ck_location_authority_reviewer", sql`length(trim(${table.reviewerRef})) BETWEEN 4 AND 100`),
    check("ck_location_authority_window", sql`${table.reviewedAt} > 0 AND ${table.validFrom} > 0 AND ${table.validThrough} > ${table.validFrom} AND ${table.recordedAt} >= ${table.reviewedAt}`)
  ]
);

export const retailLocationAuthorityRevocations = sqliteTable(
  "retail_location_authority_revocations",
  {
    id: text("id").primaryKey(),
    authorityReviewId: text("authority_review_id").notNull().references(() => retailLocationAuthorityReviews.id, { onDelete: "restrict" }),
    revokedAt: integer("revoked_at", { mode: "timestamp_ms" }).notNull(),
    reasonCode: text("reason_code").notNull(),
    evidenceRef: text("evidence_ref").notNull(),
    recordedByRef: text("recorded_by_ref").notNull(),
    recordedAt: integer("recorded_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    uniqueIndex("uq_location_authority_revocation").on(table.authorityReviewId),
    check("ck_location_authority_revocation_reason", sql`length(trim(${table.reasonCode})) BETWEEN 3 AND 80`),
    check("ck_location_authority_revocation_evidence", sql`length(trim(${table.evidenceRef})) BETWEEN 8 AND 200`),
    check("ck_location_authority_revocation_actor", sql`length(trim(${table.recordedByRef})) BETWEEN 4 AND 100`),
    check("ck_location_authority_revocation_time", sql`${table.revokedAt} > 0 AND ${table.recordedAt} >= ${table.revokedAt}`)
  ]
);

export const deliveryEmployeeEligibilityReviews = sqliteTable(
  "delivery_employee_eligibility_reviews",
  {
    id: text("id").primaryKey(),
    employeeRef: text("employee_ref").notNull(),
    role: text("role").notNull(),
    age21VerifiedAt: integer("age_21_verified_at", { mode: "timestamp_ms" }).notNull(),
    evidenceRef: text("evidence_ref").notNull(),
    reviewerRef: text("reviewer_ref").notNull(),
    validFrom: integer("valid_from", { mode: "timestamp_ms" }).notNull(),
    validThrough: integer("valid_through", { mode: "timestamp_ms" }).notNull(),
    recordedAt: integer("recorded_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    index("idx_employee_eligibility_validity").on(table.employeeRef, table.validFrom, table.validThrough),
    check("ck_employee_eligibility_ref", sql`length(trim(${table.employeeRef})) BETWEEN 2 AND 80`),
    check("ck_employee_eligibility_role", sql`${table.role} IN ('owner', 'employee')`),
    check("ck_employee_eligibility_evidence", sql`length(trim(${table.evidenceRef})) BETWEEN 8 AND 200`),
    check("ck_employee_eligibility_reviewer", sql`length(trim(${table.reviewerRef})) BETWEEN 4 AND 100`),
    check("ck_employee_eligibility_window", sql`${table.age21VerifiedAt} > 0 AND ${table.validFrom} >= ${table.age21VerifiedAt} AND ${table.validThrough} > ${table.validFrom} AND ${table.recordedAt} >= ${table.age21VerifiedAt}`)
  ]
);

export const deliveryEmployeeEligibilityRevocations = sqliteTable(
  "delivery_employee_eligibility_revocations",
  {
    id: text("id").primaryKey(),
    eligibilityReviewId: text("eligibility_review_id").notNull().references(() => deliveryEmployeeEligibilityReviews.id, { onDelete: "restrict" }),
    revokedAt: integer("revoked_at", { mode: "timestamp_ms" }).notNull(),
    reasonCode: text("reason_code").notNull(),
    evidenceRef: text("evidence_ref").notNull(),
    recordedByRef: text("recorded_by_ref").notNull(),
    recordedAt: integer("recorded_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    uniqueIndex("uq_employee_eligibility_revocation").on(table.eligibilityReviewId),
    check("ck_employee_eligibility_revocation_reason", sql`length(trim(${table.reasonCode})) BETWEEN 3 AND 80`),
    check("ck_employee_eligibility_revocation_evidence", sql`length(trim(${table.evidenceRef})) BETWEEN 8 AND 200`),
    check("ck_employee_eligibility_revocation_actor", sql`length(trim(${table.recordedByRef})) BETWEEN 4 AND 100`),
    check("ck_employee_eligibility_revocation_time", sql`${table.revokedAt} > 0 AND ${table.recordedAt} >= ${table.revokedAt}`)
  ]
);

export const deliveryZones = sqliteTable(
  "delivery_zones",
  {
    id: text("id").primaryKey(),
    retailLocationId: text("retail_location_id").notNull().references(() => retailLocations.id),
    postalCode: text("postal_code").notNull(),
    locality: text("locality").notNull(),
    zoneVersion: text("zone_version").notNull(),
    status: text("status").notNull().default("disabled"),
    deliveryDay: text("delivery_day"),
    orderCutoff: text("order_cutoff"),
    deliveryFeeAmount: integer("delivery_fee_amount").notNull().default(0),
    subscriptionDeliveryPriceRef: text("subscription_delivery_price_ref"),
    effectiveAt: integer("effective_at", { mode: "timestamp_ms" }).notNull(),
    expiresAt: integer("expires_at", { mode: "timestamp_ms" }),
    ...timestamps
  },
  (table) => [
    uniqueIndex("uq_delivery_zone_postal_version").on(table.postalCode, table.zoneVersion),
    index("idx_delivery_zones_status").on(table.status, table.postalCode),
    check("ck_delivery_zone_postal", sql`${table.postalCode} GLOB '803[0-9][0-9]'`),
    check("ck_delivery_zone_status", sql`${table.status} IN ('active', 'disabled')`),
    check("ck_delivery_zone_fee", sql`${table.deliveryFeeAmount} >= 0`)
  ]
);

export const deliveryRouteSlots = sqliteTable(
  "delivery_route_slots",
  {
    id: text("id").primaryKey(),
    zoneId: text("zone_id").notNull().references(() => deliveryZones.id),
    startsAt: integer("starts_at", { mode: "timestamp_ms" }).notNull(),
    endsAt: integer("ends_at", { mode: "timestamp_ms" }).notNull(),
    cutoffAt: integer("cutoff_at", { mode: "timestamp_ms" }).notNull(),
    stopCapacity: integer("stop_capacity").notNull(),
    status: text("status").notNull().default("draft"),
    assignedEmployeeRef: text("assigned_employee_ref").notNull(),
    employeeEligibilityId: text("employee_eligibility_id").references(() => deliveryEmployeeEligibilityReviews.id, { onDelete: "restrict" }),
    retailLicenseEvidenceId: text("retail_license_evidence_id").references(() => retailLocationAuthorityReviews.id, { onDelete: "restrict" }),
    deliveryPermitEvidenceId: text("delivery_permit_evidence_id").references(() => retailLocationAuthorityReviews.id, { onDelete: "restrict" }),
    evidenceRef: text("evidence_ref").notNull(),
    idempotencyKey: text("idempotency_key").notNull(),
    ...timestamps
  },
  (table) => [
    index("idx_route_slots_zone_window").on(table.zoneId, table.status, table.cutoffAt, table.startsAt),
    index("idx_route_slots_employee_window").on(table.assignedEmployeeRef, table.status, table.startsAt, table.endsAt),
    uniqueIndex("uq_route_slots_idempotency").on(table.idempotencyKey),
    check("ck_route_slot_window", sql`${table.cutoffAt} < ${table.startsAt} AND ${table.startsAt} < ${table.endsAt}`),
    check("ck_route_slot_capacity", sql`${table.stopCapacity} BETWEEN 1 AND 100`),
    check("ck_route_slot_status", sql`${table.status} IN ('draft', 'open', 'closed', 'in_progress', 'completed', 'cancelled')`)
  ]
);

export const deliveryRouteSlotTransitions = sqliteTable(
  "delivery_route_slot_transitions",
  {
    id: text("id").primaryKey(),
    idempotencyKey: text("idempotency_key").notNull(),
    payloadDigest: text("payload_digest").notNull(),
    slotId: text("slot_id").notNull().references(() => deliveryRouteSlots.id),
    fromStatus: text("from_status").notNull(),
    toStatus: text("to_status").notNull(),
    reasonCode: text("reason_code").notNull(),
    evidenceRef: text("evidence_ref").notNull(),
    actorRef: text("actor_ref").notNull(),
    occurredAt: integer("occurred_at", { mode: "timestamp_ms" }).notNull(),
    recordedAt: integer("recorded_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    uniqueIndex("uq_route_slot_transition_idempotency").on(table.idempotencyKey),
    index("idx_route_slot_transitions_slot").on(table.slotId, table.recordedAt),
    check("ck_route_slot_transition_digest", sql`length(${table.payloadDigest}) = 64`),
    check("ck_route_slot_transition_statuses", sql`
      (${table.fromStatus} = 'open' AND ${table.toStatus} IN ('closed', 'cancelled'))
      OR (${table.fromStatus} = 'closed' AND ${table.toStatus} = 'cancelled')
    `),
    check("ck_route_slot_transition_reason", sql`length(trim(${table.reasonCode})) BETWEEN 3 AND 80`),
    check("ck_route_slot_transition_evidence", sql`length(trim(${table.evidenceRef})) BETWEEN 8 AND 200`)
  ]
);

export const catalogAuthorityReviews = sqliteTable(
  "catalog_authority_reviews",
  {
    id: text("id").primaryKey(),
    sku: text("sku").notNull(),
    status: text("status").notNull(),
    pathway: text("pathway").notNull(),
    productClass: text("product_class").notNull(),
    brand: text("brand").notNull(),
    exactProductIdentity: text("exact_product_identity").notNull(),
    flavor: text("flavor").notNull(),
    format: text("format").notNull(),
    strengthMg: integer("strength_mg").notNull(),
    pouchesPerCan: integer("pouches_per_can").notNull(),
    officialRecordUrl: text("official_record_url").notNull(),
    officialRecordRef: text("official_record_ref").notNull(),
    evidenceDigest: text("evidence_digest").notNull(),
    evidenceRef: text("evidence_ref").notNull(),
    reviewerRef: text("reviewer_ref").notNull(),
    checkedAt: integer("checked_at", { mode: "timestamp_ms" }).notNull(),
    nextReviewAt: integer("next_review_at", { mode: "timestamp_ms" }).notNull(),
    supersedesReviewId: text("supersedes_review_id"),
    createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    index("idx_catalog_authority_sku_review").on(table.sku, table.status, table.nextReviewAt),
    check("ck_catalog_authority_status", sql`${table.status} IN ('confirmed', 'not_confirmed', 'withdrawn', 'superseded')`),
    check("ck_catalog_authority_pathway", sql`${table.pathway} IN ('pmta_marketing_granted_order', 'substantial_equivalence_order', 'exemption_order', 'preexisting_status', 'other_counsel_reviewed')`),
    check("ck_catalog_authority_product_class", sql`${table.productClass} IN ('nicotine_pouch', 'snus')`),
    check("ck_catalog_authority_review_window", sql`${table.checkedAt} > 0 AND ${table.nextReviewAt} > ${table.checkedAt}`)
  ]
);

export const catalogSkus = sqliteTable(
  "catalog_skus",
  {
    sku: text("sku").primaryKey(),
    displayName: text("display_name").notNull(),
    brand: text("brand").notNull(),
    countryOfManufacture: text("country_of_manufacture").notNull(),
    productClass: text("product_class").notNull(),
    flavor: text("flavor").notNull(),
    format: text("format").notNull(),
    strengthMg: integer("strength_mg").notNull(),
    pouchesPerCan: integer("pouches_per_can").notNull(),
    maxQuantity: integer("max_quantity").notNull().default(12),
    active: integer("active", { mode: "boolean" }).notNull().default(false),
    marketingAuthorityRef: text("marketing_authority_ref").notNull(),
    authorityCheckedAt: integer("authority_checked_at", { mode: "timestamp_ms" }).notNull(),
    authorityReviewExpiresAt: integer("authority_review_expires_at", { mode: "timestamp_ms" }).notNull(),
    authorityReviewId: text("authority_review_id").references(() => catalogAuthorityReviews.id, { onDelete: "restrict" }),
    distributorSku: text("distributor_sku").notNull(),
    taxClass: text("tax_class").notNull(),
    ...timestamps,
    productMediaRef: text("product_media_ref"),
    productMediaReviewExpiresAt: integer("product_media_review_expires_at", { mode: "timestamp_ms" })
  },
  (table) => [
    uniqueIndex("uq_catalog_distributor_sku").on(table.distributorSku),
    index("idx_catalog_active_review").on(table.active, table.authorityReviewExpiresAt),
    index("idx_catalog_active_authority_review").on(table.active, table.authorityReviewId, table.authorityReviewExpiresAt),
    index("idx_catalog_active_media_review").on(table.active, table.productMediaReviewExpiresAt),
    check("ck_catalog_strength", sql`${table.strengthMg} > 0`),
    check("ck_catalog_pouch_count", sql`${table.pouchesPerCan} > 0`),
    check("ck_catalog_max_quantity", sql`${table.maxQuantity} BETWEEN 1 AND 24`),
    check("ck_catalog_class", sql`${table.productClass} IN ('nicotine_pouch', 'snus')`),
    check("ck_catalog_product_media_authorization", sql`
      (${table.productMediaRef} IS NULL AND ${table.productMediaReviewExpiresAt} IS NULL)
      OR (
        ${table.productMediaRef} IS NOT NULL AND ${table.productMediaReviewExpiresAt} IS NOT NULL
        AND length(trim(${table.productMediaRef})) >= 8 AND ${table.productMediaReviewExpiresAt} > 0
      )
    `)
  ]
);

export const catalogPrices = sqliteTable(
  "catalog_prices",
  {
    sku: text("sku").notNull().references(() => catalogSkus.sku, { onDelete: "cascade" }),
    provider: text("provider").notNull(),
    mode: text("mode").notNull(),
    priceRef: text("price_ref").notNull(),
    unitAmount: integer("unit_amount").notNull(),
    currency: text("currency").notNull().default("usd"),
    taxRateRef: text("tax_rate_ref"),
    active: integer("active", { mode: "boolean" }).notNull().default(false),
    ...timestamps
  },
  (table) => [
    primaryKey({ columns: [table.sku, table.provider, table.mode] }),
    uniqueIndex("uq_catalog_prices_provider_ref").on(table.provider, table.priceRef),
    check("ck_catalog_price_mode", sql`${table.mode} IN ('one_time', 'subscription')`),
    check("ck_catalog_price_amount", sql`${table.unitAmount} > 0`),
    check("ck_catalog_price_currency", sql`${table.currency} = 'usd'`)
  ]
);

export const complianceControls = sqliteTable(
  "compliance_controls",
  {
    control: text("control").primaryKey(),
    approved: integer("approved", { mode: "boolean" }).notNull().default(false),
    jurisdiction: text("jurisdiction").notNull(),
    evidenceRef: text("evidence_ref").notNull(),
    approvedAt: integer("approved_at", { mode: "timestamp_ms" }).notNull(),
    expiresAt: integer("expires_at", { mode: "timestamp_ms" }),
    lastReviewedAt: integer("last_reviewed_at", { mode: "timestamp_ms" }).notNull(),
    updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [index("idx_compliance_controls_approved_expiry").on(table.approved, table.expiresAt)]
);

export const checkoutFlows = sqliteTable(
  "checkout_flows",
  {
    id: text("id").primaryKey(),
    memberId: text("member_id").references(() => waitlistMembers.id),
    cookieSecretHash: text("cookie_secret_hash").notNull(),
    status: text("status").notNull().default("active"),
    deliveryProviderAttempts: integer("delivery_provider_attempts").notNull().default(0),
    createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
    lastSeenAt: integer("last_seen_at", { mode: "timestamp_ms" }).notNull(),
    expiresAt: integer("expires_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    uniqueIndex("uq_checkout_flow_cookie_hash").on(table.cookieSecretHash),
    uniqueIndex("uq_checkout_member_active").on(table.memberId).where(sql`${table.status} = 'active'`),
    index("idx_checkout_flows_member_status_expiry").on(table.memberId, table.status, table.expiresAt),
    index("idx_checkout_flows_status_expiry").on(table.status, table.expiresAt),
    check("ck_checkout_flow_status", sql`${table.status} IN ('active', 'checkout_created', 'closed', 'expired', 'cancelled')`),
    check("ck_checkout_flow_delivery_provider_attempts", sql`${table.deliveryProviderAttempts} BETWEEN 0 AND 6`)
  ]
);

export const verificationGrants = sqliteTable(
  "verification_grants",
  {
    id: text("id").primaryKey(),
    flowId: text("flow_id").notNull().references(() => checkoutFlows.id, { onDelete: "cascade" }),
    kind: text("kind").notNull(),
    provider: text("provider").notNull(),
    providerRef: text("provider_ref").notNull(),
    callbackStateHash: text("callback_state_hash"),
    status: text("status").notNull().default("pending"),
    zoneId: text("zone_id").references(() => deliveryZones.id),
    routeSlotId: text("route_slot_id").references(() => deliveryRouteSlots.id),
    deliveryGrantId: text("delivery_grant_id"),
    subjectBindingDigest: text("subject_binding_digest"),
    inputDigest: text("input_digest"),
    deliveryLocality: text("delivery_locality"),
    deliveryDay: text("delivery_day"),
    orderCutoff: text("order_cutoff"),
    deliveryFeeAmount: integer("delivery_fee_amount"),
    subscriptionDeliveryPriceRef: text("subscription_delivery_price_ref"),
    retailLocationId: text("retail_location_id").references(() => retailLocations.id),
    payloadKeyVersion: integer("payload_key_version"),
    payloadCipher: text("payload_cipher"),
    payloadIv: text("payload_iv"),
    failureCode: text("failure_code"),
    resultDigest: text("result_digest"),
    verifiedAt: integer("verified_at", { mode: "timestamp_ms" }),
    expiresAt: integer("expires_at", { mode: "timestamp_ms" }).notNull(),
    consumedAt: integer("consumed_at", { mode: "timestamp_ms" })
  },
  (table) => [
    uniqueIndex("uq_verification_provider_ref").on(table.provider, table.providerRef),
    uniqueIndex("uq_verification_callback_state").on(table.callbackStateHash),
    index("idx_verification_flow_kind_status").on(table.flowId, table.kind, table.status),
    index("idx_verification_delivery_input").on(table.flowId, table.kind, table.inputDigest, table.status, table.expiresAt),
    check("ck_verification_kind", sql`${table.kind} IN ('age', 'delivery')`),
    check("ck_verification_status", sql`${table.status} IN ('pending', 'verified', 'failed', 'consumed', 'expired')`)
  ]
);

export const checkoutAttempts = sqliteTable(
  "checkout_attempts",
  {
    id: text("id").primaryKey(),
    memberId: text("member_id").references(() => waitlistMembers.id),
    flowId: text("flow_id").notNull().references(() => checkoutFlows.id),
    ageGrantId: text("age_grant_id").notNull().references(() => verificationGrants.id),
    deliveryGrantId: text("delivery_grant_id").notNull().references(() => verificationGrants.id),
    deliveryZoneId: text("delivery_zone_id").notNull().references(() => deliveryZones.id),
    routeSlotId: text("route_slot_id").references(() => deliveryRouteSlots.id),
    retailLocationId: text("retail_location_id").notNull().references(() => retailLocations.id),
    idempotencyHash: text("idempotency_hash").notNull(),
    requestFingerprint: text("request_fingerprint").notNull(),
    promotionId: text("promotion_id"),
    promotionCode: text("promotion_code"),
    promotionCouponRef: text("promotion_coupon_ref"),
    promotionConfigDigest: text("promotion_config_digest"),
    recurringConsentAt: integer("recurring_consent_at", { mode: "timestamp_ms" }),
    subscriptionTermsVersion: text("subscription_terms_version"),
    paymentProvider: text("payment_provider").notNull(),
    providerSessionId: text("provider_session_id"),
    providerSessionUrl: text("provider_session_url"),
    providerCustomerRef: text("provider_customer_ref"),
    providerPaymentRef: text("provider_payment_ref"),
    providerSessionRequest: text("provider_session_request"),
    providerSessionIdempotencyKey: text("provider_session_idempotency_key"),
    providerSessionPhase: text("provider_session_phase").notNull().default("not_prepared"),
    providerSessionAttempts: integer("provider_session_attempts").notNull().default(0),
    providerSessionAmbiguous: integer("provider_session_ambiguous", { mode: "boolean" }).notNull().default(false),
    providerLastErrorCode: text("provider_last_error_code"),
    status: text("status").notNull().default("creating"),
    mode: text("mode").notNull(),
    subtotalAmount: integer("subtotal_amount").notNull().default(0),
    discountAmount: integer("discount_amount").notNull().default(0),
    deliveryAmount: integer("delivery_amount").notNull().default(0),
    taxAmount: integer("tax_amount").notNull().default(0),
    totalAmount: integer("total_amount").notNull().default(0),
    currency: text("currency").notNull().default("usd"),
    privacyPolicyVersion: text("privacy_policy_version").notNull(),
    termsVersion: text("terms_version").notNull(),
    ...timestamps,
    expiresAt: integer("expires_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    uniqueIndex("uq_checkout_idempotency_hash").on(table.idempotencyHash),
    uniqueIndex("uq_checkout_flow").on(table.flowId),
    uniqueIndex("uq_checkout_member_payable").on(table.memberId).where(sql`${table.status} IN ('creating', 'created')`),
    uniqueIndex("uq_checkout_provider_session").on(table.paymentProvider, table.providerSessionId),
    index("idx_checkout_status_expiry").on(table.status, table.expiresAt),
    check("ck_checkout_status", sql`${table.status} IN ('creating', 'created', 'paid', 'paid_exception', 'expired', 'failed', 'refunded', 'disputed')`),
    check("ck_checkout_provider_session_phase", sql`${table.providerSessionPhase} IN ('not_prepared', 'session_preparing', 'session_ready', 'session_dispatching', 'session_ambiguous', 'session_created')`),
    check("ck_checkout_provider_session_attempts", sql`${table.providerSessionAttempts} BETWEEN 0 AND 100`),
    check("ck_checkout_mode", sql`${table.mode} IN ('one_time', 'subscription')`),
    check("ck_checkout_currency", sql`${table.currency} = 'usd'`),
    check("ck_checkout_amounts", sql`${table.subtotalAmount} >= 0 AND ${table.discountAmount} >= 0 AND ${table.discountAmount} <= ${table.subtotalAmount} AND ${table.deliveryAmount} >= 0 AND ${table.taxAmount} >= 0 AND ${table.totalAmount} = ${table.subtotalAmount} - ${table.discountAmount} + ${table.deliveryAmount} + ${table.taxAmount}`),
    check("ck_checkout_subscription_consent", sql`
      (${table.mode} = 'one_time' AND ${table.recurringConsentAt} IS NULL AND ${table.subscriptionTermsVersion} IS NULL)
      OR
      (${table.mode} = 'subscription' AND ${table.recurringConsentAt} IS NOT NULL AND ${table.recurringConsentAt} > 0
        AND ${table.subscriptionTermsVersion} IS NOT NULL
        AND length(trim(${table.subscriptionTermsVersion})) BETWEEN 8 AND 100)
    `),
    check("ck_checkout_promotion_snapshot", sql`
      (${table.promotionId} IS NULL AND ${table.promotionCode} IS NULL AND ${table.promotionCouponRef} IS NULL
        AND ${table.promotionConfigDigest} IS NULL AND ${table.discountAmount} = 0)
      OR
      (${table.mode} = 'one_time' AND ${table.promotionId} IS NOT NULL AND ${table.promotionCode} IS NOT NULL
        AND ${table.promotionCouponRef} IS NOT NULL AND ${table.promotionConfigDigest} IS NOT NULL
        AND length(trim(${table.promotionId})) > 0 AND length(trim(${table.promotionCode})) > 0
        AND length(trim(${table.promotionCouponRef})) > 0 AND length(trim(${table.promotionConfigDigest})) > 0
        AND ${table.discountAmount} > 0)
    `)
  ]
);

export const checkoutLines = sqliteTable(
  "checkout_lines",
  {
    checkoutId: text("checkout_id").notNull().references(() => checkoutAttempts.id, { onDelete: "cascade" }),
    sku: text("sku").notNull().references(() => catalogSkus.sku),
    quantity: integer("quantity").notNull(),
    unitAmount: integer("unit_amount").notNull(),
    priceRef: text("price_ref").notNull()
  },
  (table) => [
    primaryKey({ columns: [table.checkoutId, table.sku] }),
    check("ck_checkout_line_quantity", sql`${table.quantity} BETWEEN 1 AND 24`),
    check("ck_checkout_line_amount", sql`${table.unitAmount} > 0`)
  ]
);

export const inventoryLots = sqliteTable(
  "inventory_lots",
  {
    id: text("id").primaryKey(),
    sku: text("sku").notNull().references(() => catalogSkus.sku),
    lotCode: text("lot_code").notNull(),
    supplierInvoiceRef: text("supplier_invoice_ref").notNull(),
    quantityReceived: integer("quantity_received").notNull(),
    quantityAvailable: integer("quantity_available").notNull(),
    receivedAt: integer("received_at", { mode: "timestamp_ms" }).notNull(),
    expiresAt: integer("expires_at", { mode: "timestamp_ms" }),
    ...timestamps
  },
  (table) => [
    index("idx_inventory_lot_code").on(table.sku, table.lotCode),
    uniqueIndex("uq_inventory_lot_batch").on(table.sku, table.lotCode, table.supplierInvoiceRef),
    index("idx_inventory_lots_available_expiry").on(table.sku, table.quantityAvailable, table.expiresAt),
    check("ck_inventory_received", sql`${table.quantityReceived} >= 0`),
    check("ck_inventory_available", sql`${table.quantityAvailable} >= 0 AND ${table.quantityAvailable} <= ${table.quantityReceived}`)
  ]
);

export const inventoryLotReceipts = sqliteTable(
  "inventory_lot_receipts",
  {
    id: text("id").primaryKey(),
    idempotencyKey: text("idempotency_key").notNull(),
    payloadDigest: text("payload_digest").notNull(),
    lotId: text("lot_id").notNull().references(() => inventoryLots.id),
    supplierInvoiceRef: text("supplier_invoice_ref").notNull(),
    evidenceRef: text("evidence_ref").notNull(),
    quantityInvoiced: integer("quantity_invoiced").notNull(),
    quantityCounted: integer("quantity_counted").notNull(),
    quantityAccepted: integer("quantity_accepted").notNull(),
    quantityRejected: integer("quantity_rejected").notNull(),
    varianceReason: text("variance_reason"),
    actorRef: text("actor_ref").notNull(),
    occurredAt: integer("occurred_at", { mode: "timestamp_ms" }).notNull(),
    recordedAt: integer("recorded_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    uniqueIndex("uq_inventory_lot_receipt_idempotency").on(table.idempotencyKey),
    uniqueIndex("uq_inventory_lot_receipt_lot").on(table.lotId),
    check("ck_inventory_receipt_digest", sql`length(${table.payloadDigest}) = 64`),
    check("ck_inventory_receipt_quantities", sql`
      ${table.quantityInvoiced} > 0 AND ${table.quantityCounted} >= 0 AND ${table.quantityAccepted} > 0
      AND ${table.quantityRejected} >= 0 AND ${table.quantityCounted} = ${table.quantityAccepted} + ${table.quantityRejected}
    `),
    check("ck_inventory_receipt_variance", sql`
      (${table.quantityInvoiced} = ${table.quantityCounted} AND ${table.quantityRejected} = 0 AND ${table.varianceReason} IS NULL)
      OR (${table.varianceReason} IS NOT NULL AND length(trim(${table.varianceReason})) BETWEEN 3 AND 200)
    `),
    check("ck_inventory_receipt_invoice", sql`length(trim(${table.supplierInvoiceRef})) BETWEEN 8 AND 200`),
    check("ck_inventory_receipt_evidence", sql`length(trim(${table.evidenceRef})) BETWEEN 8 AND 200`)
  ]
);

export const inventoryReservations = sqliteTable(
  "inventory_reservations",
  {
    id: text("id").primaryKey(),
    checkoutId: text("checkout_id").notNull().references(() => checkoutAttempts.id, { onDelete: "cascade" }),
    lotId: text("lot_id").notNull().references(() => inventoryLots.id),
    quantity: integer("quantity").notNull(),
    status: text("status").notNull().default("reserved"),
    createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
    expiresAt: integer("expires_at", { mode: "timestamp_ms" }).notNull(),
    releasedAt: integer("released_at", { mode: "timestamp_ms" }),
    consumedAt: integer("consumed_at", { mode: "timestamp_ms" })
  },
  (table) => [
    uniqueIndex("uq_inventory_reservation_checkout_lot").on(table.checkoutId, table.lotId),
    index("idx_inventory_reservations_status_expiry").on(table.status, table.expiresAt),
    check("ck_inventory_reservation_quantity", sql`${table.quantity} > 0`),
    check("ck_inventory_reservation_status", sql`${table.status} IN ('reserved', 'released', 'consumed', 'expired')`)
  ]
);

export const paymentEvents = sqliteTable(
  "payment_events",
  {
    provider: text("provider").notNull(),
    eventId: text("event_id").notNull(),
    eventType: text("event_type").notNull(),
    checkoutId: text("checkout_id"),
    objectRef: text("object_ref").notNull(),
    livemode: integer("livemode", { mode: "boolean" }).notNull(),
    payloadHash: text("payload_hash").notNull(),
    status: text("status").notNull().default("received"),
    receivedAt: integer("received_at", { mode: "timestamp_ms" }).notNull(),
    attempts: integer("attempts").notNull().default(0),
    lastAttemptAt: integer("last_attempt_at", { mode: "timestamp_ms" }),
    processedAt: integer("processed_at", { mode: "timestamp_ms" }),
    errorCode: text("error_code"),
    payloadCipher: text("payload_cipher"),
    payloadIv: text("payload_iv"),
    piiKeyVersion: integer("pii_key_version"),
    payloadDeleteAt: integer("payload_delete_at", { mode: "timestamp_ms" }),
    nextAttemptAt: integer("next_attempt_at", { mode: "timestamp_ms" })
  },
  (table) => [
    primaryKey({ columns: [table.provider, table.eventId] }),
    index("idx_payment_events_status_received").on(table.status, table.receivedAt),
    index("idx_payment_events_object").on(table.provider, table.eventType, table.objectRef),
    index("idx_payment_events_payload_retention").on(table.payloadDeleteAt),
    index("idx_payment_events_due").on(table.status, table.nextAttemptAt),
    check("ck_payment_event_status", sql`${table.status} IN ('received', 'processing', 'processed', 'failed', 'ignored')`),
    check("ck_payment_event_attempts", sql`${table.attempts} BETWEEN 0 AND 24`),
    check("ck_payment_event_payload", sql`
      (${table.payloadCipher} IS NULL AND ${table.payloadIv} IS NULL AND ${table.piiKeyVersion} IS NULL AND ${table.payloadDeleteAt} IS NULL)
      OR (${table.payloadCipher} IS NOT NULL AND ${table.payloadIv} IS NOT NULL AND ${table.piiKeyVersion} > 0 AND ${table.payloadDeleteAt} > ${table.receivedAt})
    `)
  ]
);

export const checkoutExceptionFinancials = sqliteTable(
  "checkout_exception_financials",
  {
    checkoutId: text("checkout_id").primaryKey().references(() => checkoutAttempts.id),
    paymentProvider: text("payment_provider").notNull().default("stripe"),
    providerSessionRef: text("provider_session_ref"),
    providerPaymentRef: text("provider_payment_ref").notNull(),
    providerChargeRef: text("provider_charge_ref"),
    providerCurrency: text("provider_currency").notNull(),
    amountTotal: integer("amount_total"),
    amountAuthority: text("amount_authority").notNull(),
    refundedAmount: integer("refunded_amount").notNull().default(0),
    refundStatus: text("refund_status").notNull().default("none"),
    providerDisputeRef: text("provider_dispute_ref"),
    disputeStatus: text("dispute_status").notNull().default("none"),
    financialStatus: text("financial_status").notNull().default("paid"),
    resolutionState: text("resolution_state").notNull().default("manual_review"),
    claimsReleasedAt: integer("claims_released_at", { mode: "timestamp_ms" }),
    lastEventId: text("last_event_id"),
    createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
    updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    uniqueIndex("uq_checkout_exception_payment_ref").on(table.paymentProvider, table.providerPaymentRef),
    uniqueIndex("uq_checkout_exception_charge_ref").on(table.paymentProvider, table.providerChargeRef).where(sql`${table.providerChargeRef} IS NOT NULL`),
    uniqueIndex("uq_checkout_exception_dispute_ref").on(table.paymentProvider, table.providerDisputeRef).where(sql`${table.providerDisputeRef} IS NOT NULL`),
    index("idx_checkout_exception_resolution").on(table.resolutionState, table.updatedAt),
    check("ck_checkout_exception_provider", sql`${table.paymentProvider} = 'stripe'`),
    check("ck_checkout_exception_currency", sql`length(${table.providerCurrency}) = 3 AND ${table.providerCurrency} = lower(${table.providerCurrency})`),
    check("ck_checkout_exception_authority", sql`${table.amountAuthority} IN ('unavailable', 'provider_session', 'provider_charge')`),
    check("ck_checkout_exception_amounts", sql`
      ((${table.amountAuthority} = 'unavailable' AND ${table.amountTotal} IS NULL AND ${table.refundedAmount} = 0)
        OR (${table.amountAuthority} IN ('provider_session', 'provider_charge') AND ${table.amountTotal} > 0
          AND ${table.refundedAmount} BETWEEN 0 AND ${table.amountTotal}))
    `),
    check("ck_checkout_exception_refund", sql`
      (${table.refundStatus} = 'none' AND ${table.refundedAmount} = 0)
      OR (${table.refundStatus} = 'partial' AND ${table.refundedAmount} > 0 AND ${table.refundedAmount} < ${table.amountTotal})
      OR (${table.refundStatus} = 'full' AND ${table.amountTotal} IS NOT NULL AND ${table.refundedAmount} = ${table.amountTotal})
    `),
    check("ck_checkout_exception_dispute", sql`${table.disputeStatus} IN ('none', 'open', 'won', 'lost', 'warning_closed')`),
    check("ck_checkout_exception_financial", sql`${table.financialStatus} IN ('paid', 'partially_refunded', 'refunded', 'disputed')`),
    check("ck_checkout_exception_resolution_state", sql`${table.resolutionState} IN ('manual_review', 'partial_refund_review', 'fully_refunded', 'dispute_open', 'dispute_lost', 'dispute_won_review', 'warning_closed_review')`),
    check("ck_checkout_exception_claim_release", sql`
      (${table.claimsReleasedAt} IS NULL AND ${table.disputeStatus} = 'none' AND ${table.refundStatus} != 'full')
      OR (${table.claimsReleasedAt} IS NOT NULL AND (${table.disputeStatus} != 'none' OR ${table.refundStatus} = 'full'))
    `)
  ]
);

export const checkoutExceptionFinancialEvents = sqliteTable(
  "checkout_exception_financial_events",
  {
    id: text("id").primaryKey(),
    checkoutId: text("checkout_id").notNull().references(() => checkoutAttempts.id),
    paymentEventId: text("payment_event_id").notNull(),
    payloadHash: text("payload_hash").notNull(),
    eventType: text("event_type").notNull(),
    providerPaymentRef: text("provider_payment_ref").notNull(),
    providerChargeRef: text("provider_charge_ref").notNull(),
    providerDisputeRef: text("provider_dispute_ref"),
    providerCurrency: text("provider_currency").notNull(),
    chargeAmount: integer("charge_amount").notNull(),
    snapshotRefundedAmount: integer("snapshot_refunded_amount").notNull(),
    snapshotDisputeStatus: text("snapshot_dispute_status").notNull(),
    priorRefundedAmount: integer("prior_refunded_amount").notNull(),
    priorDisputeStatus: text("prior_dispute_status").notNull(),
    priorLastEventId: text("prior_last_event_id"),
    resultRefundedAmount: integer("result_refunded_amount").notNull(),
    resultRefundStatus: text("result_refund_status").notNull(),
    resultDisputeStatus: text("result_dispute_status").notNull(),
    resultFinancialStatus: text("result_financial_status").notNull(),
    resultResolutionState: text("result_resolution_state").notNull(),
    staleSnapshot: integer("stale_snapshot", { mode: "boolean" }).notNull().default(false),
    claimsReleaseRequired: integer("claims_release_required", { mode: "boolean" }).notNull().default(false),
    occurredAt: integer("occurred_at", { mode: "timestamp_ms" }).notNull(),
    recordedAt: integer("recorded_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    uniqueIndex("uq_checkout_exception_financial_event").on(table.paymentEventId),
    index("idx_checkout_exception_events_checkout").on(table.checkoutId, table.recordedAt),
    check("ck_checkout_exception_event_hash", sql`length(${table.payloadHash}) = 64`),
    check("ck_checkout_exception_event_type", sql`${table.eventType} IN ('charge.refunded', 'charge.dispute.created', 'charge.dispute.closed')`),
    check("ck_checkout_exception_event_amounts", sql`${table.chargeAmount} > 0 AND ${table.snapshotRefundedAmount} BETWEEN 0 AND ${table.chargeAmount} AND ${table.priorRefundedAmount} BETWEEN 0 AND ${table.chargeAmount} AND ${table.resultRefundedAmount} BETWEEN 0 AND ${table.chargeAmount}`),
    check("ck_checkout_exception_event_refund", sql`${table.resultRefundStatus} IN ('none', 'partial', 'full')`),
    check("ck_checkout_exception_event_dispute", sql`${table.snapshotDisputeStatus} IN ('none', 'open', 'won', 'lost', 'warning_closed') AND ${table.priorDisputeStatus} IN ('none', 'open', 'won', 'lost', 'warning_closed') AND ${table.resultDisputeStatus} IN ('none', 'open', 'won', 'lost', 'warning_closed')`),
    check("ck_checkout_exception_event_financial", sql`${table.resultFinancialStatus} IN ('paid', 'partially_refunded', 'refunded', 'disputed')`),
    check("ck_checkout_exception_event_resolution", sql`${table.resultResolutionState} IN ('manual_review', 'partial_refund_review', 'fully_refunded', 'dispute_open', 'dispute_lost', 'dispute_won_review', 'warning_closed_review')`)
  ]
);

export const commerceOutbox = sqliteTable(
  "commerce_outbox",
  {
    id: text("id").primaryKey(),
    subjectRef: text("subject_ref").notNull(),
    kind: text("kind").notNull(),
    payloadCipher: text("payload_cipher").notNull(),
    payloadIv: text("payload_iv").notNull(),
    piiKeyVersion: integer("pii_key_version").notNull(),
    status: text("status").notNull().default("pending"),
    attempts: integer("attempts").notNull().default(0),
    nextAttemptAt: integer("next_attempt_at", { mode: "timestamp_ms" }).notNull(),
    lastErrorCode: text("last_error_code"),
    createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
    sentAt: integer("sent_at", { mode: "timestamp_ms" }),
    capabilityTokenId: text("capability_token_id"),
    capabilityKind: text("capability_kind")
  },
  (table) => [
    uniqueIndex("uq_commerce_outbox_subject_kind").on(table.subjectRef, table.kind),
    uniqueIndex("uq_commerce_outbox_capability_token").on(table.capabilityTokenId).where(sql`${table.capabilityTokenId} IS NOT NULL`),
    index("idx_commerce_outbox_status_attempt").on(table.status, table.nextAttemptAt),
    check("ck_commerce_outbox_kind", sql`${table.kind} IN ('order_confirmation', 'operator_new_order', 'operator_paid_exception', 'delivery_update', 'subscription_payment_failure', 'operator_subscription_payment_failure', 'subscription_manage_link')`),
    check("ck_commerce_outbox_status", sql`${table.status} IN ('pending', 'sending', 'sent', 'failed', 'cancelled')`),
    check("ck_commerce_outbox_attempts", sql`${table.attempts} BETWEEN 0 AND 12`)
  ]
);

export const subscriptionManageTokenReissues = sqliteTable(
  "subscription_manage_token_reissues",
  {
    id: text("id").primaryKey(),
    subscriptionId: text("subscription_id").notNull().references(() => subscriptions.id),
    priorTokenHash: text("prior_token_hash").notNull(),
    priorIssuedAt: integer("prior_issued_at", { mode: "timestamp_ms" }).notNull(),
    priorExpiresAt: integer("prior_expires_at", { mode: "timestamp_ms" }).notNull(),
    priorRevokedAt: integer("prior_revoked_at", { mode: "timestamp_ms" }),
    candidateTokenHash: text("candidate_token_hash").notNull(),
    candidateIssuedAt: integer("candidate_issued_at", { mode: "timestamp_ms" }).notNull(),
    candidateExpiresAt: integer("candidate_expires_at", { mode: "timestamp_ms" }).notNull(),
    status: text("status").notNull().default("pending"),
    activatedAt: integer("activated_at", { mode: "timestamp_ms" }),
    revokedAt: integer("revoked_at", { mode: "timestamp_ms" }),
    createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
    updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    uniqueIndex("uq_subscription_manage_reissue_candidate_hash").on(table.candidateTokenHash),
    uniqueIndex("uq_subscription_manage_reissue_pending").on(table.subscriptionId).where(sql`${table.status} = 'pending'`),
    index("idx_subscription_manage_reissue_retention").on(table.status, table.updatedAt),
    check("ck_subscription_manage_reissue_hashes", sql`length(${table.priorTokenHash}) = 64 AND length(${table.candidateTokenHash}) = 64 AND ${table.priorTokenHash} != ${table.candidateTokenHash}`),
    check("ck_subscription_manage_reissue_windows", sql`${table.priorIssuedAt} > 0 AND ${table.priorExpiresAt} > ${table.priorIssuedAt} AND (${table.priorRevokedAt} IS NULL OR ${table.priorRevokedAt} >= ${table.priorIssuedAt}) AND ${table.candidateIssuedAt} > 0 AND ${table.candidateExpiresAt} > ${table.candidateIssuedAt}`),
    check("ck_subscription_manage_reissue_status", sql`(${table.status} = 'pending' AND ${table.activatedAt} IS NULL AND ${table.revokedAt} IS NULL) OR (${table.status} = 'activated' AND ${table.activatedAt} IS NOT NULL AND ${table.revokedAt} IS NULL) OR (${table.status} IN ('revoked', 'expired') AND ${table.activatedAt} IS NULL AND ${table.revokedAt} IS NOT NULL)`)
  ]
);

export const fulfillmentClaims = sqliteTable(
  "fulfillment_claims",
  {
    checkoutId: text("checkout_id").primaryKey().references(() => checkoutAttempts.id),
    eventId: text("event_id").notNull(),
    providerPaymentRef: text("provider_payment_ref").notNull(),
    claimedAt: integer("claimed_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [uniqueIndex("uq_fulfillment_provider_payment").on(table.providerPaymentRef)]
);

export const orders = sqliteTable(
  "orders",
  {
    id: text("id").primaryKey(),
    checkoutId: text("checkout_id").references(() => checkoutAttempts.id),
    subscriptionId: text("subscription_id"),
    paymentProvider: text("payment_provider").notNull(),
    providerPaymentRef: text("provider_payment_ref").notNull(),
    providerInvoiceRef: text("provider_invoice_ref"),
    paymentAmountAuthority: text("payment_amount_authority"),
    paymentBreakdownAuthority: text("payment_breakdown_authority"),
    browserStatusAccessDisabledAt: integer("browser_status_access_disabled_at", { mode: "timestamp_ms" }),
    recipientNameCipher: text("recipient_name_cipher"),
    recipientNameIv: text("recipient_name_iv"),
    customerEmailCipher: text("customer_email_cipher"),
    customerEmailIv: text("customer_email_iv"),
    customerPhoneCipher: text("customer_phone_cipher"),
    customerPhoneIv: text("customer_phone_iv"),
    deliveryAddressCipher: text("delivery_address_cipher").notNull(),
    deliveryAddressIv: text("delivery_address_iv").notNull(),
    piiKeyVersion: integer("pii_key_version").notNull(),
    serviceZip: text("service_zip").notNull(),
    ageVerificationRef: text("age_verification_ref").notNull(),
    sourceRetailLocationId: text("source_retail_location_id").notNull(),
    status: text("status").notNull().default("paid_pending_review"),
    subtotalAmount: integer("subtotal_amount").notNull(),
    discountAmount: integer("discount_amount").notNull().default(0),
    deliveryAmount: integer("delivery_amount").notNull().default(0),
    taxAmount: integer("tax_amount").notNull().default(0),
    totalAmount: integer("total_amount").notNull(),
    refundedAmount: integer("refunded_amount").notNull().default(0),
    currency: text("currency").notNull().default("usd"),
    privacyPolicyVersion: text("privacy_policy_version").notNull(),
    termsVersion: text("terms_version").notNull(),
    ...timestamps,
    retentionDeleteAt: integer("retention_delete_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    uniqueIndex("uq_orders_checkout").on(table.checkoutId),
    uniqueIndex("uq_orders_provider_payment").on(table.paymentProvider, table.providerPaymentRef),
    uniqueIndex("uq_orders_provider_invoice").on(table.paymentProvider, table.providerInvoiceRef),
    index("idx_orders_status_created").on(table.status, table.createdAt),
    index("idx_orders_subscription_created").on(table.subscriptionId, table.createdAt),
    check("ck_order_origin", sql`${table.checkoutId} IS NOT NULL OR ${table.subscriptionId} IS NOT NULL`),
    check("ck_orders_status", sql`${table.status} IN ('paid_pending_review', 'paid_exception', 'scheduled', 'out_for_delivery', 'delivered', 'failed_delivery', 'cancelled', 'refunded', 'disputed')`),
    check("ck_orders_currency", sql`${table.currency} = 'usd'`),
    check("ck_orders_payment_amount_authority", sql`${table.paymentAmountAuthority} IS NULL OR ${table.paymentAmountAuthority} IN ('provider_reported', 'local_fallback')`),
    check("ck_orders_payment_breakdown_authority", sql`${table.paymentBreakdownAuthority} IS NULL OR ${table.paymentBreakdownAuthority} IN ('provider_reported', 'local_calculated', 'unavailable')`),
    check("ck_orders_refunded_amount", sql`${table.refundedAmount} >= 0 AND ${table.refundedAmount} <= ${table.totalAmount}`),
    check("ck_orders_amounts", sql`${table.subtotalAmount} >= 0 AND ${table.discountAmount} >= 0 AND ${table.discountAmount} <= ${table.subtotalAmount} AND ${table.deliveryAmount} >= 0 AND ${table.taxAmount} >= 0 AND ${table.totalAmount} = ${table.subtotalAmount} - ${table.discountAmount} + ${table.deliveryAmount} + ${table.taxAmount}`)
  ]
);

export const orderStatusTokens = sqliteTable(
  "order_status_tokens",
  {
    id: text("id").primaryKey(),
    orderId: text("order_id").notNull().references(() => orders.id, { onDelete: "cascade" }),
    tokenHash: text("token_hash").notNull(),
    purpose: text("purpose").notNull().default("email"),
    issuedAt: integer("issued_at", { mode: "timestamp_ms" }).notNull(),
    expiresAt: integer("expires_at", { mode: "timestamp_ms" }).notNull(),
    revokedAt: integer("revoked_at", { mode: "timestamp_ms" }),
    lastUsedAt: integer("last_used_at", { mode: "timestamp_ms" }),
    deliveryPending: integer("delivery_pending", { mode: "boolean" }).notNull().default(false)
  },
  (table) => [
    uniqueIndex("uq_order_status_token_hash").on(table.tokenHash),
    uniqueIndex("uq_order_status_token_active_browser").on(table.orderId).where(sql`${table.purpose} = 'browser' AND ${table.revokedAt} IS NULL`),
    uniqueIndex("uq_order_status_token_pending_email").on(table.orderId).where(sql`${table.purpose} = 'email' AND ${table.deliveryPending} = 1 AND ${table.revokedAt} IS NULL`),
    index("idx_order_status_tokens_order_expiry").on(table.orderId, table.expiresAt),
    check("ck_order_status_token_purpose", sql`${table.purpose} IN ('email', 'browser')`),
    check("ck_order_status_token_window", sql`${table.expiresAt} > ${table.issuedAt}`),
    check("ck_order_status_token_revoked", sql`${table.revokedAt} IS NULL OR ${table.revokedAt} >= ${table.issuedAt}`),
    check("ck_order_status_token_last_used", sql`${table.lastUsedAt} IS NULL OR ${table.lastUsedAt} >= ${table.issuedAt}`),
    check("ck_order_status_token_delivery_pending", sql`${table.deliveryPending} IN (0, 1)`)
  ]
);

export const orderItems = sqliteTable(
  "order_items",
  {
    orderId: text("order_id").notNull().references(() => orders.id, { onDelete: "cascade" }),
    sku: text("sku").notNull(),
    productName: text("product_name").notNull(),
    quantity: integer("quantity").notNull(),
    unitAmount: integer("unit_amount").notNull(),
    lotId: text("lot_id").notNull().references(() => inventoryLots.id)
  },
  (table) => [
    primaryKey({ columns: [table.orderId, table.sku, table.lotId] }),
    check("ck_order_item_quantity", sql`${table.quantity} > 0`),
    check("ck_order_item_amount", sql`${table.unitAmount} > 0`)
  ]
);

export const deliveries = sqliteTable(
  "deliveries",
  {
    id: text("id").primaryKey(),
    orderId: text("order_id").notNull().references(() => orders.id),
    invoiceNumber: text("invoice_number").notNull(),
    orderReceivedAt: integer("order_received_at", { mode: "timestamp_ms" }).notNull(),
    routeSlotId: text("route_slot_id").references(() => deliveryRouteSlots.id),
    assignedEmployeeRef: text("assigned_employee_ref"),
    scheduledAt: integer("scheduled_at", { mode: "timestamp_ms" }),
    deliveredAt: integer("delivered_at", { mode: "timestamp_ms" }),
    recipientAgeCheckedAt: integer("recipient_age_checked_at", { mode: "timestamp_ms" }),
    addressVerifiedAt: integer("address_verified_at", { mode: "timestamp_ms" }),
    idTypeChecked: text("id_type_checked"),
    nonEventReviewId: text("non_event_review_id").references((): AnySQLiteColumn => deliveryNonEventReviews.id, { onDelete: "restrict" }),
    status: text("status").notNull().default("pending"),
    failedReason: text("failed_reason"),
    deliveryAddressCipher: text("delivery_address_cipher").notNull(),
    deliveryAddressIv: text("delivery_address_iv").notNull(),
    piiKeyVersion: integer("pii_key_version").notNull(),
    ...timestamps,
    retentionDeleteAt: integer("retention_delete_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    uniqueIndex("uq_deliveries_order").on(table.orderId),
    uniqueIndex("uq_deliveries_invoice").on(table.invoiceNumber),
    index("idx_deliveries_status_scheduled").on(table.status, table.scheduledAt),
    check("ck_deliveries_status", sql`${table.status} IN ('pending', 'scheduled', 'out_for_delivery', 'delivered', 'failed', 'cancelled')`)
  ]
);

export const deliveryNonEventReviews = sqliteTable(
  "delivery_non_event_reviews",
  {
    id: text("id").primaryKey(),
    deliveryId: text("delivery_id").notNull().references(() => deliveries.id, { onDelete: "restrict" }),
    routeSlotId: text("route_slot_id").notNull().references(() => deliveryRouteSlots.id, { onDelete: "restrict" }),
    decision: text("decision").notNull(),
    evidenceRef: text("evidence_ref").notNull(),
    addressEvidenceDigest: text("address_evidence_digest").notNull(),
    reviewedByRef: text("reviewed_by_ref").notNull(),
    reviewedAt: integer("reviewed_at", { mode: "timestamp_ms" }).notNull(),
    validThrough: integer("valid_through", { mode: "timestamp_ms" }).notNull(),
    recordedAt: integer("recorded_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    index("idx_non_event_delivery_review").on(table.deliveryId, table.routeSlotId, table.reviewedAt),
    check("ck_non_event_decision", sql`${table.decision} IN ('non_event', 'event', 'unverified')`),
    check("ck_non_event_evidence", sql`length(trim(${table.evidenceRef})) BETWEEN 8 AND 200`),
    check("ck_non_event_address_digest", sql`length(${table.addressEvidenceDigest}) = 64 AND ${table.addressEvidenceDigest} NOT GLOB '*[^a-f0-9]*'`),
    check("ck_non_event_reviewer", sql`length(trim(${table.reviewedByRef})) BETWEEN 4 AND 100`),
    check("ck_non_event_window", sql`${table.reviewedAt} > 0 AND ${table.validThrough} > ${table.reviewedAt} AND ${table.recordedAt} >= ${table.reviewedAt}`)
  ]
);

export const deliveryComplianceSnapshots = sqliteTable(
  "delivery_compliance_snapshots",
  {
    id: text("id").primaryKey(),
    deliveryId: text("delivery_id").notNull().references(() => deliveries.id, { onDelete: "restrict" }),
    orderId: text("order_id").notNull().references(() => orders.id, { onDelete: "restrict" }),
    routeSlotId: text("route_slot_id").notNull().references(() => deliveryRouteSlots.id, { onDelete: "restrict" }),
    originRetailLocationId: text("origin_retail_location_id").notNull().references(() => retailLocations.id, { onDelete: "restrict" }),
    orderReceivedChannel: text("order_received_channel").notNull(),
    orderReceivedAt: integer("order_received_at", { mode: "timestamp_ms" }).notNull(),
    invoiceNumber: text("invoice_number").notNull(),
    retailLicenseEvidenceId: text("retail_license_evidence_id").notNull().references(() => retailLocationAuthorityReviews.id, { onDelete: "restrict" }),
    deliveryPermitEvidenceId: text("delivery_permit_evidence_id").notNull().references(() => retailLocationAuthorityReviews.id, { onDelete: "restrict" }),
    employeeEligibilityId: text("employee_eligibility_id").notNull().references(() => deliveryEmployeeEligibilityReviews.id, { onDelete: "restrict" }),
    scheduledNonEventReviewId: text("scheduled_non_event_review_id").notNull().references(() => deliveryNonEventReviews.id, { onDelete: "restrict" }),
    handoffEmployeeRef: text("handoff_employee_ref").notNull(),
    handoffNonEventConfirmedAt: integer("handoff_non_event_confirmed_at", { mode: "timestamp_ms" }).notNull(),
    handoffNonEventEvidenceRef: text("handoff_non_event_evidence_ref").notNull(),
    deliveredAt: integer("delivered_at", { mode: "timestamp_ms" }).notNull(),
    idTypeChecked: text("id_type_checked").notNull(),
    addressEvidenceDigest: text("address_evidence_digest").notNull(),
    addressPiiKeyVersion: integer("address_pii_key_version").notNull(),
    recordedByRef: text("recorded_by_ref").notNull(),
    recordedAt: integer("recorded_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    uniqueIndex("uq_delivery_compliance_snapshot").on(table.deliveryId),
    uniqueIndex("uq_delivery_compliance_invoice").on(table.invoiceNumber),
    index("idx_delivery_compliance_order").on(table.orderId, table.deliveredAt),
    check("ck_delivery_compliance_channel", sql`${table.orderReceivedChannel} IN ('web_checkout', 'subscription_renewal')`),
    check("ck_delivery_compliance_invoice", sql`length(trim(${table.invoiceNumber})) BETWEEN 4 AND 100`),
    check("ck_delivery_compliance_employee", sql`length(trim(${table.handoffEmployeeRef})) BETWEEN 2 AND 80`),
    check("ck_delivery_compliance_non_event_evidence", sql`length(trim(${table.handoffNonEventEvidenceRef})) BETWEEN 8 AND 200`),
    check("ck_delivery_compliance_id_type", sql`${table.idTypeChecked} IN ('driver_license', 'state_id', 'passport', 'military_id')`),
    check("ck_delivery_compliance_address_digest", sql`length(${table.addressEvidenceDigest}) = 64 AND ${table.addressEvidenceDigest} NOT GLOB '*[^a-f0-9]*'`),
    check("ck_delivery_compliance_times", sql`${table.orderReceivedAt} > 0 AND ${table.deliveredAt} >= ${table.orderReceivedAt} AND ${table.handoffNonEventConfirmedAt} = ${table.deliveredAt} AND ${table.recordedAt} >= ${table.deliveredAt}`),
    check("ck_delivery_compliance_pii_key", sql`${table.addressPiiKeyVersion} > 0`)
  ]
);

export const deliveryRouteReservations = sqliteTable(
  "delivery_route_reservations",
  {
    id: text("id").primaryKey(),
    slotId: text("slot_id").notNull().references(() => deliveryRouteSlots.id),
    checkoutId: text("checkout_id").references(() => checkoutAttempts.id, { onDelete: "cascade" }),
    renewalAttemptId: text("renewal_attempt_id").references((): AnySQLiteColumn => subscriptionRenewalAttempts.id),
    orderId: text("order_id").references(() => orders.id),
    deliveryId: text("delivery_id").references(() => deliveries.id),
    status: text("status").notNull().default("held"),
    holdExpiresAt: integer("hold_expires_at", { mode: "timestamp_ms" }).notNull(),
    ...timestamps
  },
  (table) => [
    uniqueIndex("uq_route_reservation_checkout_slot").on(table.checkoutId, table.slotId),
    uniqueIndex("uq_route_reservation_renewal_slot").on(table.renewalAttemptId, table.slotId),
    index("idx_route_reservations_slot_status").on(table.slotId, table.status, table.holdExpiresAt),
    check("ck_route_reservation_owner", sql`(${table.checkoutId} IS NOT NULL) <> (${table.renewalAttemptId} IS NOT NULL)`),
    check("ck_route_reservation_status", sql`${table.status} IN ('held', 'confirmed', 'released', 'expired', 'completed', 'failed', 'cancelled')`),
    check("ck_route_reservation_expiry", sql`${table.holdExpiresAt} > ${table.createdAt}`)
  ]
);

export const deliveryRouteReassignments = sqliteTable(
  "delivery_route_reassignments",
  {
    id: text("id").primaryKey(),
    idempotencyKey: text("idempotency_key").notNull(),
    payloadDigest: text("payload_digest").notNull(),
    orderId: text("order_id").notNull().references(() => orders.id),
    deliveryId: text("delivery_id").notNull().references(() => deliveries.id),
    fromReservationId: text("from_reservation_id").notNull().references(() => deliveryRouteReservations.id),
    toReservationId: text("to_reservation_id").notNull().references(() => deliveryRouteReservations.id),
    fromSlotId: text("from_slot_id").notNull().references(() => deliveryRouteSlots.id),
    toSlotId: text("to_slot_id").notNull().references(() => deliveryRouteSlots.id),
    reasonCode: text("reason_code").notNull(),
    evidenceRef: text("evidence_ref").notNull(),
    actorRef: text("actor_ref").notNull(),
    occurredAt: integer("occurred_at", { mode: "timestamp_ms" }).notNull(),
    recordedAt: integer("recorded_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    uniqueIndex("uq_route_reassignment_idempotency").on(table.idempotencyKey),
    uniqueIndex("uq_route_reassignment_from_reservation").on(table.fromReservationId),
    uniqueIndex("uq_route_reassignment_to_reservation").on(table.toReservationId),
    index("idx_route_reassignments_delivery_recorded").on(table.deliveryId, table.recordedAt),
    check("ck_route_reassignment_digest", sql`length(${table.payloadDigest}) = 64`),
    check("ck_route_reassignment_slots", sql`${table.fromSlotId} != ${table.toSlotId}`),
    check("ck_route_reassignment_reason", sql`length(trim(${table.reasonCode})) BETWEEN 3 AND 80`),
    check("ck_route_reassignment_evidence", sql`length(trim(${table.evidenceRef})) BETWEEN 8 AND 200`)
  ]
);

export const inventoryCustodyMovements = sqliteTable(
  "inventory_custody_movements",
  {
    id: text("id").primaryKey(),
    idempotencyKey: text("idempotency_key").notNull(),
    payloadDigest: text("payload_digest").notNull(),
    orderId: text("order_id").notNull().references(() => orders.id),
    lotId: text("lot_id").notNull().references(() => inventoryLots.id),
    fromBucket: text("from_bucket").notNull(),
    toBucket: text("to_bucket").notNull(),
    quantity: integer("quantity").notNull(),
    reasonCode: text("reason_code").notNull(),
    evidenceRef: text("evidence_ref").notNull(),
    actorRef: text("actor_ref").notNull(),
    occurredAt: integer("occurred_at", { mode: "timestamp_ms" }).notNull(),
    recordedAt: integer("recorded_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    uniqueIndex("uq_inventory_custody_idempotency").on(table.idempotencyKey),
    index("idx_inventory_custody_order_lot").on(table.orderId, table.lotId, table.recordedAt),
    index("idx_inventory_custody_bucket").on(table.toBucket, table.recordedAt),
    check("ck_inventory_custody_quantity", sql`${table.quantity} > 0`),
    check("ck_inventory_custody_transition", sql`
      (${table.fromBucket} = 'allocated' AND ${table.toBucket} IN ('quarantine', 'damaged', 'destroyed', 'returned_supplier', 'not_recovered'))
      OR (${table.fromBucket} = 'customer' AND ${table.toBucket} = 'quarantine')
      OR (${table.fromBucket} = 'quarantine' AND ${table.toBucket} IN ('available', 'damaged', 'destroyed', 'returned_supplier'))
      OR (${table.fromBucket} = 'damaged' AND ${table.toBucket} = 'destroyed')
    `)
  ]
);

export const inventoryLotAdjustments = sqliteTable(
  "inventory_lot_adjustments",
  {
    id: text("id").primaryKey(),
    idempotencyKey: text("idempotency_key").notNull(),
    payloadDigest: text("payload_digest").notNull(),
    lotId: text("lot_id").notNull().references(() => inventoryLots.id),
    kind: text("kind").notNull(),
    quantity: integer("quantity").notNull(),
    reasonCode: text("reason_code").notNull(),
    evidenceRef: text("evidence_ref").notNull(),
    actorRef: text("actor_ref").notNull(),
    occurredAt: integer("occurred_at", { mode: "timestamp_ms" }).notNull(),
    recordedAt: integer("recorded_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    uniqueIndex("uq_inventory_lot_adjustment_idempotency").on(table.idempotencyKey),
    index("idx_inventory_lot_adjustment_lot").on(table.lotId, table.recordedAt),
    check("ck_inventory_adjustment_kind", sql`${table.kind} IN ('damage', 'destroy', 'expire', 'count_decrease', 'count_increase')`),
    check("ck_inventory_adjustment_quantity", sql`${table.quantity} > 0`)
  ]
);

export const consents = sqliteTable(
  "consents",
  {
    id: text("id").primaryKey(),
    subjectRef: text("subject_ref").notNull(),
    purpose: text("purpose").notNull(),
    policyVersion: text("policy_version").notNull(),
    grantedAt: integer("granted_at", { mode: "timestamp_ms" }).notNull(),
    withdrawnAt: integer("withdrawn_at", { mode: "timestamp_ms" })
  },
  (table) => [
    index("idx_consents_subject_purpose").on(table.subjectRef, table.purpose),
    check("ck_consent_purpose", sql`${table.purpose} IN ('email_marketing', 'sms_marketing', 'recurring_charge', 'privacy_terms')`)
  ]
);

export const subscriptions = sqliteTable(
  "subscriptions",
  {
    id: text("id").primaryKey(),
    orderId: text("order_id").notNull().references(() => orders.id),
    paymentProvider: text("payment_provider").notNull(),
    providerSubscriptionRef: text("provider_subscription_ref").notNull(),
    providerCustomerRef: text("provider_customer_ref").notNull(),
    lastInvoiceRef: text("last_invoice_ref"),
    status: text("status").notNull(),
    cadenceDays: integer("cadence_days").notNull().default(30),
    termsVersion: text("terms_version").notNull(),
    manageTokenHash: text("manage_token_hash").notNull(),
    manageTokenIssuedAt: integer("manage_token_issued_at", { mode: "timestamp_ms" }).notNull(),
    manageTokenExpiresAt: integer("manage_token_expires_at", { mode: "timestamp_ms" }).notNull(),
    manageTokenRevokedAt: integer("manage_token_revoked_at", { mode: "timestamp_ms" }),
    manageTokenLastUsedAt: integer("manage_token_last_used_at", { mode: "timestamp_ms" }),
    recipientNameCipher: text("recipient_name_cipher").notNull(),
    recipientNameIv: text("recipient_name_iv").notNull(),
    customerEmailCipher: text("customer_email_cipher").notNull(),
    customerEmailIv: text("customer_email_iv").notNull(),
    customerPhoneCipher: text("customer_phone_cipher").notNull(),
    customerPhoneIv: text("customer_phone_iv").notNull(),
    deliveryAddressCipher: text("delivery_address_cipher").notNull(),
    deliveryAddressIv: text("delivery_address_iv").notNull(),
    piiKeyVersion: integer("pii_key_version").notNull(),
    serviceZip: text("service_zip").notNull(),
    deliveryZoneId: text("delivery_zone_id").notNull().references(() => deliveryZones.id),
    sourceRetailLocationId: text("source_retail_location_id").notNull().references(() => retailLocations.id),
    ageVerificationRef: text("age_verification_ref").notNull(),
    nextChargeAt: integer("next_charge_at", { mode: "timestamp_ms" }),
    cancelAt: integer("cancel_at", { mode: "timestamp_ms" }),
    collectionGuarded: integer("collection_guarded", { mode: "boolean" }).notNull().default(false),
    collectionGuardedAt: integer("collection_guarded_at", { mode: "timestamp_ms" }),
    renewalScanAt: integer("renewal_scan_at", { mode: "timestamp_ms" }),
    ...timestamps
  },
  (table) => [
    uniqueIndex("uq_subscriptions_provider_ref").on(table.paymentProvider, table.providerSubscriptionRef),
    uniqueIndex("uq_subscriptions_manage_token").on(table.manageTokenHash),
    index("idx_subscriptions_manage_token_expiry").on(table.manageTokenExpiresAt, table.manageTokenRevokedAt),
    check("ck_subscription_status", sql`${table.status} IN ('active', 'paused', 'past_due', 'cancelled', 'ended')`),
    check("ck_subscription_cadence", sql`${table.cadenceDays} BETWEEN 7 AND 365`),
    check("ck_subscription_collection_guard", sql`(${table.collectionGuarded} = 0 AND ${table.collectionGuardedAt} IS NULL) OR (${table.collectionGuarded} = 1 AND ${table.collectionGuardedAt} IS NOT NULL)`)
  ]
);

export const subscriptionItems = sqliteTable(
  "subscription_items",
  {
    subscriptionId: text("subscription_id").notNull().references(() => subscriptions.id, { onDelete: "cascade" }),
    sku: text("sku").notNull().references(() => catalogSkus.sku),
    productName: text("product_name").notNull(),
    quantity: integer("quantity").notNull(),
    unitAmount: integer("unit_amount").notNull(),
    priceRef: text("price_ref").notNull()
  },
  (table) => [
    primaryKey({ columns: [table.subscriptionId, table.sku] }),
    check("ck_subscription_item_quantity", sql`${table.quantity} BETWEEN 1 AND 24`),
    check("ck_subscription_item_amount", sql`${table.unitAmount} > 0`)
  ]
);

export const subscriptionRenewalAttempts = sqliteTable(
  "subscription_renewal_attempts",
  {
    id: text("id").primaryKey(),
    providerInvoiceRef: text("provider_invoice_ref").notNull(),
    subscriptionId: text("subscription_id").notNull().references(() => subscriptions.id),
    createdEventId: text("created_event_id").notNull(),
    billingPeriodStart: integer("billing_period_start", { mode: "timestamp_ms" }).notNull(),
    billingPeriodEnd: integer("billing_period_end", { mode: "timestamp_ms" }).notNull(),
    routeSlotId: text("route_slot_id").references(() => deliveryRouteSlots.id),
    policyEvidenceRef: text("policy_evidence_ref").notNull(),
    manifestDigest: text("manifest_digest").notNull(),
    subtotalAmount: integer("subtotal_amount").notNull(),
    deliveryAmount: integer("delivery_amount").notNull(),
    amountTotal: integer("amount_total"),
    currency: text("currency").notNull().default("usd"),
    providerPaymentRef: text("provider_payment_ref"),
    status: text("status").notNull().default("planning"),
    finalizeIdempotencyKey: text("finalize_idempotency_key").notNull(),
    payIdempotencyKey: text("pay_idempotency_key").notNull(),
    voidIdempotencyKey: text("void_idempotency_key").notNull(),
    leaseUntil: integer("lease_until", { mode: "timestamp_ms" }),
    attempts: integer("attempts").notNull().default(0),
    lastErrorCode: text("last_error_code"),
    processedAt: integer("processed_at", { mode: "timestamp_ms" }),
    ...timestamps
  },
  (table) => [
    uniqueIndex("uq_subscription_renewal_attempt_invoice").on(table.providerInvoiceRef),
    uniqueIndex("uq_subscription_renewal_attempt_period").on(table.subscriptionId, table.billingPeriodStart, table.billingPeriodEnd),
    uniqueIndex("uq_subscription_renewal_attempt_created_event").on(table.createdEventId),
    uniqueIndex("uq_subscription_renewal_attempt_payment").on(table.providerPaymentRef),
    index("idx_subscription_renewal_attempt_status_lease").on(table.status, table.leaseUntil),
    check("ck_subscription_renewal_attempt_period", sql`${table.billingPeriodStart} < ${table.billingPeriodEnd}`),
    check("ck_subscription_renewal_attempt_currency", sql`${table.currency} = 'usd'`),
    check("ck_subscription_renewal_attempt_amounts", sql`${table.subtotalAmount} >= 0 AND ${table.deliveryAmount} >= 0 AND (${table.amountTotal} IS NULL OR ${table.amountTotal} >= 0)`),
    check("ck_subscription_renewal_attempt_digest", sql`length(${table.manifestDigest}) = 64`),
    check("ck_subscription_renewal_attempt_status", sql`${table.status} IN ('planning', 'held', 'finalize_dispatching', 'finalized', 'pay_dispatching', 'paid', 'materializing', 'fulfilled', 'void_dispatching', 'voided', 'blocked', 'paid_exception')`),
    check("ck_subscription_renewal_attempt_attempts", sql`${table.attempts} >= 0`)
  ]
);

export const subscriptionRenewalInventoryReservations = sqliteTable(
  "subscription_renewal_inventory_reservations",
  {
    id: text("id").primaryKey(),
    renewalAttemptId: text("renewal_attempt_id").notNull().references(() => subscriptionRenewalAttempts.id),
    lotId: text("lot_id").notNull().references(() => inventoryLots.id),
    sku: text("sku").notNull().references(() => catalogSkus.sku),
    quantity: integer("quantity").notNull(),
    status: text("status").notNull().default("reserved"),
    createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull(),
    updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull(),
    releasedAt: integer("released_at", { mode: "timestamp_ms" }),
    consumedAt: integer("consumed_at", { mode: "timestamp_ms" })
  },
  (table) => [
    uniqueIndex("uq_subscription_renewal_inventory_lot").on(table.renewalAttemptId, table.lotId),
    index("idx_subscription_renewal_inventory_status").on(table.status, table.updatedAt),
    check("ck_subscription_renewal_inventory_quantity", sql`${table.quantity} > 0`),
    check("ck_subscription_renewal_inventory_status", sql`${table.status} IN ('reserved', 'released', 'consumed')`)
  ]
);

export const subscriptionRenewalClaims = sqliteTable(
  "subscription_renewal_claims",
  {
    providerInvoiceRef: text("provider_invoice_ref").primaryKey(),
    subscriptionId: text("subscription_id").notNull().references(() => subscriptions.id),
    eventId: text("event_id").notNull(),
    providerPaymentRef: text("provider_payment_ref"),
    amountTotal: integer("amount_total"),
    currency: text("currency"),
    refundedAmount: integer("refunded_amount").notNull().default(0),
    financialStatus: text("financial_status").notNull().default("paid"),
    status: text("status").notNull(),
    errorCode: text("error_code"),
    claimedAt: integer("claimed_at", { mode: "timestamp_ms" }).notNull(),
    processedAt: integer("processed_at", { mode: "timestamp_ms" }),
    resolvedAt: integer("resolved_at", { mode: "timestamp_ms" })
  },
  (table) => [
    uniqueIndex("uq_subscription_renewal_event").on(table.eventId),
    uniqueIndex("uq_subscription_renewal_payment").on(table.providerPaymentRef),
    check("ck_subscription_renewal_status", sql`${table.status} IN ('processing', 'fulfilled', 'paid_exception')`),
    check("ck_subscription_renewal_financial_status", sql`${table.financialStatus} IN ('paid', 'partially_refunded', 'refunded', 'disputed', 'resolved')`),
    check("ck_subscription_renewal_amounts", sql`${table.refundedAmount} >= 0 AND (${table.amountTotal} IS NULL OR ${table.refundedAmount} <= ${table.amountTotal})`)
  ]
);

export const subscriptionInventoryAllocations = sqliteTable(
  "subscription_inventory_allocations",
  {
    orderId: text("order_id").notNull().references(() => orders.id, { onDelete: "cascade" }),
    providerInvoiceRef: text("provider_invoice_ref").notNull().references(() => subscriptionRenewalClaims.providerInvoiceRef),
    lotId: text("lot_id").notNull().references(() => inventoryLots.id),
    sku: text("sku").notNull().references(() => catalogSkus.sku),
    quantity: integer("quantity").notNull(),
    createdAt: integer("created_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    primaryKey({ columns: [table.orderId, table.lotId] }),
    index("idx_subscription_allocations_invoice").on(table.providerInvoiceRef),
    check("ck_subscription_allocation_quantity", sql`${table.quantity} > 0`)
  ]
);

export const promotions = sqliteTable(
  "promotions",
  {
    id: text("id").primaryKey(),
    code: text("code").notNull(),
    kind: text("kind").notNull(),
    configurationJson: text("configuration_json").notNull(),
    status: text("status").notNull().default("disabled"),
    startsAt: integer("starts_at", { mode: "timestamp_ms" }),
    endsAt: integer("ends_at", { mode: "timestamp_ms" }),
    complianceEvidenceRef: text("compliance_evidence_ref").notNull(),
    ...timestamps
  },
  (table) => [
    uniqueIndex("uq_promotions_code").on(table.code),
    index("idx_promotions_status_window").on(table.status, table.startsAt, table.endsAt),
    check("ck_promotion_kind", sql`${table.kind} IN ('fixed_bundle', 'percent_off', 'amount_off')`),
    check("ck_promotion_status", sql`${table.status} IN ('disabled', 'scheduled', 'active', 'ended')`),
    check("ck_promotion_configuration", sql`json_valid(${table.configurationJson})`)
  ]
);

export const auditEvents = sqliteTable(
  "audit_events",
  {
    id: text("id").primaryKey(),
    actorRef: text("actor_ref").notNull(),
    action: text("action").notNull(),
    objectType: text("object_type").notNull(),
    objectRef: text("object_ref").notNull(),
    metadataJson: text("metadata_json").notNull().default("{}"),
    occurredAt: integer("occurred_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    index("idx_audit_object_occurred").on(table.objectType, table.objectRef, table.occurredAt),
    check("ck_audit_metadata_json", sql`json_valid(${table.metadataJson})`)
  ]
);

export const maintenanceState = sqliteTable(
  "maintenance_state",
  {
    id: integer("id").primaryKey(),
    status: text("status").notNull(),
    startedAt: integer("started_at", { mode: "timestamp_ms" }).notNull(),
    completedAt: integer("completed_at", { mode: "timestamp_ms" }),
    lastSuccessAt: integer("last_success_at", { mode: "timestamp_ms" }),
    lastErrorCode: text("last_error_code"),
    updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    check("ck_maintenance_state_singleton", sql`${table.id} = 1`),
    check("ck_maintenance_state_status", sql`${table.status} IN ('running', 'succeeded', 'failed')`)
  ]
);

export const providerProbeResults = sqliteTable(
  "provider_probe_results",
  {
    id: text("id").primaryKey(),
    probeName: text("probe_name").notNull(),
    configDigest: text("config_digest").notNull(),
    status: text("status").notNull(),
    detailsJson: text("details_json").notNull(),
    actorRef: text("actor_ref").notNull(),
    checkedAt: integer("checked_at", { mode: "timestamp_ms" }).notNull(),
    validUntil: integer("valid_until", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    index("idx_provider_probe_config_time").on(table.probeName, table.configDigest, table.checkedAt),
    check("ck_provider_probe_name", sql`length(trim(${table.probeName})) BETWEEN 3 AND 100`),
    check("ck_provider_probe_digest", sql`typeof(${table.configDigest}) = 'text' AND length(${table.configDigest}) = 64`),
    check("ck_provider_probe_status", sql`${table.status} IN ('passed', 'failed')`),
    check("ck_provider_probe_details", sql`json_valid(${table.detailsJson})`),
    check("ck_provider_probe_actor", sql`length(trim(${table.actorRef})) BETWEEN 3 AND 100`),
    check("ck_provider_probe_window", sql`typeof(${table.checkedAt}) = 'integer' AND typeof(${table.validUntil}) = 'integer' AND ${table.checkedAt} BETWEEN 0 AND 9007199254740991 AND ${table.validUntil} BETWEEN 1 AND 9007199254740991 AND ${table.validUntil} > ${table.checkedAt}`)
  ]
);

export const providerWebhookSignatureVerifications = sqliteTable(
  "provider_webhook_signature_verifications",
  {
    id: text("id").primaryKey(),
    provider: text("provider").notNull(),
    eventId: text("event_id").notNull(),
    eventType: text("event_type").notNull(),
    configDigest: text("config_digest").notNull(),
    signatureSource: text("signature_source").notNull(),
    verifiedAt: integer("verified_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    uniqueIndex("uq_provider_webhook_verification_event_config").on(table.provider, table.eventId, table.configDigest),
    index("idx_provider_webhook_verification_config_time").on(table.provider, table.configDigest, table.verifiedAt),
    check("ck_provider_webhook_verification_provider", sql`${table.provider} = 'stripe'`),
    check("ck_provider_webhook_verification_event_id", sql`length(trim(${table.eventId})) BETWEEN 7 AND 100`),
    check("ck_provider_webhook_verification_event_type", sql`length(trim(${table.eventType})) BETWEEN 3 AND 100`),
    check("ck_provider_webhook_verification_digest", sql`typeof(${table.configDigest}) = 'text' AND length(${table.configDigest}) = 64`),
    check("ck_provider_webhook_verification_source", sql`${table.signatureSource} = 'current'`),
    check("ck_provider_webhook_verification_time", sql`typeof(${table.verifiedAt}) = 'integer' AND ${table.verifiedAt} BETWEEN 0 AND 9007199254740991`)
  ]
);

export const rateLimits = sqliteTable(
  "rate_limits",
  {
    keyHash: text("key_hash").notNull(),
    bucket: integer("bucket").notNull(),
    hits: integer("hits").notNull().default(1),
    updatedAt: integer("updated_at", { mode: "timestamp_ms" }).notNull()
  },
  (table) => [
    primaryKey({ columns: [table.keyHash, table.bucket] }),
    check("ck_rate_limit_hits", sql`${table.hits} > 0`)
  ]
);
