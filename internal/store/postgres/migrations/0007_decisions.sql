-- What people need to see before they answer an approval or settle a call in doubt.

-- The audit event that opened it, which holds the arguments and the rules that matched.
ALTER TABLE hitl_tickets ADD COLUMN event_id uuid NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE hitl_tickets ALTER COLUMN event_id DROP DEFAULT;
ALTER TABLE quota_reservations ADD COLUMN event_id uuid NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE quota_reservations ALTER COLUMN event_id DROP DEFAULT;

CREATE INDEX hitl_tickets_recent ON hitl_tickets (tenant_id, created_at);
CREATE INDEX quota_reservations_in_doubt ON quota_reservations (tenant_id, updated_at) WHERE state = 'IN_DOUBT';
