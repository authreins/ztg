-- A person's answer to an approval reaches Redis through the outbox.
ALTER TABLE outbox_events DROP CONSTRAINT outbox_events_topic_check;
ALTER TABLE outbox_events ADD CONSTRAINT outbox_events_topic_check CHECK (topic IN ('policy', 'killswitch', 'reservation', 'approval'));
