-- Additive: the cap on spam observations. One source network counts at most
-- once per identity (a domain, or a full sender address) an hour. It is kept
-- in the database so that a restart does not reset it.

CREATE TABLE reputation_spam_seen (
	-- The source network of the connection: a /24 for IPv4, a /64 for IPv6.
	network     TEXT NOT NULL,
	-- The identity counted, as `reputation` keys it.
	scope       TEXT NOT NULL,
	value       TEXT NOT NULL,
	seen_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
	CONSTRAINT reputation_spam_seen_key PRIMARY KEY (network, scope, value)
);

-- The moves an account made today that moved a sender's tally, bounded per
-- account and day. Rows of past days are removed as the budget is taken.
CREATE TABLE reputation_move_day (
	account     TEXT NOT NULL,
	day         DATE NOT NULL,
	moves       INTEGER NOT NULL DEFAULT 0,
	CONSTRAINT reputation_move_day_key PRIMARY KEY (account, day)
);

CREATE INDEX reputation_move_day_day ON reputation_move_day (day);

-- The distinct senders noted for each domain, capped per domain by the
-- caller. Read by the status to name a domain with many senders.
CREATE TABLE reputation_sender (
	domain      TEXT NOT NULL,
	sender      TEXT NOT NULL,
	seen_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
	CONSTRAINT reputation_sender_key PRIMARY KEY (domain, sender)
);
